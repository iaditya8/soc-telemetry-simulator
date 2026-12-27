package pipeline

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/iaditya8/soc-telemetry-simulator/pkg/config"
	"github.com/iaditya8/soc-telemetry-simulator/pkg/report"
)

// testIndex owns an isolated receiver. No destination or credentials are reused.
type testIndex struct {
	db       *sql.DB
	insert   *sql.Stmt
	received atomic.Uint64
	sent     hash.Hash
}

const chunk = 100

func Benchmark(ctx context.Context, cfg config.Config) (report.RunReportData, error) {
	cfg.Validation.Enabled = false
	cfg.Spectra.API = ""
	cfg.Sigma.Tester = ""
	var empty report.RunReportData
	if cfg.Simulation.DurationSeconds <= 0 {
		return empty, errors.New("benchmark requires a finite duration")
	}
	dir, err := os.MkdirTemp("", "soc-index-")
	if err != nil {
		return empty, err
	}
	defer os.RemoveAll(dir)
	db, err := sql.Open("sqlite", filepath.Join(dir, "events.db"))
	if err != nil {
		return empty, err
	}
	defer db.Close()
	// Disposable index only. Avoid a second copy of every page in the WAL.
	db.SetMaxOpenConns(1)
	if _, err = db.Exec("PRAGMA page_size=16384; PRAGMA journal_mode=MEMORY; PRAGMA synchronous=OFF; CREATE TABLE events (id INTEGER PRIMARY KEY, payload BLOB NOT NULL)"); err != nil {
		return empty, err
	}
	stmt, err := db.Prepare("INSERT INTO events(payload) VALUES " + strings.Repeat("(?),", chunk-1) + "(?)")
	if err != nil {
		return empty, err
	}
	defer stmt.Close()
	idx := &testIndex{db: db, insert: stmt, sent: sha256.New()}
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return empty, err
	}
	srv := &http.Server{Handler: idx, ReadTimeout: 5 * time.Second}
	go srv.Serve(listener)
	defer srv.Close()
	localCollector(&cfg.Destination, listener.Addr().(*net.TCPAddr).Port)
	r, err := New(cfg)
	if err != nil {
		return empty, err
	}
	r.index = idx
	return r.Execute(ctx)
}

func localCollector(d *config.DestinationConfig, port int) {
	d.Transport = "hec"
	d.Host = "127.0.0.1"
	d.Port = port
	d.Path = "/services/collector/raw"
	d.TLSVerify = false
	d.AuthToken = ""
}

func (idx *testIndex) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	if req.Method != "POST" || req.URL.Path != "/services/collector/raw" {
		http.NotFound(w, req)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, req.Body, 8<<20))
	if err != nil || len(body) == 0 || body[len(body)-1] != '\n' {
		http.Error(w, "invalid batch", 400)
		return
	}
	records := bytes.Split(body[:len(body)-1], []byte{'\n'})
	idx.received.Add(uint64(len(records)))
	if err := idx.commit(req.Context(), records); err != nil {
		http.Error(w, "index write failed", 500)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (idx *testIndex) commit(ctx context.Context, records [][]byte) error {
	tx, err := idx.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stmt := tx.StmtContext(ctx, idx.insert)
	args := make([]any, chunk)
	for len(records) > 0 {
		n := min(len(records), chunk)
		for i, line := range records[:n] {
			if len(line) == 0 {
				return errors.New("empty record")
			}
			args[i] = line
		}
		if n == chunk {
			_, err = stmt.ExecContext(ctx, args...)
		} else {
			_, err = tx.ExecContext(ctx, "INSERT INTO events(payload) VALUES "+strings.Repeat("(?),", n-1)+"(?)", args[:n]...)
		}
		if err != nil {
			return err
		}
		records = records[n:]
	}
	return tx.Commit()
}

// Read back stored payloads in arrival order after the timed ingestion phase.
func (idx *testIndex) verify(data report.RunReportData) (report.Benchmark, error) {
	b := report.Benchmark{Received: idx.received.Load()}
	rows, err := idx.db.Query("SELECT payload FROM events ORDER BY id")
	if err != nil {
		return b, err
	}
	defer rows.Close()
	h := sha256.New()
	for rows.Next() {
		var line sql.RawBytes
		if err := rows.Scan(&line); err != nil {
			return b, err
		}
		h.Write(line)
		h.Write([]byte{'\n'})
		b.Indexed++
	}
	if err := rows.Err(); err != nil {
		return b, err
	}
	b.SentSHA256 = hex.EncodeToString(idx.sent.Sum(nil))
	b.IndexedSHA256 = hex.EncodeToString(h.Sum(nil))
	b.ContentMatch = b.IndexedSHA256 == b.SentSHA256
	b.IndexedEPS = float64(b.Indexed) / data.Duration.Seconds()
	a := data.Accounting
	expected := uint64(data.TargetEPS) * uint64(data.ConfigSnapshot.Simulation.DurationSeconds)
	complete := expected == a.TotalGenerated && expected == a.TotalAcknowledged && expected == b.Received && expected == b.Indexed
	b.Passed = complete && b.ContentMatch && b.IndexedEPS >= 0.95*float64(data.TargetEPS) && a.ValidateFinal() == nil
	if !b.Passed {
		return b, fmt.Errorf("index validation failed: expected %d events, received %d, indexed %d, match %t, %.1f indexed EPS", expected, b.Received, b.Indexed, b.ContentMatch, b.IndexedEPS)
	}
	return b, nil
}

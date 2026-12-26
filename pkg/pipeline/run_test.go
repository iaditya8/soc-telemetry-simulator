package pipeline

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iaditya8/soc-telemetry-simulator/pkg/config"
	"github.com/iaditya8/soc-telemetry-simulator/pkg/mockserver"
	"github.com/iaditya8/soc-telemetry-simulator/pkg/report"
)

func settings(t *testing.T) config.Config {
	t.Helper()
	cfg := config.DefaultConfig()
	dir := t.TempDir()
	cfg.Simulation.TargetEPS = 300
	cfg.Simulation.DurationSeconds = 1
	cfg.Destination.Transport = "mock"
	cfg.Destination.QueueCapacity = 19
	cfg.Destination.BatchSizeEvents = 17
	cfg.Ledger.DatabasePath = filepath.Join(dir, "db", "runs.db")
	cfg.Ledger.ReportOutputDir = dir
	return *cfg
}

func execute(t *testing.T, cfg config.Config) (report.RunReportData, error) {
	t.Helper()
	r, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	result, err := r.Execute(ctx)
	if e := result.Accounting.ValidateFinal(); e != nil {
		t.Fatal(e)
	}
	if r.Queue.Stats().Capacity != cfg.Destination.QueueCapacity || r.Queue.Len() != 0 {
		t.Fatal("queue capacity/drain mismatch")
	}
	return result, err
}

func TestYAMLSelectionAndPersistence(t *testing.T) {
	cfg := settings(t)
	path := filepath.Join(cfg.Ledger.ReportOutputDir, "sim.yaml")
	if err := os.WriteFile(path, []byte("simulation:\n  active_scenarios: [T1110.003]\n  normal_ratio: 0\n  suspicious_ratio: 1\n  duration_seconds: 1\n  target_eps: 103\n"), 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := config.LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Simulation = loaded.Simulation
	cfg.Destination.AuthToken = "do-not-store-me"
	data, err := execute(t, cfg)
	if err != nil {
		t.Fatal(err)
	}
	a := data.Accounting
	if a.TotalGenerated != 103 || a.TotalAcknowledged != 103 || a.ByScenario["T1110.003"] != 103 || a.BySourceFamily["entraid"].Acknowledged != 103 || a.TotalSuspicious != 103 || len(a.ByEndpoint) == 0 {
		t.Fatalf("incorrect provenance %+v", a)
	}
	cfg.Simulation.ActiveScenarios = []string{}
	data, err = execute(t, cfg)
	if err != nil || data.Accounting.TotalNormal != 103 || len(data.Accounting.ByScenario) != 0 {
		t.Fatalf("empty selection %v %+v", err, data.Accounting)
	}
	rows, err := report.History(cfg.Ledger.DatabasePath)
	if err != nil || len(rows) != 2 {
		t.Fatalf("history %d %v", len(rows), err)
	}
	var latest report.RunReportData
	if json.Unmarshal(rows[0], &latest) != nil || latest.RunID != data.RunID || latest.DurationSeconds <= 0 {
		t.Fatal("missing latest run")
	}
	for _, row := range rows {
		if bytes.Contains(row, []byte(cfg.Destination.AuthToken)) {
			t.Fatal("plaintext token persisted")
		}
	}
}

func TestHTTPFailureAndBackpressure(t *testing.T) {
	for _, status := range []int{401, 503, 200} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			cfg := settings(t)
			cfg.Ledger.EnableSQLite = false
			cfg.Destination.Transport = "hec"
			cfg.Destination.BatchSizeEvents = 5
			cfg.Destination.QueueCapacity = 2
			cfg.Simulation.TargetEPS = 2000
			cfg.Destination.OverflowPolicy = "drop"
			var received atomic.Uint64
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				data, _ := io.ReadAll(r.Body)
				received.Add(uint64(bytes.Count(data, []byte{'\n'})))
				time.Sleep(35 * time.Millisecond)
				w.WriteHeader(status)
			}))
			defer srv.Close()
			cfg.Destination.Port = srv.Listener.Addr().(*net.TCPAddr).Port
			result, err := execute(t, cfg)
			a := result.Accounting
			if err == nil || a.TotalSubmitted != received.Load() || a.TotalSubmitted == 0 || a.TotalDropped == 0 {
				t.Fatalf("incorrect reconciliation %+v, %v", a, err)
			}
			if status == 401 && a.TotalRejected != a.TotalSubmitted || status == 503 && a.TotalFailed != a.TotalSubmitted || status == 200 && a.TotalAcknowledged != a.TotalSubmitted {
				t.Fatalf("wrong outcome %+v", a)
			}
			if _, err := os.Stat(cfg.Ledger.DatabasePath); !os.IsNotExist(err) {
				t.Fatal("unexpected SQLite file")
			}
		})
	}
}

func TestTCPReceiverIndependentlyCountsMixedFrames(t *testing.T) {
	cfg := settings(t)
	receiver := mockserver.NewMockReceiver(mockserver.ReceiverConfig{TCPAddr: "127.0.0.1:0"})
	if err := receiver.Start(); err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()
	addr, err := net.ResolveTCPAddr("tcp", receiver.TCPAddr())
	if err != nil {
		t.Fatal(err)
	}
	cfg.Destination.Transport = "tcp"
	cfg.Destination.Port = addr.Port
	data, err := execute(t, cfg)
	if err != nil {
		t.Fatal(err)
	}
	a := data.Accounting
	if a.TotalAcknowledged != 0 || a.TotalUnknown != 300 || a.TotalDropped != 0 {
		t.Fatalf("TCP claims %+v", a)
	}
	deadline := time.Now().Add(time.Second)
	for receiver.Stats().EventsReceived < 300 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if receiver.Stats().EventsReceived != 300 {
		t.Fatalf("receiver %+v", receiver.Stats())
	}
}

func TestBenchmarkIsolationAndReadback(t *testing.T) {
	cfg := settings(t)
	cfg.Destination.Host = "unused.invalid"
	cfg.Destination.AuthToken = "unused"
	cfg.Simulation.ActiveScenarios = []string{"T1078.004"}
	cfg.Simulation.SuspiciousRatio = 1
	cfg.Simulation.NormalRatio = 0
	cfg.Destination.BatchSizeEvents = 137
	cfg.Destination.BatchFlushTimeoutMs = 1000
	data, err := Benchmark(context.Background(), cfg)
	b := data.Benchmark
	if err != nil || b == nil || !b.Passed || !b.ContentMatch || b.Indexed != 300 || b.Received != 300 || data.ConfigSnapshot.Destination.Host != "127.0.0.1" || data.ConfigSnapshot.Destination.AuthToken != "" {
		t.Fatalf("benchmark %+v %v", b, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	data, err = Benchmark(ctx, cfg)
	if err == nil || data.Benchmark.Passed {
		t.Fatal("cancelled benchmark passed")
	}
}

func TestInvalidSelections(t *testing.T) {
	for _, ids := range [][]string{{"bogus"}, {"T1046", "T1046"}} {
		cfg := settings(t)
		cfg.Simulation.ActiveScenarios = ids
		if _, err := New(cfg); err == nil {
			t.Errorf("accepted %v", ids)
		}
	}
}

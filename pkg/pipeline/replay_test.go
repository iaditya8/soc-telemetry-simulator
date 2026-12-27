package pipeline

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iaditya8/soc-telemetry-simulator/pkg/config"
	"github.com/iaditya8/soc-telemetry-simulator/pkg/replay"
)

func replayConfig(t *testing.T) config.Config {
	t.Helper()
	dir := t.TempDir()
	write := func(path, data string) {
		path = filepath.Join(dir, path)
		if e := os.MkdirAll(filepath.Dir(path), 0700); e != nil {
			t.Fatal(e)
		}
		if e := os.WriteFile(path, []byte(data), 0600); e != nil {
			t.Fatal(e)
		}
	}
	write("datasets/attack_techniques/T1046/demo/data.yml", "mitre_technique: [T1046]\ndatasets:\n - name: test\n   path: sample.log\n   source: demo\n   sourcetype: test:demo")
	write("datasets/attack_techniques/T1046/demo/sample.log", `{"host":"original","time":"2023-05-01T00:00:00.200Z","order":2}
{"host":"original","time":"2023-05-01T00:00:00Z","order":1}
`)
	write("baseline/b.log", "<13>Jan  2 03:04:05 linux normal\n")
	c := config.DefaultConfig()
	c.AttackData.Enabled = true
	c.AttackData.RepoPath = dir
	c.AttackData.Catalog = filepath.Join(dir, "catalog.db")
	c.AttackData.Techniques = []string{"T1046"}
	c.Normal = config.NormalConfig{Mode: "mixed", ImportPath: filepath.Join(dir, "baseline"), Synthetic: 0.5, Imported: 0.5}
	c.Destination.Transport = "mock"
	c.Ledger = config.LedgerConfig{}
	c.Simulation.DurationSeconds = 1
	c.Simulation.TargetEPS = 1000
	c.Replay.Mode = "load"
	if e := replay.Index(t.Context(), c.AttackData, true); e != nil {
		t.Fatal(e)
	}
	return *c
}

func TestReplayLoadAndReconciliation(t *testing.T) {
	c := replayConfig(t)
	r, e := New(c)
	if e != nil {
		t.Fatal(e)
	}
	d, e := r.Execute(t.Context())
	if e != nil {
		t.Fatal(e)
	}
	if d.Accounting.TotalAcknowledged != 1000 || d.Replay.Recorded != 50 || d.Replay.Repeats != 48 || d.Replay.Imported != 475 || d.Replay.Synthetic != 475 {
		t.Fatal(d.Replay, d.Accounting)
	}
	if d.ConfigSnapshot.Normal.ImportPath != "" {
		t.Fatal("history contains import directory")
	}
}

func TestRecordedEnvelopeAndChronology(t *testing.T) {
	c := replayConfig(t)
	type envelope struct {
		Host, Source, Sourcetype string
		Time                     float64
		Event                    json.RawMessage
	}
	var received []envelope
	var mu sync.Mutex
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		dec := json.NewDecoder(r.Body)
		for {
			var m envelope
			if e := dec.Decode(&m); e == io.EOF {
				break
			} else if e != nil {
				t.Error(e)
				break
			}
			if m.Source == "demo" {
				mu.Lock()
				received = append(received, m)
				mu.Unlock()
			}
		}
		io.WriteString(w, `{"code":0}`)
	}))
	defer server.Close()
	u, _ := url.Parse(server.URL)
	c.Destination.Host = u.Hostname()
	c.Destination.Port, _ = strconv.Atoi(u.Port())
	c.Destination.Transport = "hec"
	c.Destination.Path = "/services/collector/event"
	c.Replay.Mode = "detection"
	c.Simulation.TargetEPS = 10
	r, e := New(c)
	if e != nil {
		t.Fatal(e)
	}
	start := time.Now().Unix()
	d, e := r.Execute(t.Context())
	if e != nil {
		t.Fatal(e)
	}
	mu.Lock()
	defer mu.Unlock()
	if d.Replay.Recorded != 2 || len(received) != 2 || received[0].Host != "original" || received[0].Sourcetype != "test:demo" || !strings.Contains(string(received[0].Event), `"order":1`) || int64(received[0].Time) < start {
		t.Fatal(received)
	}
	if diff := received[1].Time - received[0].Time; diff < .199 || diff > .201 {
		t.Fatal(diff)
	}
}

func TestBadSelectionDoesNotFallBackToSynthetic(t *testing.T) {
	c := replayConfig(t)
	c.AttackData.Techniques = []string{"T9999"}
	r, e := New(c)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = r.Execute(t.Context()); e == nil {
		t.Fatal("missing dataset accepted")
	}
	if r.Accounting.Snapshot().TotalGenerated != 0 {
		t.Fatal("generated before preflight")
	}
}

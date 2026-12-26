package web

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestLiveRunMatchesReceiverAndHistory(t *testing.T) {
	s, _ := setupTestServer(t)
	var received atomic.Uint64
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/services/collector/raw" || r.Header.Get("Authorization") != "Splunk test-token" {
			w.WriteHeader(401)
			return
		}
		data, _ := io.ReadAll(r.Body)
		received.Add(uint64(bytes.Count(data, []byte{'\n'})))
		w.WriteHeader(200)
	}))
	defer receiver.Close()
	client := http.Client{Timeout: 6 * time.Second}
	stream, err := client.Get(s.URL() + "/api/live/stream")
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Body.Close()
	payload := fmt.Sprintf(`{"simulation":{"target_eps":201,"duration_seconds":1,"active_scenarios":["T1046"],"normal_ratio":0,"suspicious_ratio":1},"destination":{"transport":"hec","port":%d,"queue_capacity":13,"batch_size_events":30,"auth_token":"test-token"},"ledger":{"enable_sqlite":false}}`, receiver.Listener.Addr().(*net.TCPAddr).Port)
	started, err := client.Post(s.URL()+"/api/run/start", "application/json", strings.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	started.Body.Close()
	if started.StatusCode != 200 {
		t.Fatalf("start %d", started.StatusCode)
	}
	scan := bufio.NewScanner(stream.Body)
	live := false
	completed := false
	for scan.Scan() {
		line := scan.Text()
		if !strings.HasPrefix(line, "data: ") {
			continue
		}
		var pkt LiveTelemetryPacket
		if err := json.Unmarshal([]byte(line[6:]), &pkt); err != nil {
			t.Fatal(err)
		}
		if pkt.State == StateRunning && pkt.TotalAcknowledged > 0 {
			live = true
			if pkt.TotalAcknowledged > received.Load() || pkt.QueueCapacity != 13 || pkt.TotalGenerated < pkt.TotalAcknowledged {
				t.Fatalf("inaccurate live data %+v", pkt)
			}
		}
		if pkt.State == StateCompleted {
			if pkt.Error != "" || pkt.TotalGenerated != 201 || pkt.TotalAcknowledged != received.Load() || pkt.TotalAcknowledged != 201 || pkt.BySource["paloalto"].Generated != 201 || pkt.ByScenario["T1046"] != 201 || pkt.QueueDepth != 0 {
				t.Fatalf("final data %+v", pkt)
			}
			completed = true
			break
		}
	}
	if !live || !completed {
		t.Fatalf("missing live or completed data: %v", scan.Err())
	}
	for _, path := range []string{"/api/config", "/api/history", "/api/reports/download?name=summary.json"} {
		res, err := client.Get(s.URL() + path)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(res.Body)
		res.Body.Close()
		if err != nil || res.StatusCode != 200 || bytes.Contains(raw, []byte("test-token")) || !bytes.Contains(raw, []byte("201")) {
			t.Fatalf("invalid or unsafe response for %s", path)
		}
	}
}

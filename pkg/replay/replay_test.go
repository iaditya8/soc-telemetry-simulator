package replay

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iaditya8/soc-telemetry-simulator/pkg/config"
)

func TestManifests(t *testing.T) {
	for _, data := range []string{
		"mitre_technique: [T1046]\ndatasets:\n - path: /datasets/T1046/x.log\n   sourcetype: syslog",
		"dataset: [https://media.githubusercontent.com/media/splunk/attack_data/master/datasets/T1046/x.log]\nsourcetypes: [syslog]",
	} {
		files, e := parseManifest("datasets/T1046/data.yml", []byte(data))
		if e != nil || len(files) != 1 || files[0].Path != "datasets/T1046/x.log" || files[0].Sourcetype != "syslog" || !contains(files[0].Techniques, "T1046") {
			t.Fatal(files, e)
		}
	}
	files, e := parseManifest("datasets/T1046/metadata.yml", []byte("datasets: [{path: /datasets/../private}]"))
	if e != nil || len(files) != 0 {
		t.Fatal("unsafe paths", files)
	}
}
func TestDecoders(t *testing.T) {
	for _, tc := range []struct {
		kind, input string
		valid, bad  int
	}{
		{"json", "\n{bad}\n{\"eventTime\":\"2024-03-01T01:02:03Z\"}\n", 1, 1},
		{"json", `{"Records":[{"eventTime":"2024-03-01T01:02:03Z"},{"eventTime":"2024-03-01T01:02:04Z"}]}`, 2, 0},
		{"json", "{\"Records\":[\n{\"eventTime\":\"2024-03-01T01:02:03Z\"}\n]}", 1, 0},
		{"json", "[\n{\"time\": \"2024-03-01T01:02:03Z\"},\n{\"time\": \"2024-03-01T01:02:04Z\"}]", 2, 0},
		{"text", "<34>Mar  1 01:02:03 workstation sshd: test\n\ninvalid", 1, 1},
		{"text", "<34>1 2024-03-01T01:02:03Z server sshd 7 - - test", 1, 0},
		{"text", "1,2024/03/01 01:02:03,TRAFFIC\n01-Mar-2024 01:02:03.000 queries", 2, 0},
		{"xml", "<Events>\n<Event>\n<System><EventID>1102</EventID><Computer>dc</Computer><TimeCreated SystemTime='2024-03-01T01:02:03.123Z'/></System>\n</Event>\n</Events>", 1, 0},
	} {
		f := File{}
		e := readRecords(t.Context(), strings.NewReader(tc.input), tc.kind, 2024, &f, func(ev Event) error {
			if ev.At.Year() != 2024 {
				t.Error(ev.At)
			}
			shifted := ev.Shift(ev.At.Add(time.Minute))
			if !decode(shifted, 2024).At.Equal(ev.At.Add(time.Minute)) {
				t.Errorf("time shift: %s", shifted)
			}
			if tc.kind == "xml" {
				data, e := windowsJSON(shifted, ev.At.Add(time.Minute))
				if e != nil || !json.Valid(data) || !strings.Contains(string(data), `"EventID":1102`) || ev.Host != "dc" {
					t.Error(string(data), e)
				}
			}
			return nil
		})
		if e != nil || f.Events != tc.valid || f.Invalid != tc.bad {
			t.Error(tc, f, e)
		}
	}
}
func TestCaptureSchedule(t *testing.T) {
	start := time.Now().UTC()
	c := config.DefaultConfig()
	c.AttackData.Offset = "2s"
	c.AttackData.Delay = "3s"
	s := Stream{cfg: *c, groups: []*capture{{first: start, last: start.Add(8 * time.Second)}, {first: start, last: start}}, Result: &Result{Files: []File{{Path: "a/1"}, {Path: "a/2"}, {Path: "b/1"}}}}
	if e := s.schedule(); e != nil {
		t.Fatal(e)
	}
	for i, want := range []time.Duration{2, 6, 13} {
		s.attack.current = record{file: i, Event: Event{At: start.Add(time.Duration(i%2) * 4 * time.Second)}}
		if s.due() != want*time.Second {
			t.Errorf("%d: got %s", i, s.due())
		}
	}
}
func TestDiscoveryAndEvidence(t *testing.T) {
	const token = "local-test"
	t.Setenv("SPECTRA_API_TOKEN", token)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token || r.Method != "GET" {
			t.Error("bad authorization or method")
		}
		switch r.URL.Path {
		case "/api/v1/rules":
			fmt.Fprintf(w, `{"items":[{"id":"r%s","name":"name","mitre_technique":"T1046","yaml_definition":"detection: {condition: selection}"}],"total_pages":2}`, r.URL.Query().Get("page"))
		case "/api/v1/events":
			fmt.Fprint(w, `{"items":[{"event_id":"test","raw":"log"}]}`)
		case "/api/v1/alerts":
			fmt.Fprint(w, `{"items":[{"id":"a","rule_id":"r1","raw_event":{"event_id":"test"}},{"id":"b","rule_id":"r2","raw_event":{"event_id":"other"}}]}`)
		default:
			t.Error("unexpected request")
		}
	}))
	defer server.Close()
	c := config.DefaultConfig()
	c.Spectra.API = server.URL
	c.Sigma.Discovery = "api"
	c.Validation.VerifyAlerts = true
	result, e := Assess(t.Context(), *c, []File{{Path: "p", Techniques: []string{"T1046"}}}, "sha")
	if e != nil || len(result.Rules) != 2 || len(result.Warnings) == 0 {
		t.Fatal(result, e)
	}
	for i := range result.Rules {
		result.Rules[i].Replay = "acknowledged"
	}
	s := Stream{cfg: *c, Result: result, evidence: &evidence{}}
	s.evidence.track("p", []byte("log"))
	complete, e := s.check(context.Background(), time.Now(), time.Now())
	if e != nil || complete || result.Rules[0].AlertID != "a" || result.Rules[1].Alert != "unverified" {
		t.Fatal(result, e)
	}
	dir := t.TempDir()
	if e = result.Write(dir); e != nil {
		t.Fatal(e)
	}
	for _, ext := range []string{"json", "md", "csv", "html"} {
		b, e := os.ReadFile(filepath.Join(dir, "coverage."+ext))
		if e != nil || strings.Contains(string(b), token) {
			t.Error(ext, e)
		}
	}
}

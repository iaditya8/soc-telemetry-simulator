package replay

import (
	"encoding/binary"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/iaditya8/soc-telemetry-simulator/pkg/config"
)

func TestEvidenceLimitPreservesAmbiguity(t *testing.T) {
	e := evidence{hashes: make(map[[32]byte]string, maxEvidenceDigests)}
	raw := []byte("shared event")
	e.track("first", raw)
	for i := 1; i < maxEvidenceDigests; i++ {
		var h [32]byte
		binary.LittleEndian.PutUint64(h[:], uint64(i))
		e.hashes[h] = "first"
	}
	e.track("second", raw)
	if e.limited || e.hashes[digest(raw)] != "" {
		t.Fatal("a shared digest must remain ambiguous even at capacity")
	}
	e.track("second", []byte("new event"))
	if !e.limited || len(e.hashes) != maxEvidenceDigests {
		t.Fatal("a new digest beyond capacity must signal incomplete coverage")
	}
}

func TestSpectraAlertEvidence(t *testing.T) {
	const (
		direct  = `"raw_event":{"event_id":"current"}`
		grouped = `"event_count":2,"raw_event":{"event_id":"previous","raw":"previous run"}`
		link    = `[{"alert_id":"a","rule_id":"r","suppressed":true}]`
	)
	for _, tc := range []struct {
		name, rule, sample, matches string
		verified                    bool
	}{
		{"file rule", `"rule_id":null,"rule_ref":"r"`, direct, "null", true},
		{"empty rule ID", `"rule_id":"","rule_ref":"r"`, `"raw_event":{"raw":"log"}`, "null", true},
		{"prefer rule ID", `"rule_id":"r","rule_ref":"slug"`, direct, "null", true},
		{"conflicting rule ID", `"rule_id":"other","rule_ref":"r"`, direct, link, false},
		{"missing ID", `"rule_name":"r"`, direct, link, false},
		{"grouped event", `"rule_ref":"r"`, grouped, link, true},
		{"JSON string", `"rule_ref":"r"`, grouped, `"[{\"alert_id\":\"a\",\"rule_id\":\"r\"}]"`, true},
		{"ClickHouse grouped event", `"rule_ref":"r"`, grouped, `"[map[alert_id:a event_count:2 matched_fields:map[action:clear source_type:windows] rule_id:r rule_name:Audit log cleared suppressed:true]]"`, true},
		{"multiple rules", `"rule_ref":"r"`, grouped, `"[map[alert_id:b rule_id:x] map[alert_id:a rule_id:r]]"`, true},
		{"different pairs", `"rule_ref":"r"`, grouped, `"[map[alert_id:a rule_id:x] map[alert_id:b rule_id:r]]"`, false},
		{"ambiguous map", `"rule_ref":"r"`, grouped, `"[map[alert_id:a rule_id:r rule_id:x]]"`, false},
		{"duplicated alert ID", `"rule_ref":"r"`, grouped, `"[map[alert_id:a alert_id:b rule_id:r]]"`, false},
		{"nested field is not a link", `"rule_ref":"r"`, grouped, `"[map[alert_id:a matched_fields:map[action:clear rule_id:r user:demo] suppressed:true]]"`, false},
		{"nested rule and real link", `"rule_ref":"r"`, grouped, `"[map[alert_id:a matched_fields:map[action:clear rule_id:x user:demo] rule_id:r]]"`, true},
		{"unrelated alert", `"rule_ref":"r"`, grouped, `[{"alert_id":"b","rule_id":"r"}]`, false},
		{"stale sample alone", `"rule_ref":"r"`, grouped, "null", false},
		{"stale event with identical payload", `"rule_ref":"r"`, `"raw_event":{"event_id":"previous","raw":"log"}`, "null", false},
		{"older ID-less sample", `"rule_ref":"r"`, `"first_seen_at":"2021-01-01T00:00:00Z","raw_event":{"raw":"log"}`, "null", false},
		{"current link despite older sample", `"rule_ref":"r"`, `"first_seen_at":"2021-01-01T00:00:00Z","raw_event":{"event_id":"previous","raw":"log"}`, link, true},
		{"unindexed sample from same file", `"rule_ref":"r"`, `"raw_event":{"raw":"unindexed"}`, "null", false},
		{"malformed enrichment", `"rule_ref":"r"`, grouped, `"alert_id:a rule_id:r"`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("SPECTRA_API_TOKEN", "local-test")
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/api/v1/events":
					fmt.Fprintf(w, `{"items":[{"event_id":"current","raw":"log","enrichments":{"matched_rules":%s}},{"raw":"unrelated","enrichments":{"matched_rules":%s}}]}`, tc.matches, link)
				case "/api/v1/alerts":
					fmt.Fprintf(w, `{"items":[{"id":"a",%s,%s}]}`, tc.rule, tc.sample)
				default:
					t.Errorf("unexpected request %s", r.URL.Path)
				}
			}))
			defer server.Close()
			cfg := config.DefaultConfig()
			cfg.Spectra.API = server.URL
			cfg.Validation.VerifyAlerts = true
			row := Coverage{Rule: Rule{ID: "r", Status: "ready"}, File: "capture", Replay: "acknowledged", Alert: "unverified"}
			s := Stream{cfg: *cfg, Result: &Result{Rules: []Coverage{row}}, evidence: &evidence{}}
			s.evidence.track("capture", []byte("log"))
			s.evidence.track("capture", []byte("unindexed"))
			now := time.Now()
			complete, err := s.check(t.Context(), now.Add(-time.Minute), now)
			got := s.Result.Rules[0]
			if err != nil || complete != tc.verified || (got.Alert == "verified") != tc.verified || (got.AlertID == "a") != tc.verified {
				t.Fatalf("complete=%v, alert=%q, id=%q, err=%v", complete, got.Alert, got.AlertID, err)
			}
		})
	}
}

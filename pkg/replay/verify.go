package replay

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"time"

	"github.com/iaditya8/soc-telemetry-simulator/pkg/ledger"
)

// Only payload digests are kept, never original user logs or authentication material.
type evidence struct {
	hashes  map[[32]byte]string
	limited bool
}

const maxEvidenceDigests = 250000

// HEC may re-encode a JSON object while preserving its content.
func digest(raw []byte) [32]byte {
	raw = bytes.TrimSpace(raw)
	if len(raw) > 0 && raw[0] == '{' && json.Valid(raw) {
		var obj map[string]any
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.UseNumber()
		if decoder.Decode(&obj) == nil {
			if data, err := json.Marshal(obj); err == nil {
				raw = data
			}
		}
	}
	return sha256.Sum256(raw)
}

func (e *evidence) track(path string, raw []byte) {
	if e.hashes == nil {
		e.hashes = map[[32]byte]string{}
	}
	h := digest(raw)
	prev, known := e.hashes[h]
	if !known && len(e.hashes) >= maxEvidenceDigests {
		e.limited = true
		return
	}
	if known && prev != path {
		path = ""
	}
	e.hashes[h] = path
}

type stored struct {
	ID, Raw     string
	EventID     string `json:"event_id"`
	Enrichments struct {
		Matches json.RawMessage `json:"matched_rules"`
	} `json:"enrichments"`
}
type alert struct {
	ID        string
	RuleID    string `json:"rule_id"`
	RuleRef   string `json:"rule_ref"`
	FirstSeen string `json:"first_seen_at"`
	Raw       stored `json:"raw_event"`
}

// A grouped alert may retain an earlier sample with the same payload.
// Never let a digest override an explicit event identity or an older sample.
func (a alert) sampleFile(start time.Time, byID map[string]string, byDigest map[[32]byte]string) string {
	if a.Raw.EventID != "" {
		return byID[a.Raw.EventID]
	}
	if a.Raw.ID != "" {
		return byID[a.Raw.ID]
	}
	if a.Raw.Raw == "" {
		return ""
	}
	if a.FirstSeen != "" {
		first, err := time.Parse(time.RFC3339Nano, a.FirstSeen)
		if err != nil || first.Before(start) {
			return ""
		}
	}
	return byDigest[digest([]byte(a.Raw.Raw))]
}

type alertLink struct {
	AlertID string `json:"alert_id"`
	RuleID  string `json:"rule_id"`
}

// Spectra keeps the first sample on grouped alerts. Subsequent events carry
// their own links to the same alert in enrichments.matched_rules.
func matchedRules(raw json.RawMessage) []alertLink {
	if len(raw) == 0 {
		return nil
	}
	if raw[0] == '"' {
		var value string
		if json.Unmarshal(raw, &value) != nil {
			return nil
		}
		if strings.HasPrefix(value, "[map[") {
			return mapLinks(value)
		}
		raw = []byte(value)
	}
	var links []alertLink
	if json.Unmarshal(raw, &links) != nil {
		return nil
	}
	return links
}

// The ClickHouse adapter can stringify a Go slice of maps. Only accept
// unambiguous pairs within one entry, never IDs from different rules.
func mapLinks(value string) []alertLink {
	if !strings.HasSuffix(value, "]]") {
		return nil
	}
	// Skip nested values such as matched_fields, which can contain their
	// own rule_id keys or lists of maps.
	var outer strings.Builder
	depth := 0
	for _, ch := range value {
		if ch == '[' {
			depth++
			if depth == 3 {
				outer.WriteString("[]")
			}
		}
		if depth <= 2 {
			outer.WriteRune(ch)
		}
		if ch == ']' {
			depth--
			if depth < 0 {
				return nil
			}
		}
	}
	if depth != 0 {
		return nil
	}
	entries := strings.TrimSuffix(strings.TrimPrefix(outer.String(), "[map["), "]]")
	var links []alertLink
	for entry := range strings.SplitSeq(entries, "] map[") {
		fields, ok := strings.CutPrefix(entry, "alert_id:")
		if !ok || strings.Contains(fields, " alert_id:") || strings.Count(fields, " rule_id:") != 1 {
			continue
		}
		alertID, _, _ := strings.Cut(fields, " ")
		_, tail, _ := strings.Cut(fields, " rule_id:")
		ruleID, _, _ := strings.Cut(tail, " ")
		if alertID != "" && ruleID != "" {
			links = append(links, alertLink{alertID, ruleID})
		}
	}
	return links
}

func (s *Stream) Finish(ctx context.Context, a ledger.AccountingSnapshot, start, end time.Time) error {
	for i := range s.Result.Rules {
		r := &s.Result.Rules[i]
		x := a.BySourceFamily["recorded:"+r.File]
		switch {
		case x.Generated == 0:
		case x.Acknowledged == x.Generated:
			r.Replay = "acknowledged"
		case x.Unknown == x.Generated:
			r.Replay = "submitted"
		default:
			r.Replay = "partial"
		}
	}
	if s.evidence == nil || ctx.Err() != nil {
		return nil
	}
	if s.evidence.limited {
		s.Result.Warnings = append(s.Result.Warnings, "verification digest limit reached, coverage incomplete")
	}
	timeout, _ := time.ParseDuration(s.cfg.Validation.Timeout)
	vctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	for {
		complete, e := s.check(vctx, start, end)
		if e != nil {
			return e
		}
		if complete {
			return nil
		}
		select {
		case <-vctx.Done():
			s.Result.Warnings = append(s.Result.Warnings, "verification timed out with unresolved evidence")
			return vctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
}
func (s *Stream) check(ctx context.Context, start, end time.Time) (bool, error) {
	if s.evidence == nil {
		return false, errors.New("verification disabled")
	}
	window := url.Values{"start_time": {start.UTC().Format(time.RFC3339Nano)}, "end_time": {end.UTC().Format(time.RFC3339Nano)}}
	indexed := map[string]bool{}
	byID := map[string]string{}
	byDigest := map[[32]byte]string{}
	type linkedCapture struct {
		alertLink
		file string
	}
	linked := map[linkedCapture]bool{}
	s.Result.WindowEvents = 0
	err := pages(ctx, s.cfg.Spectra, "events", window, func(ev stored) error {
		s.Result.WindowEvents++
		h := digest([]byte(ev.Raw))
		if file := s.evidence.hashes[h]; file != "" && ev.Raw != "" {
			indexed[file] = true
			if !s.cfg.Validation.VerifyAlerts {
				return nil
			}
			byDigest[h] = file
			for _, link := range matchedRules(ev.Enrichments.Matches) {
				if link.AlertID != "" && link.RuleID != "" {
					linked[linkedCapture{link, file}] = true
				}
			}
			for _, id := range []string{ev.ID, ev.EventID} {
				if id != "" {
					byID[id] = file
				}
			}
		}
		return nil
	})
	if err != nil {
		return false, err
	}
	s.Result.BaselineAlerts = 0
	if s.cfg.Validation.VerifyAlerts {
		// Deduplicated alerts may have been updated rather than created. A rule ID
		// and an indexed event identity are both required even inside the time window.
		window.Set("end_time", time.Now().UTC().Format(time.RFC3339Nano))
		err = pages(ctx, s.cfg.Spectra, "alerts", window, func(a alert) error {
			if s.cfg.AttackData.Mode == "baseline" {
				s.Result.BaselineAlerts++
			}
			ruleID := a.RuleID
			if ruleID == "" {
				ruleID = a.RuleRef
			}
			if a.ID == "" || ruleID == "" {
				return nil
			}
			file := a.sampleFile(start, byID, byDigest)
			for i := range s.Result.Rules {
				r := &s.Result.Rules[i]
				if r.Rule.ID != ruleID || !indexed[r.File] || r.Replay == "skipped" || r.Rule.Status != "ready" {
					continue
				}
				if r.File == file || linked[linkedCapture{alertLink{a.ID, ruleID}, r.File}] {
					r.Alert = "verified"
					r.AlertID = a.ID
				}
			}
			return nil
		})
		if err != nil {
			return false, err
		}
	}
	complete := s.Result.WindowEvents > 0
	for i := range s.Result.Rules {
		r := &s.Result.Rules[i]
		if indexed[r.File] {
			r.Indexed = "observed"
		}
		if r.Replay != "skipped" && r.Rule.Status == "ready" && (r.Indexed != "observed" || s.cfg.Validation.VerifyAlerts && r.Alert != "verified") {
			complete = false
		}
	}
	return complete, nil
}

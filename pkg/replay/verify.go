package replay

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/url"
	"time"

	"github.com/iaditya8/soc-telemetry-simulator/pkg/ledger"
)

// Only payload digests are kept, never original user logs or authentication material.
type evidence struct {
	hashes  map[[32]byte]string
	limited bool
}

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
	if len(e.hashes) >= 250000 {
		e.limited = true
		return
	}
	h := digest(raw)
	if prev, known := e.hashes[h]; known && prev != path {
		path = ""
	}
	e.hashes[h] = path
}

type stored struct {
	ID, Raw string
	EventID string `json:"event_id"`
}
type alert struct {
	ID     string
	RuleID string `json:"rule_id"`
	Raw    stored `json:"raw_event"`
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
	lookup := func(raw string) string { return s.evidence.hashes[digest([]byte(raw))] }
	s.Result.WindowEvents = 0
	err := pages(ctx, s.cfg.Spectra, "events", window, func(ev stored) error {
		s.Result.WindowEvents++
		if file := lookup(ev.Raw); file != "" {
			indexed[file] = true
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
			file := lookup(a.Raw.Raw)
			if file == "" {
				file = byID[a.Raw.EventID]
			}
			if file == "" {
				file = byID[a.Raw.ID]
			}
			for i := range s.Result.Rules {
				r := &s.Result.Rules[i]
				if a.ID != "" && indexed[file] && r.Rule.ID == a.RuleID && r.File == file && r.Replay != "skipped" && r.Rule.Status == "ready" {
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

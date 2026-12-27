package replay

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/iaditya8/soc-telemetry-simulator/pkg/config"
)

// Windows events enter Spectra's Windows parser through its supported JSON
// representation. Keep the XML for fields that have no JSON equivalent.
func windowsJSON(raw []byte, at time.Time) ([]byte, error) {
	var w struct {
		ID       int    `xml:"System>EventID"`
		Computer string `xml:"System>Computer"`
		Channel  string `xml:"System>Channel"`
		Record   string `xml:"System>EventRecordID"`
		Provider struct {
			Name string `xml:"Name,attr"`
		} `xml:"System>Provider"`
		Data []struct {
			Name  string `xml:"Name,attr"`
			Value string `xml:",chardata"`
		} `xml:"EventData>Data"`
	}
	if e := xml.Unmarshal(raw, &w); e != nil {
		return nil, e
	}
	if w.ID == 0 {
		return nil, errors.New("missing Windows event ID")
	}
	fields := map[string]string{}
	for _, d := range w.Data {
		if d.Name != "" {
			fields[d.Name] = d.Value
		}
	}
	dec := xml.NewDecoder(strings.NewReader(string(raw)))
	inUser := false
	var key string
	for {
		t, e := dec.Token()
		if e != nil {
			break
		}
		switch token := t.(type) {
		case xml.StartElement:
			if token.Name.Local == "UserData" {
				inUser = true
			}
			key = token.Name.Local
		case xml.CharData:
			if inUser && strings.TrimSpace(string(token)) != "" {
				fields[key] = string(token)
			}
		case xml.EndElement:
			if token.Name.Local == "UserData" {
				inUser = false
			}
		}
	}
	return json.Marshal(map[string]any{"EventID": w.ID, "Computer": w.Computer, "Channel": w.Channel, "provider_name": w.Provider.Name, "EventRecordID": w.Record, "EventData": fields, "timestamp": at.UTC().Format(time.RFC3339Nano), "original_xml": string(raw)})
}

// The optional tester is an operator-installed Spectra binary, never a path
// taken from a dataset or HTTP request. Only aggregate rule IDs leave this step.
func offline(ctx context.Context, c config.Config, root *os.Root, f File) (map[string]int, error) {
	if f.Bytes > 16<<20 {
		return nil, errors.New("over offline test size limit")
	}
	var events []Event
	e := scan(ctx, root, &f, 0, func(ev Event) error {
		ev.Raw = append([]byte(nil), ev.Raw...)
		events = append(events, ev)
		return nil
	})
	if e != nil {
		return nil, e
	}
	sort.SliceStable(events, func(i, j int) bool { return events[i].At.Before(events[j].At) })
	out, e := os.CreateTemp("", "spectra-*.log")
	if e != nil {
		return nil, e
	}
	defer os.Remove(out.Name())
	defer out.Close()
	for _, ev := range events {
		raw := ev.Raw
		if c.Replay.SpectraWindows && (f.Format == "xml" || f.Format == "evtx") {
			raw, e = windowsJSON(raw, ev.At)
			if e != nil {
				return nil, e
			}
		}
		if _, e = out.Write(append(raw, '\n')); e != nil {
			return nil, e
		}
	}
	if e = out.Close(); e != nil {
		return nil, e
	}
	path, e := filepath.Abs(c.Sigma.Tester)
	if e != nil {
		return nil, e
	}
	rules, e := filepath.Abs(c.Sigma.RulesPath)
	if e != nil {
		return nil, e
	}
	cmd := exec.CommandContext(ctx, path, "-rules", rules, "-events", out.Name(), "-json")
	cmd.Dir = filepath.Dir(rules)
	b, e := cmd.Output()
	if e != nil {
		return nil, fmt.Errorf("rule tester failed for %s: %w", f.Path, e)
	}
	var res struct {
		Total   int `json:"total_events"`
		Matches []struct {
			Rule string `json:"rule_id"`
		}
	}
	if json.Unmarshal(b, &res) != nil || res.Total != len(events) {
		return nil, errors.New("incomplete tester response")
	}
	counts := map[string]int{}
	for _, m := range res.Matches {
		counts[m.Rule]++
	}
	return counts, nil
}

func evaluate(ctx context.Context, c config.Config, files []File, r *Result) error {
	if _, e := os.Stat(c.Sigma.Tester); e != nil {
		return e
	}
	root, e := os.OpenRoot(c.AttackData.RepoPath)
	if e != nil {
		return e
	}
	defer root.Close()
	lookup := map[string]File{}
	for _, f := range files {
		lookup[f.Path] = f
	}
	cache := map[string]map[string]int{}
	for i := range r.Rules {
		row := &r.Rules[i]
		if row.Rule.Origin != "disk" && row.Rule.Origin != "api-file" || row.Rule.Status != "ready" {
			continue
		}
		candidates := append([]string{}, row.Candidates...)
		sort.SliceStable(candidates, func(i, j int) bool { return lookup[candidates[i]].Bytes < lookup[candidates[j]].Bytes })
		tried := 0
		for _, path := range candidates {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			f := lookup[path]
			if len(c.AttackData.Files) > 0 && !contains(c.AttackData.Files, path) || f.Issue != "" || !sourceFits(row.Rule, f) {
				continue
			}
			if c.AttackData.Mode == "single" && (len(c.AttackData.Techniques) != 1 || !contains(f.Techniques, c.AttackData.Techniques[0])) {
				continue
			}
			if tried >= 8 {
				break
			}
			tried++
			counts, ok := cache[path]
			if !ok {
				counts, e = offline(ctx, c, root, f)
				if e != nil {
					r.Warnings = append(r.Warnings, "offline test unavailable for "+path)
					counts = nil
				}
				cache[path] = counts
			}
			if counts == nil {
				if row.Offline == "" {
					row.Offline = "unavailable"
				}
				continue
			}
			if row.Offline == "" || row.Offline == "unavailable" {
				row.File = path
			}
			if n := counts[row.Rule.ID]; n > 0 {
				row.File = path
				row.Offline = fmt.Sprintf("%d matches", n)
				if n == 1 {
					row.Offline = "1 match"
				}
				row.Match = "offline match"
				break
			}
			row.Offline = "no match"
		}
	}
	return nil
}

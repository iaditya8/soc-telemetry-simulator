package replay

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/iaditya8/soc-telemetry-simulator/pkg/config"
	"gopkg.in/yaml.v3"
)

type Rule struct {
	ID, Name, Type, Origin, Status string
	Revision                       int
	Techniques                     []string
	Logsource                      map[string]string
	Detection                      map[string]any `json:"-"`
}
type Coverage struct {
	Offline                                      string
	Rule                                         Rule
	Candidates                                   []string
	File, Match, Replay, Indexed, Alert, AlertID string
}
type Result struct {
	WindowEvents                           int
	BeforeEvents, BeforeAlerts             int
	Revision                               string
	Expected                               int
	Warnings                               []string
	Rules                                  []Coverage
	Files                                  []File
	Recorded, Imported, Synthetic, Repeats uint64
	BaselineAlerts                         int
	Timing                                 string
}
type definition struct {
	ID, Title string
	Tags      []string
	Logsource map[string]string
	Detection map[string]any
}
type apiRule struct {
	ID, Name   string
	Type       string `json:"rule_type"`
	Definition string `json:"yaml_definition"`
	Technique  string `json:"mitre_technique"`
	Enabled    *bool  `json:"is_enabled"`
	Compile    string `json:"compile_status"`
	Revision   int
	Compiled   int  `json:"compiled_revision"`
	Static     bool `json:"is_file_rule"`
}

func parseRule(a apiRule, origin string) (Rule, error) {
	var d definition
	e := yaml.Unmarshal([]byte(a.Definition), &d)
	if a.ID == "" {
		a.ID = d.ID
	}
	if a.Name == "" {
		a.Name = d.Title
	}
	if a.ID == "" {
		return Rule{}, errors.New("missing rule ID")
	}
	if a.Type == "" {
		a.Type = "sigma"
	}
	r := Rule{ID: a.ID, Name: a.Name, Type: a.Type, Revision: a.Revision, Origin: origin, Logsource: d.Logsource, Detection: d.Detection, Status: "ready"}
	if e != nil || len(d.Detection) == 0 {
		r.Status = "manual review"
	}
	if a.Compile != "" && a.Compile != "active" {
		r.Status = a.Compile
	}
	if a.Compile == "active" && a.Compiled != 0 && a.Compiled != a.Revision {
		r.Status = "stale revision"
	}
	if a.Enabled != nil && !*a.Enabled {
		r.Status = "disabled"
	}
	for _, s := range append(d.Tags, a.Technique) {
		for _, id := range tid.FindAllString(strings.ToUpper(s), -1) {
			if !contains(r.Techniques, id) {
				r.Techniques = append(r.Techniques, id)
			}
		}
	}
	return r, nil
}
func pages[T any](ctx context.Context, s config.SpectraConfig, endpoint string, q url.Values, fn func(T) error) error {
	return query(ctx, s, endpoint, q, fn, nil)
}

func query[T any](ctx context.Context, s config.SpectraConfig, endpoint string, q url.Values, fn func(T) error, count *int) error {
	base, e := url.Parse(s.API)
	if e != nil || base.Host == "" || base.User != nil || base.RawQuery != "" || base.Fragment != "" || (base.Scheme != "https" && !(base.Scheme == "http" && (base.Hostname() == "localhost" || base.Hostname() == "127.0.0.1" || base.Hostname() == "::1"))) {
		return errors.New("Spectra requires HTTPS or loopback HTTP and no embedded credentials")
	}
	token := os.Getenv(s.TokenEnv)
	if token == "" {
		return fmt.Errorf("missing Spectra token in %s", s.TokenEnv)
	}
	client := &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for page := 1; ; page++ {
		q.Set("page", strconv.Itoa(page))
		if count != nil {
			q.Set("page_size", "1")
		} else {
			q.Set("page_size", "100")
		}
		req, e := http.NewRequestWithContext(ctx, "GET", base.JoinPath("api/v1", endpoint).String()+"?"+q.Encode(), nil)
		if e != nil {
			return e
		}
		req.Header.Set("Authorization", "Bearer "+token)
		resp, e := client.Do(req)
		if e != nil {
			return e
		}
		var res struct {
			Hits  int `json:"total_hits"`
			Rows  int `json:"total"`
			Items []T
			Total int  `json:"total_pages"`
			Next  bool `json:"has_next"`
		}
		e = json.NewDecoder(io.LimitReader(resp.Body, 32<<20)).Decode(&res)
		resp.Body.Close()
		if resp.StatusCode != 200 {
			return fmt.Errorf("%s API returned %d", endpoint, resp.StatusCode)
		}
		if e != nil || res.Items == nil {
			return fmt.Errorf("invalid Spectra %s page %d", endpoint, page)
		}
		if count != nil {
			*count = max(res.Hits, res.Rows)
			return nil
		}
		for _, v := range res.Items {
			if e = fn(v); e != nil {
				return e
			}
		}
		if page >= res.Total && !res.Next {
			return nil
		}
		if len(res.Items) == 0 || page > 100000 {
			return errors.New("incomplete API pagination")
		}
	}
}
func Discover(ctx context.Context, c config.Config) (map[string]Rule, []string, error) {
	s := c.Sigma
	rules := map[string]Rule{}
	var warnings []string
	add := func(a apiRule, origin string) error {
		r, e := parseRule(a, origin)
		if e != nil {
			return e
		}
		if old, ok := rules[r.ID]; ok {
			if old.Origin == origin {
				return fmt.Errorf("duplicate rule ID %s", r.ID)
			}
			if old.Name != r.Name || fmt.Sprint(old.Detection) != fmt.Sprint(r.Detection) {
				warnings = append(warnings, "definition differs for "+r.ID)
			}
		}
		rules[r.ID] = r
		return nil
	}
	switch s.Discovery {
	case "disk", "hybrid", "api", "export":
	default:
		return nil, nil, errors.New("invalid sigma.discovery")
	}
	if s.Discovery == "disk" || s.Discovery == "hybrid" {
		e := filepath.WalkDir(s.RulesPath, func(path string, d fs.DirEntry, e error) error {
			if e != nil {
				return e
			}
			if d.IsDir() && d.Name() == "staged" {
				return fs.SkipDir
			}
			if !d.Type().IsRegular() || !contains([]string{".yaml", ".yml"}, filepath.Ext(path)) || contains([]string{"sigma_mapping.yml", "sigmahq_manifest.yml"}, d.Name()) {
				return nil
			}
			data, e := os.ReadFile(path)
			if e != nil {
				return e
			}
			if e = add(apiRule{Definition: string(data)}, "disk"); e != nil {
				warnings = append(warnings, d.Name()+": "+e.Error())
			}
			return nil
		})
		if e != nil {
			if s.Discovery == "disk" || !os.IsNotExist(e) {
				return nil, nil, e
			}
			warnings = append(warnings, "local rules directory unavailable")
		}
	}
	if s.Discovery == "export" || s.Discovery == "hybrid" && s.Export != "" {
		data, e := os.ReadFile(s.Export)
		if e != nil {
			return nil, nil, e
		}
		var list []apiRule
		if bytes.HasPrefix(bytes.TrimSpace(data), []byte("[")) {
			e = json.Unmarshal(data, &list)
		} else {
			var page struct {
				Items []apiRule
				Total int
			}
			e = json.Unmarshal(data, &page)
			list = page.Items
			if page.Total > len(list) {
				warnings = append(warnings, "partial rules export")
			}
		}
		if e != nil {
			return nil, nil, e
		}
		for _, a := range list {
			if e = add(a, "export"); e != nil {
				return nil, nil, e
			}
		}
	}
	if s.Discovery == "api" || s.Discovery == "hybrid" && c.Spectra.API != "" {
		e := pages(ctx, c.Spectra, "rules", url.Values{"include_file_rules": {"true"}}, func(a apiRule) error {
			if a.Static {
				return add(a, "api-file")
			}
			return add(a, "api-runtime")
		})
		if e != nil {
			return nil, nil, e
		}
	}
	if s.Expected > 0 && len(rules) != s.Expected {
		warnings = append(warnings, fmt.Sprintf("inventory contains %d of %d expected rules", len(rules), s.Expected))
	}
	if len(rules) == 0 {
		return nil, nil, errors.New("no rules discovered: configure sigma.rules_path, export_path or Spectra API")
	}
	return rules, warnings, nil
}

func Assess(ctx context.Context, c config.Config, files []File, rev string) (*Result, error) {
	rules, warnings, e := Discover(ctx, c)
	if e != nil {
		return nil, e
	}
	overrides := map[string]string{}
	if c.Sigma.Overrides != "" {
		b, e := os.ReadFile(c.Sigma.Overrides)
		if e != nil {
			return nil, e
		}
		if e = yaml.Unmarshal(b, &overrides); e != nil {
			return nil, e
		}
	}
	result := &Result{Revision: rev, Expected: c.Sigma.Expected, Warnings: warnings, Timing: c.Replay.TimestampMode}
	for _, id := range keys(rules) {
		r := rules[id]
		row := Coverage{Rule: r, Match: "missing", Replay: "skipped", Indexed: "unverified", Alert: "unverified"}
		for _, f := range files {
			match := overrides[id] == f.Path
			if overrides[id] == "" {
				for _, tech := range r.Techniques {
					if contains(f.Techniques, tech) {
						match = true
						break
					}
				}
			}
			if !match {
				continue
			}
			row.Candidates = append(row.Candidates, f.Path)
			if row.File == "" {
				row.Match = "format mismatch"
			}
			if f.Issue != "" || !sourceFits(r, f) {
				continue
			}
			if row.File == "" || contains(c.AttackData.Files, f.Path) {
				row.File = f.Path
				row.Match = "candidate"
				if overrides[id] != "" {
					row.Match = "manual mapping"
				}
			}
		}
		result.Rules = append(result.Rules, row)
	}
	if c.Sigma.Tester != "" {
		if err := evaluate(ctx, c, files, result); err != nil {
			return nil, err
		}
	}
	return result, nil
}
func sourceFits(r Rule, f File) bool {
	source := strings.ToLower(f.Sourcetype + " " + f.Source + " " + f.Path)
	windows := strings.Contains(source, "winevent") || strings.Contains(source, "sysmon") || strings.Contains(source, "windows")
	switch r.Logsource["product"] {
	case "windows":
		if !windows {
			return false
		}
	case "linux":
		if windows {
			return false
		}
	}
	switch r.Logsource["service"] {
	case "security", "system":
		if !strings.Contains(source, r.Logsource["service"]) {
			return false
		}
	}
	switch r.Logsource["category"] {
	case "firewall":
		return strings.Contains(source, "firewall") || strings.Contains(source, "pan:") || strings.Contains(source, "forti")
	case "webserver":
		return strings.Contains(source, "access") || strings.Contains(source, "iis") || strings.Contains(source, "web") || strings.Contains(source, "http")
	}
	return true
}

package replay

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"html/template"
	"os"
	"path/filepath"
	"strings"

	"github.com/iaditya8/soc-telemetry-simulator/pkg/config"
)

func CoverageReport(ctx context.Context, c config.Config) error {
	files, rev, e := Catalog(c.AttackData.Catalog)
	if e != nil {
		return e
	}
	result, e := Assess(ctx, c, files, rev)
	if e != nil {
		return e
	}
	fmt.Println(result.Summary())
	for _, w := range result.Warnings {
		fmt.Println(w)
	}
	return result.Write(c.Ledger.ReportOutputDir)
}
func (r *Result) Summary() string {
	matched, available, offline, played, indexed, verified := 0, 0, 0, 0, 0, 0
	for _, x := range r.Rules {
		if len(x.Candidates) > 0 {
			matched++
		}
		if x.File != "" {
			available++
		}
		if x.Match == "offline match" {
			offline++
		}
		if x.Replay == "acknowledged" || x.Replay == "submitted" {
			played++
		}
		if x.Indexed == "observed" {
			indexed++
		}
		if x.Alert == "verified" {
			verified++
		}
	}
	return fmt.Sprintf("%d rules · %d matched · %d candidates selected · %d offline matches · %d replayed · %d with indexed evidence · %d verified alerts", len(r.Rules), matched, available, offline, played, indexed, verified)
}
func (r *Result) Write(dir string) error {
	if dir == "" {
		return nil
	}
	if e := os.MkdirAll(dir, 0700); e != nil {
		return e
	}
	data, e := json.MarshalIndent(r, "", "  ")
	if e != nil {
		return e
	}
	if e = os.WriteFile(filepath.Join(dir, "coverage.json"), data, 0600); e != nil {
		return e
	}
	rows := [][]string{{"ID", "Rule", "Revision", "Status", "Techniques", "Match", "Recording", "Offline", "Replay", "Indexed", "Alert", "Evidence"}}
	for _, x := range r.Rules {
		row := []string{x.Rule.ID, x.Rule.Name, fmt.Sprint(x.Rule.Revision), x.Rule.Status, strings.Join(x.Rule.Techniques, ", "), x.Match, x.File, x.Offline, x.Replay, x.Indexed, x.Alert, x.AlertID}
		for i, s := range row {
			if strings.HasPrefix(s, "=") || strings.HasPrefix(s, "+") || strings.HasPrefix(s, "-") || strings.HasPrefix(s, "@") {
				row[i] = "'" + s
			}
		}
		rows = append(rows, row)
	}
	var csvBuf, md, html bytes.Buffer
	if e = csv.NewWriter(&csvBuf).WriteAll(rows); e != nil {
		return e
	}
	fmt.Fprintf(&md, "# Spectra detection coverage\n\n%s\n\n%s · %s\n\n", r.Summary(), r.Timing, r.Revision)
	for _, w := range r.Warnings {
		fmt.Fprintln(&md, template.HTMLEscapeString(w))
	}
	fmt.Fprintln(&md)
	for i, row := range rows {
		for _, s := range row {
			fmt.Fprintf(&md, "| %s ", strings.NewReplacer("|", "\\|", "\n", " ").Replace(template.HTMLEscapeString(s)))
		}
		fmt.Fprintln(&md, "|")
		if i == 0 {
			fmt.Fprintln(&md, strings.Repeat("|---", len(row))+"|")
		}
	}
	tmpl := template.Must(template.New("report").Parse(`<!doctype html><meta charset="utf-8"><title>Spectra coverage</title><style>body{font:14px system-ui;color:#162b41;margin:3%}table{border-collapse:collapse}td{padding:8px;border-bottom:1px solid #ccd6e0;overflow-wrap:anywhere}tr:first-child{background:#163953;color:white;position:sticky;top:0}tr:nth-child(even){background:#ecf4fa}</style><h1>Spectra detection coverage</h1><p>{{.Result.Summary}}</p><p>{{.Result.Revision}} · {{.Result.Timing}}</p>{{range .Result.Warnings}}<p>{{.}}</p>{{end}}<table>{{range .Rows}}<tr>{{range .}}<td>{{.}}</td>{{end}}</tr>{{end}}</table>`))
	if e = tmpl.Execute(&html, struct {
		Result *Result
		Rows   [][]string
	}{r, rows}); e != nil {
		return e
	}
	for ext, b := range map[string]*bytes.Buffer{"csv": &csvBuf, "md": &md, "html": &html} {
		if e = os.WriteFile(filepath.Join(dir, "coverage."+ext), b.Bytes(), 0600); e != nil {
			return e
		}
	}
	return nil
}

package replay

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/iaditya8/soc-telemetry-simulator/pkg/buffer"
	"github.com/iaditya8/soc-telemetry-simulator/pkg/config"
	"github.com/iaditya8/soc-telemetry-simulator/pkg/fleet"
	"github.com/iaditya8/soc-telemetry-simulator/pkg/generator"
)

type record struct {
	Event
	file int
}
type cursor struct {
	db         *sql.DB
	rows       *sql.Rows
	cached     []record
	count, pos int
	current    record
}

func (s *cursor) close() {
	if s.rows != nil {
		s.rows.Close()
	}
	if s.db != nil {
		s.db.Close()
	}
}
func (s *cursor) next() error {
	if s.cached != nil {
		s.current = s.cached[s.pos%s.count]
		s.pos++
		return nil
	}
	if s.pos%s.count == 0 {
		if s.rows != nil {
			s.rows.Close()
		}
		var err error
		s.rows, err = s.db.Query("SELECT f,stamp,raw,host FROM events ORDER BY grp,stamp,f,rowid")
		if err != nil {
			return err
		}
	}
	if !s.rows.Next() {
		return errors.Join(s.rows.Err(), errors.New("short replay index"))
	}
	var ns int64
	if err := s.rows.Scan(&s.current.file, &ns, &s.current.Raw, &s.current.Host); err != nil {
		return err
	}
	s.current.At = time.Unix(0, ns).UTC()
	s.pos++
	return nil
}

type capture struct {
	first, last  time.Time
	offset, span time.Duration
}
type Stream struct {
	cfg            config.Config
	Result         *Result
	attack, normal cursor
	groups         []*capture
	evidence       *evidence
}

func (s *Stream) Close() { s.attack.close(); s.normal.close() }

func (s *Stream) Preview() string {
	counts := fmt.Sprintf("%d captured and %d imported records available", s.attack.count, s.normal.count)
	if s.cfg.Replay.Mode == "load" {
		return fmt.Sprintf("%s · %.2f%% recorded slots", counts, s.cfg.Simulation.SuspiciousRatio*100)
	}
	var compression float64
	for _, g := range s.groups {
		if g.span > 0 {
			compression = max(compression, float64(g.last.Sub(g.first))/float64(g.span))
		}
	}
	if compression > 1 {
		counts += fmt.Sprintf(" · up to %.1f× time compression", compression)
	}
	return counts
}
func (s *Stream) stage(ctx context.Context, cur *cursor, root *os.Root, files []File, normal bool) error {
	if len(files) == 0 {
		return errors.New("no compatible inputs selected")
	}
	// SQLite's unnamed temporary database spills large inputs to disk and disappears on close.
	db, e := openDB("")
	if e != nil {
		return e
	}
	cur.db = db
	tx, e := db.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	if _, e = tx.Exec("CREATE TABLE events(grp INTEGER,f INTEGER,stamp INTEGER,raw BLOB,host TEXT)"); e != nil {
		return e
	}
	stmt, e := tx.Prepare("INSERT INTO events VALUES(?,?,?,?,?)")
	if e != nil {
		return e
	}
	defer stmt.Close()
	groups := map[string]int{}
	var total int
	for _, f := range files {
		idx := len(s.Result.Files)
		name := filepath.Dir(f.Path)
		group, ok := groups[name]
		if !ok {
			group = len(groups)
		}
		if normal {
			group = 0
		}
		before := cur.count
		var writeErr error
		e = scan(ctx, root, &f, s.cfg.Normal.Year, func(ev Event) error {
			_, err := stmt.Exec(group, idx, ev.At.UnixNano(), ev.Raw, ev.Host)
			if err == nil {
				cur.count++
				total += len(ev.Raw) + 128
			} else {
				writeErr = err
			}
			return err
		})
		if e != nil {
			if normal || s.cfg.AttackData.Mode != "all" || ctx.Err() != nil || writeErr != nil {
				return fmt.Errorf("%s: %w", f.Path, e)
			}
			if _, err := tx.Exec("DELETE FROM events WHERE f=?", idx); err != nil {
				return err
			}
			cur.count = before
			s.Result.Warnings = append(s.Result.Warnings, f.Path+": unreadable or unsupported")
			for i := range s.Result.Rules {
				row := &s.Result.Rules[i]
				if row.File == f.Path {
					row.Match = "format mismatch"
					row.File = ""
				}
			}
			continue
		}
		groups[name] = group
		if f.Invalid > 0 {
			s.Result.Warnings = append(s.Result.Warnings, fmt.Sprintf("%s: %d skipped records", f.Path, f.Invalid))
		}
		s.Result.Files = append(s.Result.Files, f)
		if !normal {
			if group == len(s.groups) {
				s.groups = append(s.groups, &capture{first: f.First, last: f.Last})
			}
			g := s.groups[group]
			if f.First.Before(g.first) {
				g.first = f.First
			}
			if f.Last.After(g.last) {
				g.last = f.Last
			}
		}
	}
	if cur.count == 0 {
		return errors.New("no readable events in selection")
	}
	if _, e = tx.Exec("CREATE INDEX chronological ON events(grp,stamp,f)"); e != nil {
		return e
	}
	if e = tx.Commit(); e != nil {
		return e
	}
	if total <= 32<<20 {
		cached := make([]record, 0, cur.count)
		for range cur.count {
			if e = cur.next(); e != nil {
				return e
			}
			cached = append(cached, cur.current)
		}
		cur.close()
		cur.cached = cached
		cur.pos = 0
	}
	return cur.next()
}

func (s *Stream) schedule() error {
	cfg := s.cfg
	if len(s.groups) == 0 || cfg.Replay.Mode == "load" {
		return nil
	}
	offset, _ := time.ParseDuration(cfg.AttackData.Offset)
	delay, _ := time.ParseDuration(cfg.AttackData.Delay)
	duration := time.Duration(cfg.Simulation.DurationSeconds) * time.Second
	available := duration - offset - delay*time.Duration(len(s.groups)-1) - time.Millisecond
	if available < 0 {
		return errors.New("injection offset and gaps exceed run duration")
	}
	for _, g := range s.groups {
		g.offset = offset
		g.span = g.last.Sub(g.first)
		if cfg.Replay.TimestampMode == "fit_duration" {
			slot := available / time.Duration(len(s.groups))
			if g.span > 0 {
				g.span = slot
			}
			offset += slot + delay
		} else {
			offset += g.span + delay
		}
		if g.offset+g.span >= duration {
			return fmt.Errorf("recording exceeds run duration, need at least %s or fit_duration", g.offset+g.span+time.Millisecond)
		}
	}
	// Map each file to its capture, so related sources share the same clock.
	groups := map[string]*capture{}
	ordered := s.groups
	s.groups = nil
	for _, f := range s.Result.Files {
		name := filepath.Dir(f.Path)
		if groups[name] == nil {
			groups[name] = ordered[len(groups)]
		}
		s.groups = append(s.groups, groups[name])
	}
	return nil
}

func Prepare(ctx context.Context, c config.Config) (*Stream, error) {
	s := &Stream{cfg: c, Result: &Result{Timing: c.Replay.TimestampMode}}
	ok := false
	defer func() {
		if !ok {
			s.Close()
		}
	}()
	a := c.AttackData
	if a.Mode != "baseline" {
		list, rev, e := Catalog(a.Catalog)
		if e != nil {
			return nil, e
		}
		s.Result.Revision = rev
		if a.Revision != "" && a.Revision != rev {
			return nil, errors.New("catalog revision mismatch")
		}
		lookup := map[string]File{}
		for _, f := range list {
			lookup[f.Path] = f
		}
		paths := append([]string(nil), a.Files...)
		if a.Mode == "all" || c.Validation.Enabled || c.Sigma.Export != "" || c.Sigma.Overrides != "" || c.Sigma.Tester != "" || c.Spectra.API != "" {
			s.Result, e = Assess(ctx, c, list, rev)
			if e != nil {
				return nil, e
			}
		}
		if a.Mode == "all" {
			paths = nil
			for _, r := range s.Result.Rules {
				if r.File != "" && r.Rule.Status == "ready" && !contains(paths, r.File) {
					paths = append(paths, r.File)
				}
			}
		} else if len(paths) == 0 {
			for _, tech := range a.Techniques {
				chosen := ""
				for _, r := range s.Result.Rules {
					if r.File != "" && contains(r.Rule.Techniques, tech) && contains(lookup[r.File].Techniques, tech) {
						chosen = r.File
						if r.Match == "offline match" || r.Match == "manual mapping" {
							break
						}
					}
				}
				if chosen == "" {
					for _, f := range list {
						if f.Issue == "" && contains(f.Techniques, tech) {
							chosen = f.Path
							break
						}
					}
				}
				if chosen == "" {
					return nil, fmt.Errorf("no available recordings for %s", tech)
				}
				if !contains(paths, chosen) {
					paths = append(paths, chosen)
				}
			}
		}
		var selected []File
		for _, p := range paths {
			f, found := lookup[p]
			if !found || f.Issue != "" {
				return nil, fmt.Errorf("unavailable recording %q: %s", p, f.Issue)
			}
			if len(f.Techniques) == 0 {
				f.Techniques = []string{"recorded"}
			}
			selected = append(selected, f)
		}
		root, e := os.OpenRoot(a.RepoPath)
		if e != nil {
			return nil, e
		}
		defer root.Close()
		if e = s.stage(ctx, &s.attack, root, selected, false); e != nil {
			return nil, e
		}
		if e = s.schedule(); e != nil {
			return nil, e
		}
	}
	if c.Normal.Mode != "synthetic" {
		root, e := os.OpenRoot(c.Normal.ImportPath)
		if e != nil {
			return nil, e
		}
		defer root.Close()
		var normal []File
		e = fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, e error) error {
			if e != nil {
				return e
			}
			if !d.Type().IsRegular() {
				return nil
			}
			switch strings.ToLower(filepath.Ext(p)) {
			case ".xml", ".json", ".ndjson", ".jsonl", ".log", ".txt", ".csv", ".evtx":
			default:
				return nil
			}
			f := File{Path: p, Source: "imported"}
			inspect(root, &f)
			if f.Issue != "" {
				return fmt.Errorf("normal input %s: %s", p, f.Issue)
			}
			switch f.Format {
			case "xml", "evtx":
				f.Sourcetype = "XmlWinEventLog"
			case "json":
				f.Sourcetype = "_json"
			default:
				f.Sourcetype = "syslog"
			}
			normal = append(normal, f)
			return nil
		})
		if e != nil {
			return nil, e
		}
		if e = s.stage(ctx, &s.normal, root, normal, true); e != nil {
			return nil, e
		}
	}
	if c.Validation.Enabled {
		s.evidence = &evidence{}
		if err := query[struct{}](ctx, c.Spectra, "events", url.Values{}, nil, &s.Result.BeforeEvents); err != nil {
			return nil, err
		}
		if c.Validation.VerifyAlerts {
			if err := query[struct{}](ctx, c.Spectra, "alerts", url.Values{}, nil, &s.Result.BeforeAlerts); err != nil {
				return nil, err
			}
		}
	}
	ok = true
	return s, nil
}

func (s *Stream) due() time.Duration {
	r := s.attack.current
	g := s.groups[r.file]
	delta := r.At.Sub(g.first)
	if g.last.After(g.first) {
		delta = time.Duration(float64(delta) / float64(g.last.Sub(g.first)) * float64(g.span))
	}
	return g.offset + delta
}

type Emit func(*buffer.ByteBuffer, string, uint32)

func (s *Stream) record(cur *cursor, at time.Time, attack bool, emit Emit) error {
	rec := cur.current
	f := s.Result.Files[rec.file]
	b := buffer.GetBuffer()
	if s.cfg.Replay.TimestampMode == "original" {
		b.Append(rec.Raw)
		at = rec.At
	} else {
		b.Append(rec.Shift(at))
	}
	if s.cfg.Replay.SpectraWindows && (f.Format == "xml" || f.Format == "evtx") {
		normalized, e := windowsJSON(b.Bytes(), at)
		if e != nil {
			b.Release()
			return e
		}
		b.Reset()
		b.Append(normalized)
	}
	b.Metadata = buffer.Metadata{Source: f.Source, Sourcetype: f.Sourcetype, Host: rec.Host, Time: at}
	b.Source = "imported:" + f.Sourcetype
	technique := ""
	if attack {
		b.Source = "recorded:" + f.Path
		technique = f.Techniques[0]
		if s.evidence != nil {
			s.evidence.track(f.Path, b.Bytes())
		}
		s.Result.Recorded++
		if cur.pos > cur.count {
			s.Result.Repeats++
		}
	} else {
		s.Result.Imported++
	}
	b.AppendByte('\n')
	emit(b, technique, 0)
	if attack && s.cfg.Replay.Mode == "detection" && cur.pos == cur.count {
		return nil
	}
	return cur.next()
}

// Run uses one ordered producer. Cumulative quotas prevent rounding drift.
func (s *Stream) Run(ctx context.Context, fm *fleet.FleetManager, emit Emit) error {
	c := s.cfg
	gen := generator.NewEngine(c.Simulation, fm, nil)
	start := time.Now().UTC()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	share := c.Normal.Imported
	if c.Normal.Mode == "imported" {
		share = 1
	} else if c.Normal.Mode == "synthetic" {
		share = 0
	}
	var slots, normal, attacks int64
	for i := int64(1); c.Simulation.DurationSeconds == 0 || i <= int64(c.Simulation.DurationSeconds)*100; i++ {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
		}
		elapsed := time.Duration(i) * 10 * time.Millisecond
		target := i * int64(c.Simulation.TargetEPS) / 100
		quota := target - slots
		slots = target
		if c.Replay.Mode == "detection" {
			for s.Result.Recorded < uint64(s.attack.count) && s.due() <= elapsed {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				if e := s.record(&s.attack, start.Add(s.due()), true, emit); e != nil {
					return e
				}
				quota--
			}
		}
		for j := int64(0); j < quota; j++ {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if c.Replay.Mode == "load" && s.attack.count > 0 && int64(math.Round(float64(target-quota+j+1)*c.Simulation.SuspiciousRatio)) > attacks {
				if e := s.record(&s.attack, start.Add(elapsed), true, emit); e != nil {
					return e
				}
				attacks++
				continue
			}
			normal++
			if int64(math.Round(float64(normal)*share)) > int64(s.Result.Imported) {
				if e := s.record(&s.normal, start.Add(elapsed), false, emit); e != nil {
					return e
				}
				continue
			}
			b := buffer.GetBuffer()
			ep := fm.SampleWeighted()
			for {
				gen.SynthesizeBaselineEvent(ep, b)
				if b.Source != "paloalto" || !bytes.Contains(b.Bytes(), []byte(",THREAT,")) {
					break
				}
				b.Reset()
			}
			if !bytes.HasSuffix(b.Bytes(), []byte("\n")) {
				b.AppendByte('\n')
			}
			s.Result.Synthetic++
			emit(b, "", ep.Ordinal)
		}
	}
	return nil
}

// Package replay indexes offline telemetry. Dataset contents are never executed.
package replay

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/iaditya8/soc-telemetry-simulator/pkg/config"
	"gopkg.in/yaml.v3"
	_ "modernc.org/sqlite"
)

const Pin = "5950536c6392deaf5332da997ce41c48f4ac4e05"
const upstream = "https://github.com/splunk/attack_data.git"

func Sync(ctx context.Context, a config.AttackConfig) error {
	rev := a.Revision
	if rev == "" {
		rev = Pin
	}
	if !regexp.MustCompile("^[a-f0-9]{40}$").MatchString(rev) {
		return errors.New("revision must be a full commit ID")
	}
	run := func(args ...string) error {
		cmd := exec.CommandContext(ctx, "git", args...)
		cmd.Env = append(os.Environ(), "GIT_LFS_SKIP_SMUDGE=1")
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("git %s: %w", strings.Join(args, " "), err)
		}
		return nil
	}
	if e := run("lfs", "version"); e != nil {
		return e
	}
	if _, e := os.Stat(a.RepoPath); os.IsNotExist(e) {
		if e = run("clone", "--no-checkout", "--", upstream, a.RepoPath); e != nil {
			return e
		}
	}
	git := func(args ...string) error { return run(append([]string{"-C", a.RepoPath}, args...)...) }
	remote, err := exec.CommandContext(ctx, "git", "-C", a.RepoPath, "remote", "get-url", "origin").Output()
	if err != nil || strings.TrimSuffix(strings.TrimSpace(string(remote)), ".git") != strings.TrimSuffix(upstream, ".git") {
		return errors.New("expected a dedicated splunk/attack_data checkout")
	}
	if err = git("fetch", "origin", rev); err != nil {
		return err
	}
	if err = git("checkout", "--detach", rev); err != nil {
		return err
	}
	if err = git("lfs", "pull", "--include=**", "--exclude="); err != nil {
		return err
	}
	return git("lfs", "fsck", "--objects", "HEAD")
}

type File struct {
	Path, Name, Source, Sourcetype, Format, Issue string
	Techniques                                    []string
	Bytes                                         int64
	Events, Invalid                               int
	First, Last                                   time.Time
}
type manifest struct {
	ID          string
	Techniques  any `yaml:"mitre_technique"`
	Datasets    []struct{ Name, Path, Source, Sourcetype string }
	Dataset     []string
	Sourcetypes []string
}

var tid = regexp.MustCompile(`(?i)\bT\d{4}(?:\.\d{3})?\b`)

func parseManifest(name string, data []byte) ([]File, error) {
	var m manifest
	if e := yaml.Unmarshal(data, &m); e != nil {
		return nil, e
	}
	ids := tid.FindAllString(strings.ToUpper(fmt.Sprint(m.Techniques)), -1)
	if len(ids) == 0 {
		ids = tid.FindAllString(strings.ToUpper(name), 1)
	}
	var files []File
	add := func(path, source, st, title string) {
		path = strings.TrimPrefix(strings.ReplaceAll(path, "\\", "/"), "/")
		if strings.HasPrefix(path, "https://") {
			_, tail, ok := strings.Cut(path, "/datasets/")
			if !ok {
				return
			}
			path = "datasets/" + tail
		}
		if !fs.ValidPath(path) {
			return
		}
		if !strings.HasPrefix(path, "datasets/") {
			path = filepath.ToSlash(filepath.Join(filepath.Dir(name), path))
		}
		if !fs.ValidPath(path) || !strings.HasPrefix(path, "datasets/") || strings.ContainsAny(path, ":?#") {
			return
		}
		files = append(files, File{Path: path, Source: source, Sourcetype: st, Name: title, Techniques: ids})
	}
	for _, d := range m.Datasets {
		add(d.Path, d.Source, d.Sourcetype, d.Name)
	}
	for i, p := range m.Dataset {
		st := ""
		if i < len(m.Sourcetypes) {
			st = m.Sourcetypes[i]
		} else if len(m.Sourcetypes) == 1 {
			st = m.Sourcetypes[0]
		}
		add(p, "", st, filepath.Base(p))
	}
	return files, nil
}

func inspect(root *os.Root, f *File) {
	r, e := root.Open(filepath.FromSlash(f.Path))
	if e != nil {
		f.Issue = "missing file"
		return
	}
	defer r.Close()
	if s, e := r.Stat(); e == nil {
		f.Bytes = s.Size()
	}
	var b [4096]byte
	n, err := r.Read(b[:])
	if n == 0 && err != nil && f.Bytes != 0 {
		f.Issue = "unreadable"
		return
	}
	p := bytes.TrimSpace(bytes.TrimPrefix(b[:n], []byte{239, 187, 191}))
	switch {
	case len(p) == 0:
		f.Issue = "empty file"
	case bytes.HasPrefix(p, []byte("version https://git-lfs")):
		f.Issue = "Git LFS pointer"
	case bytes.HasPrefix(p, []byte("ElfFile")):
		f.Format = "evtx"
	case bytes.HasPrefix(p, []byte("<Event")) || bytes.HasPrefix(p, []byte("<?xml")):
		f.Format = "xml"
	case p[0] == '{' || p[0] == '[' && len(p) > 1 && bytes.Contains(p, []byte("{")):
		f.Format = "json"
	case bytes.ContainsRune(p, 0):
		f.Issue = "unsupported binary"
	default:
		f.Format = "text"
	}
}

func openDB(path string) (*sql.DB, error) {
	db, e := sql.Open("sqlite", path)
	if e != nil {
		return nil, e
	}
	db.SetMaxOpenConns(1)
	return db, nil
}

func Index(ctx context.Context, a config.AttackConfig, details bool) error {
	root, err := os.OpenRoot(a.RepoPath)
	if err != nil {
		return err
	}
	defer root.Close()
	files := map[string]File{}
	var paths []string
	err = fs.WalkDir(root.FS(), "datasets", func(name string, d fs.DirEntry, e error) error {
		if e != nil {
			return e
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if d.IsDir() || !d.Type().IsRegular() {
			return nil
		}
		switch strings.ToLower(filepath.Ext(name)) {
		case ".yml", ".yaml":
			data, e := root.ReadFile(filepath.FromSlash(name))
			if e != nil {
				return e
			}
			list, e := parseManifest(name, data)
			if e != nil {
				files[name] = File{Path: name, Issue: "invalid manifest"}
				return nil
			}
			for _, f := range list {
				if prev, ok := files[f.Path]; ok {
					for _, id := range prev.Techniques {
						if !contains(f.Techniques, id) {
							f.Techniques = append(f.Techniques, id)
						}
					}
				}
				files[f.Path] = f
			}
		case ".log", ".json", ".ndjson", ".csv", ".xml", ".evtx", ".raw", ".gz", ".zip":
			paths = append(paths, name)
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, p := range paths {
		if _, ok := files[p]; !ok {
			files[p] = File{Path: p, Name: filepath.Base(p), Techniques: tid.FindAllString(strings.ToUpper(p), 1)}
		}
	}
	if len(files) == 0 {
		return errors.New("no datasets found")
	}
	if err = os.MkdirAll(filepath.Dir(a.Catalog), 0700); err != nil {
		return err
	}
	db, e := openDB(a.Catalog)
	if e != nil {
		return e
	}
	defer db.Close()
	tx, e := db.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	_, e = tx.Exec("CREATE TABLE IF NOT EXISTS captures(path TEXT PRIMARY KEY, info TEXT NOT NULL); DELETE FROM captures; CREATE TABLE IF NOT EXISTS snapshot(revision TEXT); DELETE FROM snapshot")
	if e != nil {
		return e
	}
	sha, _ := exec.CommandContext(ctx, "git", "-C", a.RepoPath, "rev-parse", "HEAD").Output()
	if _, e = tx.Exec("INSERT INTO snapshot VALUES (?)", strings.TrimSpace(string(sha))); e != nil {
		return e
	}
	for _, f := range files {
		if f.Issue == "" {
			inspect(root, &f)
		}
		if details && f.Issue == "" {
			e = scan(ctx, root, &f, 0, func(Event) error { return nil })
			if e != nil {
				f.Issue = "unsupported or invalid records"
			}
		}
		b, _ := json.Marshal(f)
		if _, e = tx.Exec("INSERT INTO captures VALUES (?,?)", f.Path, string(b)); e != nil {
			return e
		}
	}
	return tx.Commit()
}

func Catalog(path string) ([]File, string, error) {
	if _, e := os.Stat(path); e != nil {
		return nil, "", fmt.Errorf("run dataset-index first: %w", e)
	}
	db, e := openDB(path)
	if e != nil {
		return nil, "", e
	}
	defer db.Close()
	var rev string
	if e = db.QueryRow("SELECT revision FROM snapshot").Scan(&rev); e != nil {
		return nil, "", e
	}
	rows, e := db.Query("SELECT info FROM captures ORDER BY path")
	if e != nil {
		return nil, "", e
	}
	defer rows.Close()
	var files []File
	for rows.Next() {
		var raw string
		var f File
		if e = rows.Scan(&raw); e != nil {
			return nil, "", e
		}
		if e = json.Unmarshal([]byte(raw), &f); e != nil {
			return nil, "", e
		}
		files = append(files, f)
	}
	return files, rev, rows.Err()
}
func contains(xs []string, x string) bool {
	for _, s := range xs {
		if strings.EqualFold(s, x) {
			return true
		}
	}
	return false
}
func keys[T any](m map[string]T) []string {
	xs := make([]string, 0, len(m))
	for k := range m {
		xs = append(xs, k)
	}
	sort.Strings(xs)
	return xs
}

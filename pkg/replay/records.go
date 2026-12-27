package replay

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
)

type Event struct {
	Raw  []byte
	At   time.Time
	Host string
}

var (
	iso       = regexp.MustCompile(`[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?(?:Z|[+-][0-9]{2}:?[0-9]{2})?`)
	stamp     = regexp.MustCompile(`(?i)(?:\bSystemTime\s*=\s*["']|"(?:eventTime|timestamp|time|createdDateTime|@timestamp|activityDateTime|_time)"\s*:\s*"|<Data Name=['"]UtcTime['"]>)(` + iso.String() + `)`)
	textTime  = regexp.MustCompile(`(?:^|[ ,>])([A-Z][a-z]{2} [ 0-9][0-9] \d\d:\d\d:\d\d|\d{4}/\d\d/\d\d \d\d:\d\d:\d\d|\d\d-[A-Za-z]{3}-\d{4} \d\d:\d\d:\d\d(?:\.\d+)?|` + iso.String() + `)`)
	hostField = regexp.MustCompile(`(?i)(?:<Computer>|"(?:host|hostname|computer|computerName)"\s*:\s*")([^"<]{1,255})`)
	xmlSpace  = regexp.MustCompile(`>\s+<`)
	sysHost   = regexp.MustCompile(`^(?:<\d+>)?(?:1 )?(?:[A-Z][a-z]{2} [ 0-9]\d \d\d:\d\d:\d\d|\S+T\S+) (\S+) `)
)

func parseTime(s string, year int) (time.Time, string) {
	layout := time.RFC3339Nano
	switch {
	case len(s) < 11:
		return time.Time{}, ""
	case s[3] == ' ':
		layout = "Jan _2 15:04:05"
	case s[4] == '/':
		layout = "2006/01/02 15:04:05"
	case s[2] == '-':
		layout = "02-Jan-2006 15:04:05.999999999"
	default:
		if s[10] == ' ' {
			layout = "2006-01-02 15:04:05.999999999Z07:00"
		}
		if !strings.ContainsAny(s[11:], "Z+-") {
			layout = strings.TrimSuffix(layout, "Z07:00")
		} else if len(s) > 5 && strings.ContainsAny(s[len(s)-5:len(s)-4], "+-") {
			layout = strings.Replace(layout, "Z07:00", "Z0700", 1)
		}
	}
	t, e := time.Parse(layout, s)
	if e != nil {
		return time.Time{}, ""
	}
	if t.Year() == 0 {
		if year == 0 {
			year = time.Now().UTC().Year()
		}
		t = t.AddDate(year, 0, 0)
	}
	return t.UTC(), layout
}
func timePattern(raw []byte) *regexp.Regexp {
	if len(raw) > 0 && (raw[0] == '{' || bytes.HasPrefix(raw, []byte("<Event"))) {
		return stamp
	}
	return textTime
}
func decode(raw []byte, year int) Event {
	ev := Event{Raw: raw}
	if m := timePattern(raw).FindSubmatch(raw); m != nil {
		ev.At, _ = parseTime(string(m[1]), year)
	}
	if m := hostField.FindSubmatch(raw); m != nil {
		ev.Host = string(m[1])
	} else if m = sysHost.FindSubmatch(raw); m != nil {
		ev.Host = string(m[1])
	}
	return ev
}
func (e Event) Shift(at time.Time) []byte {
	delta := at.Sub(e.At)
	re := timePattern(e.Raw)
	return re.ReplaceAllFunc(e.Raw, func(b []byte) []byte {
		m := re.FindSubmatch(b)
		t, layout := parseTime(string(m[1]), e.At.Year())
		if t.IsZero() {
			return b
		}
		return bytes.Replace(b, m[1], []byte(t.Add(delta).UTC().Format(layout)), 1)
	})
}
func xmlSplit(data []byte, eof bool) (int, []byte, error) {
	if i := bytes.Index(data, []byte("</Event>")); i >= 0 {
		return i + 8, data[:i+8], nil
	}
	if eof && len(data) > 0 {
		return len(data), bytes.TrimSpace(data), nil
	}
	return 0, nil, nil
}

const maxRecord = 4 << 20

func scan(ctx context.Context, root *os.Root, f *File, year int, emit func(Event) error) error {
	f.First, f.Last = time.Time{}, time.Time{}
	f.Events, f.Invalid = 0, 0
	file, e := root.Open(filepath.FromSlash(f.Path))
	if e != nil {
		return e
	}
	defer file.Close()
	var reader io.Reader = file
	kind := f.Format
	if kind == "evtx" {
		// Only convert an explicitly selected local file. Never inspect a live channel.
		path, e := filepath.Abs(filepath.Join(root.Name(), filepath.FromSlash(f.Path)))
		if e != nil {
			return e
		}
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		var cmd *exec.Cmd
		if runtime.GOOS == "windows" {
			cmd = exec.CommandContext(ctx, "wevtutil.exe", "qe", path, "/lf:true", "/f:xml", "/uni:false")
		} else {
			cmd = exec.CommandContext(ctx, "evtx_dump", path)
		}
		out, e := cmd.StdoutPipe()
		if e != nil {
			return e
		}
		if e = cmd.Start(); e != nil {
			return e
		}
		defer func() {
			cancel()
			if cmd.ProcessState == nil {
				_ = cmd.Wait()
			}
		}()
		reader = out
		kind = "xml"
		defer out.Close()
		if e = readRecords(ctx, reader, kind, year, f, emit); e != nil {
			return e
		}
		return cmd.Wait()
	}
	return readRecords(ctx, reader, kind, year, f, emit)
}
func readRecords(ctx context.Context, reader io.Reader, kind string, year int, f *File, emit func(Event) error) error {
	accept := func(raw []byte) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if len(raw) > maxRecord {
			return fmt.Errorf("record exceeds %d bytes", maxRecord)
		}
		ev := decode(raw, year)
		if ev.At.IsZero() || bytes.ContainsAny(raw, "\r\n\x00") {
			f.Invalid++
			return nil
		}
		if f.First.IsZero() || ev.At.Before(f.First) {
			f.First = ev.At
		}
		if ev.At.After(f.Last) {
			f.Last = ev.At
		}
		f.Events++
		return emit(ev)
	}
	r := bufio.NewReader(reader)
	if p, _ := r.Peek(3); bytes.Equal(p, []byte{239, 187, 191}) {
		r.Discard(3)
	}
	if kind == "json" {
		// CloudTrail exports may contain an array in a Records envelope.
		acceptObject := func(raw []byte) error {
			if bytes.Contains(raw, []byte(`"Records"`)) {
				var wrapper struct {
					Records []json.RawMessage `json:"Records"`
				}
				if json.Unmarshal(raw, &wrapper) == nil && wrapper.Records != nil {
					for _, item := range wrapper.Records {
						if err := accept(item); err != nil {
							return err
						}
					}
					return nil
				}
			}
			return accept(raw)
		}
		// Decode arrays and formatted objects. Resynchronize newline-delimited input after bad lines.
		for {
			line, e := r.ReadSlice('\n')
			if e == bufio.ErrBufferFull && !bytes.HasPrefix(bytes.TrimSpace(line), []byte("[")) {
				joined := append([]byte(nil), line...)
				for e == bufio.ErrBufferFull {
					line, e = r.ReadSlice('\n')
					joined = append(joined, line...)
					if len(joined) > maxRecord {
						return errors.New("oversized JSON line")
					}
				}
				line = joined
			}
			line = bytes.TrimSpace(line)
			if len(line) > 0 {
				if line[0] == '[' || bytes.Equal(line, []byte("{")) || (!json.Valid(line) && line[0] == '{' && bytes.ContainsAny(line[len(line)-1:], ",[{")) {
					dec := json.NewDecoder(io.MultiReader(bytes.NewReader(line), r))
					arr := line[0] == '['
					if arr {
						if _, err := dec.Token(); err != nil {
							return err
						}
					}
					for dec.More() {
						var msg json.RawMessage
						if err := dec.Decode(&msg); err != nil {
							return err
						}
						var compact bytes.Buffer
						if err := json.Compact(&compact, msg); err != nil {
							return err
						}
						if err := acceptObject(compact.Bytes()); err != nil {
							return err
						}
					}
					if arr {
						if _, err := dec.Token(); err != nil {
							return err
						}
					}
					break
				}
				if line[0] != '{' || !json.Valid(line) {
					f.Invalid++
				} else if err := acceptObject(line); err != nil {
					return err
				}
			}
			if e == io.EOF {
				break
			}
			if e != nil {
				return e
			}
		}
	} else {
		s := bufio.NewScanner(r)
		s.Buffer(make([]byte, 65536), maxRecord)
		if kind == "xml" {
			s.Split(xmlSplit)
		}
		for s.Scan() {
			raw := bytes.TrimSpace(s.Bytes())
			if len(raw) == 0 {
				continue
			}
			if kind == "xml" {
				if bytes.Equal(raw, []byte("</Events>")) {
					continue
				}
				i := bytes.Index(raw, []byte("<Event "))
				if j := bytes.Index(raw, []byte("<Event>")); j >= 0 && (i < 0 || j < i) {
					i = j
				}
				if i < 0 || xml.Unmarshal(raw[i:], new(struct{})) != nil {
					f.Invalid++
					continue
				}
				raw = xmlSpace.ReplaceAll(raw[i:], []byte("><"))
				raw = bytes.ReplaceAll(raw, []byte("\r"), []byte("&#13;"))
				raw = bytes.ReplaceAll(raw, []byte("\n"), []byte("&#10;"))
			} else if strings.HasPrefix(string(raw[:min(len(raw), 16)]), "version https://") {
				return errors.New("unresolved LFS pointer")
			}
			if err := accept(raw); err != nil {
				return err
			}
		}
		if e := s.Err(); e != nil {
			return e
		}
	}
	if f.Events == 0 {
		return errors.New("no records with supported timestamps")
	}
	return nil
}

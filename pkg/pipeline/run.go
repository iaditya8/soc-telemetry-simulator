// Package pipeline owns a single run from generation through final reconciliation.
package pipeline

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"time"

	"github.com/iaditya8/soc-telemetry-simulator/pkg/buffer"
	"github.com/iaditya8/soc-telemetry-simulator/pkg/config"
	"github.com/iaditya8/soc-telemetry-simulator/pkg/fleet"
	"github.com/iaditya8/soc-telemetry-simulator/pkg/forwarder"
	"github.com/iaditya8/soc-telemetry-simulator/pkg/generator"
	"github.com/iaditya8/soc-telemetry-simulator/pkg/ledger"
	"github.com/iaditya8/soc-telemetry-simulator/pkg/mockserver"
	"github.com/iaditya8/soc-telemetry-simulator/pkg/queue"
	"github.com/iaditya8/soc-telemetry-simulator/pkg/replay"
	"github.com/iaditya8/soc-telemetry-simulator/pkg/report"
)

type Run struct {
	ID          string
	Config      config.Config
	Fleet       *fleet.FleetManager
	Accounting  *ledger.AccountingEngine
	Queue       *queue.RingBuffer
	index       *testIndex
	replay      *replay.Stream
	producerErr error
}

func New(cfg config.Config) (*Run, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	d := cfg.Destination
	switch d.Transport {
	case "hec", "splunk_hec", "http", "fluentbit", "tls", "tcp":
		if d.Host == "" || d.Port < 1 || d.Port > 65535 {
			return nil, errors.New("invalid destination host or port")
		}
	case "file", "mock":
	default:
		return nil, fmt.Errorf("unsupported transport %q", d.Transport)
	}
	fm, err := fleet.NewFleetManager(cfg.Simulation.RandomSeed)
	if err != nil {
		return nil, err
	}
	if err = fm.GenerateFleet(cfg.Fleet); err != nil {
		return nil, err
	}
	policy := queue.OverflowPolicyBlock
	if d.OverflowPolicy == "drop" {
		policy = queue.OverflowPolicyDropNewest
	}
	acct := ledger.NewAccountingEngine()
	ring := queue.NewRingBuffer(queue.RingBufferConfig{
		Capacity:       d.QueueCapacity,
		OverflowPolicy: policy,
		OnEnqueue:      func(b *buffer.ByteBuffer) { acct.RecordEnqueued(b.Source, 1) },
	})
	return &Run{
		ID:         fmt.Sprintf("RUN-%d", time.Now().UnixNano()),
		Config:     cfg,
		Fleet:      fm,
		Accounting: acct,
		Queue:      ring,
	}, nil
}

func (r *Run) produce(ctx context.Context) {
	defer r.Queue.Close()
	emit := func(b *buffer.ByteBuffer, scenario string, ep uint32) {
		source := b.Source
		class := ledger.ClassNormal
		if scenario != "" {
			class = ledger.ClassSuspicious
		}
		r.Accounting.RecordGenerated(source, scenario, ep, class, 1)
		if err := r.Queue.Push(b); err != nil {
			r.Accounting.RecordDropped(source, 1)
		}
	}
	if r.replay != nil {
		r.producerErr = r.replay.Run(ctx, r.Fleet, emit)
		return
	}
	generator.NewEngine(r.Config.Simulation, r.Fleet, nil).RunTo(ctx, emit)
}

// Execute runs once. Cancellation stops generation and lets queued events drain.
func (r *Run) Execute(ctx context.Context) (report.RunReportData, error) {
	cfg := r.Config
	if cfg.AttackData.Enabled {
		stream, e := replay.Prepare(ctx, cfg)
		if e != nil {
			return report.RunReportData{}, e
		}
		defer stream.Close()
		r.replay = stream
	}
	var before, after runtime.MemStats
	if r.index != nil {
		runtime.ReadMemStats(&before)
	}
	start := time.Now()
	data := report.RunReportData{RunID: r.ID, SimulatorVersion: "1.0.0", StartTime: start, TargetEPS: cfg.Simulation.TargetEPS, TotalEndpoints: r.Fleet.TotalCount(), ConfigSnapshot: report.RedactSecrets(cfg)}
	err := r.stream(ctx)
	data.EndTime = time.Now()
	data.Duration = data.EndTime.Sub(start)
	data.DurationSeconds = data.Duration.Seconds()
	data.Accounting = r.Accounting.Snapshot()
	if r.replay != nil {
		data.Replay = r.replay.Result
		err = errors.Join(err, r.producerErr, r.replay.Finish(ctx, data.Accounting, start, data.EndTime))
	}
	a := data.Accounting
	data.ActualEPS = float64(a.TotalGenerated) / data.DurationSeconds
	err = errors.Join(err, a.ValidateFinal())
	q := r.Queue.Stats()
	if q.Depth != 0 || q.Enqueued != a.TotalEnqueued || q.Dequeued != a.TotalEnqueued || q.Dropped != a.TotalDropped {
		err = errors.Join(err, errors.New("queue reconciliation failed"))
	}
	if a.TotalDropped+a.TotalRejected+a.TotalFailed > 0 {
		err = errors.Join(err, fmt.Errorf("delivery errors: %d dropped, %d rejected, %d failed", a.TotalDropped, a.TotalRejected, a.TotalFailed))
	}
	if r.index != nil {
		runtime.ReadMemStats(&after)
		result, checkErr := r.index.verify(data)
		result.SampledPeakHeapMiB = float64(q.PeakHeapBytes) / (1 << 20)
		result.GCCycles = after.NumGC - before.NumGC
		if result.SampledPeakHeapMiB >= 500 {
			err = errors.Join(err, errors.New("sampled heap reached 500 MiB"))
		}
		if err != nil || ctx.Err() != nil {
			result.Passed = false
			err = errors.Join(err, ctx.Err())
		}
		data.Benchmark = &result
		err = errors.Join(err, checkErr)
	}
	if err != nil {
		data.Error = err.Error()
	}
	if cfg.Ledger.EnableSQLite {
		err = errors.Join(err, report.StoreHistory(cfg.Ledger.DatabasePath, data))
	}
	if err != nil {
		data.Error = err.Error()
	}
	if cfg.Ledger.ReportOutputDir != "" {
		err = errors.Join(err, report.WriteReportFiles(cfg.Ledger.ReportOutputDir, data))
	}
	return data, err
}

type destination interface {
	WriteRaw([]byte) error
	Flush() error
	Close() error
}

type spool struct{ *os.File }

func (f spool) WriteRaw(p []byte) error { _, err := f.Write(p); return err }
func (f spool) Flush() error            { return f.Sync() }

func (r *Run) open(d config.DestinationConfig) (destination, error) {
	addr := net.JoinHostPort(d.Host, strconv.Itoa(d.Port))
	switch d.Transport {
	case "file":
		dir := filepath.Join(r.Config.Ledger.ReportOutputDir, "spool")
		if err := os.MkdirAll(dir, 0755); err != nil {
			return nil, err
		}
		f, err := os.OpenFile(filepath.Join(dir, r.ID+".log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		return spool{f}, err
	case "tcp", "tls":
		return forwarder.NewTCPClient(forwarder.TCPConfig{Address: addr, UseTLS: d.Transport == "tls", Framing: forwarder.FramingNewline, ManualFlush: true, WriteTimeout: 2 * time.Second})
	}
	scheme := "http"
	if d.TLSVerify || d.Port == 443 {
		scheme = "https"
	}
	kind := forwarder.HECEndpointCustom
	switch d.Path {
	case "/services/collector/raw":
		kind = forwarder.HECEndpointRaw
	case "/services/collector/event":
		kind = forwarder.HECEndpointEvent
	}
	u := url.URL{Scheme: scheme, Host: addr, Path: d.Path}
	return forwarder.NewHECClient(forwarder.HECConfig{URL: u.String(), EndpointType: kind, Token: d.AuthToken, ManualFlush: true, Timeout: 3 * time.Second})
}

func (r *Run) stream(ctx context.Context) (err error) {
	d := r.Config.Destination
	if d.Transport == "mock" {
		receiver := mockserver.NewMockReceiver(mockserver.ReceiverConfig{HECAddr: "127.0.0.1:0"})
		if err := receiver.Start(); err != nil {
			return err
		}
		defer func() {
			if receiver.Stats().EventsReceived != r.Accounting.Snapshot().TotalAcknowledged {
				err = errors.Join(err, errors.New("mock receiver count mismatch"))
			}
			err = errors.Join(err, receiver.Close())
		}()
		addr, err := net.ResolveTCPAddr("tcp", receiver.HECAddr())
		if err != nil {
			return err
		}
		localCollector(&d, addr.Port)
	}
	dst, err := r.open(d)
	if err != nil {
		r.Queue.Close()
		return err
	}
	defer func() { err = errors.Join(err, dst.Close()) }()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go r.produce(ctx)
	// The unbuffered handoff lets a partial batch flush even when Pop is waiting.
	next := make(chan *buffer.ByteBuffer)
	go func() {
		defer close(next)
		for {
			b, e := r.Queue.Pop()
			if e != nil {
				return
			}
			next <- b
		}
	}()
	ticker := time.NewTicker(d.BatchDuration())
	defer ticker.Stop()
	counts := make(map[string]uint64)
	count, size := 0, 0
	httpClient, isHTTP := dst.(*forwarder.HECClient)
	var firstErr error
	flush := func() {
		if count == 0 {
			return
		}
		for source, n := range counts {
			r.Accounting.RecordSubmitted(source, n)
		}
		var rejected bool
		var prior uint64
		if isHTTP {
			prior = httpClient.Stats().EventsRejected
		}
		if firstErr == nil {
			firstErr = dst.Flush()
			if firstErr != nil {
				cancel()
			}
			if isHTTP {
				rejected = httpClient.Stats().EventsRejected > prior
			}
		}
		for source, n := range counts {
			switch {
			case rejected:
				r.Accounting.RecordRejected(source, n)
			case firstErr != nil:
				r.Accounting.RecordFailed(source, n)
			case isHTTP:
				r.Accounting.RecordAcknowledged(source, n)
			default:
				r.Accounting.RecordUnknownSource(source, n)
			}
		}
		clear(counts)
		count, size = 0, 0
	}
	for {
		select {
		case <-ticker.C:
			flush()
		case b, ok := <-next:
			if !ok {
				flush()
				return firstErr
			}
			if firstErr != nil {
				r.Accounting.RecordAborted(b.Source, 1)
				b.Release()
				continue
			}
			counts[b.Source]++
			count++
			size += b.Len()
			if r.index != nil {
				r.index.sent.Write(b.Bytes())
			}
			if isHTTP {
				firstErr = httpClient.WriteRecord(b.Bytes(), b.Metadata)
			} else {
				firstErr = dst.WriteRaw(b.Bytes())
			}
			if firstErr != nil {
				cancel()
				flush()
			}
			b.Release()
			if count >= d.BatchSizeEvents || size >= 4<<20 {
				flush()
			}
		}
	}
}

package main

import (
	"context"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/iaditya8/soc-telemetry-simulator/pkg/config"
	"github.com/iaditya8/soc-telemetry-simulator/pkg/pipeline"
	"github.com/iaditya8/soc-telemetry-simulator/pkg/replay"

	"github.com/iaditya8/soc-telemetry-simulator/pkg/mockserver"
	"github.com/iaditya8/soc-telemetry-simulator/pkg/web"
)

const (
	Version = "1.0.0"
	Banner  = `
========================================================================
   ____ ____   ____   _____     _                      _                
  / ___/ _  \ / ___| |_   _|___| | ___ _ __ ___   ___ | |_ _ __ _   _  
  \___ \ | | | |       | |/ _ \ |/ _ \ '_ ` + "`" + ` _ \ / _ \| __| '__| | | | 
   ___) | |_| | |___   | |  __/ |  __/ | | | | |  __/| |_| |  | |_| | 
  |____/\____/ \____|  |_|\___|_|\___|_| |_| |_|\___| \__|_|   \__, | 
               S I M U L A T O R                               |___/  
========================================================================
  High-Volume Enterprise Raw Log Generator & SIEM Ingestion Benchmark
========================================================================
`
)

func main() {
	configPath := flag.String("config", "config.yaml", "Path to YAML configuration file")
	targetEPS := flag.Int("eps", 0, "Override target EPS (events/sec)")
	durationSec := flag.Int("duration", -1, "Override duration in seconds (0 = continuous)")
	showVersion := flag.Bool("version", false, "Display software version and exit")
	mode := flag.String("mode", "run", "run, server, receiver, benchmark, dataset-sync, dataset-index, coverage")
	technique := flag.String("technique", "", "Replay one recorded technique instead of the profile selection")
	details := flag.Bool("details", false, "Scan individual events during dataset indexing")
	destTransport := flag.String("transport", "", "Override destination transport (tcp, tls, hec, http)")
	destHost := flag.String("dest-host", "", "Override destination target host/IP")
	destPort := flag.Int("dest-port", 0, "Override destination target port (e.g. 514, 8888)")
	receiverTCPPort := flag.Int("receiver-tcp-port", 5140, "Mock receiver TCP port (0 to disable)")
	receiverHECPort := flag.Int("receiver-hec-port", 8088, "Mock receiver Splunk HEC port (0 to disable)")
	receiverToken := flag.String("receiver-token", "", "Optional required HEC token for mock receiver")

	flag.Parse()

	if *showVersion {
		fmt.Printf("SOC Telemetry Simulator v%s\n", Version)
		os.Exit(0)
	}

	fmt.Print(Banner)
	fmt.Printf(" [System] Initializing runtime (Version %s)...\n", Version)

	cfg, err := config.LoadConfig(*configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, " [Error] Failed to load configuration: %v\n", err)
		os.Exit(1)
	}

	// Apply CLI overrides if specified
	if *targetEPS > 0 {
		cfg.Simulation.TargetEPS = *targetEPS
	}
	if *durationSec >= 0 {
		cfg.Simulation.DurationSeconds = *durationSec
	}
	if *destTransport != "" {
		cfg.Destination.Transport = *destTransport
	}
	if *destHost != "" {
		cfg.Destination.Host = *destHost
	}
	if *destPort > 0 {
		cfg.Destination.Port = *destPort
	}

	if tester := os.Getenv("SPECTRA_OFFLINE_TESTER"); tester != "" && *mode != "benchmark" {
		cfg.Sigma.Tester = tester
	}
	if *technique != "" {
		if !cfg.AttackData.Enabled {
			fmt.Fprintln(os.Stderr, "-technique requires a replay profile")
			os.Exit(1)
		}
		cfg.AttackData.Mode = "single"
		cfg.AttackData.Files = nil
		cfg.AttackData.Techniques = []string{*technique}
	}
	switch *mode {
	case "dataset-sync", "dataset-index", "coverage":
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
		defer stop()
		if *mode == "dataset-sync" {
			err = replay.Sync(ctx, cfg.AttackData)
		} else if *mode == "dataset-index" {
			err = replay.Index(ctx, cfg.AttackData, *details)
			if err == nil {
				var list []replay.File
				list, _, err = replay.Catalog(cfg.AttackData.Catalog)
				issues := 0
				for _, f := range list {
					if f.Issue != "" {
						issues++
					}
				}
				fmt.Printf("%d catalog entries, %d unavailable or unsupported\n", len(list), issues)
			}
		} else {
			err = replay.CoverageReport(ctx, *cfg)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	case "run", "benchmark":
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		if *mode == "benchmark" {
			cfg.Simulation.TargetEPS = 100000
			if *targetEPS > 0 {
				cfg.Simulation.TargetEPS = *targetEPS
			}
			cfg.Simulation.DurationSeconds = 10
			if *durationSec > 0 {
				cfg.Simulation.DurationSeconds = *durationSec
			}
			fmt.Printf("Isolated HTTP + SQLite index benchmark, target %d EPS over %ds\n", cfg.Simulation.TargetEPS, cfg.Simulation.DurationSeconds)
			data, err := pipeline.Benchmark(ctx, *cfg)
			if b := data.Benchmark; b != nil {
				fmt.Printf("Sampled peak Go heap %.2f MiB | GC cycles %d | Elapsed %.3fs\n", b.SampledPeakHeapMiB, b.GCCycles, data.DurationSeconds)
				fmt.Printf("Run %s | Generated %d | Acknowledged %d | Received %d | Indexed %d | Indexed EPS %.1f | Content match %t | Passed %t\n", data.RunID, data.Accounting.TotalGenerated, data.Accounting.TotalAcknowledged, b.Received, b.Indexed, b.IndexedEPS, b.ContentMatch, b.Passed)
			}
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			return
		}
		run, err := pipeline.New(*cfg)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Printf("Run %s | %d EPS | %d endpoints | %s\n", run.ID, cfg.Simulation.TargetEPS, run.Fleet.TotalCount(), cfg.Destination.Transport)
		done := make(chan struct{})
		go func() {
			ticker := time.NewTicker(time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-done:
					return
				case <-ticker.C:
					a := run.Accounting.Snapshot()
					fmt.Printf("Generated %d | Queue %d | Submitted %d | Acknowledged %d\n", a.TotalGenerated, run.Queue.Len(), a.TotalSubmitted, a.TotalAcknowledged)
				}
			}
		}()
		data, err := run.Execute(ctx)
		close(done)
		a := data.Accounting
		fmt.Printf("Generated %d | Submitted %d | Acknowledged %d | Unknown %d | Aborted %d | Failed %d | Rejected %d | Dropped %d\n", a.TotalGenerated, a.TotalSubmitted, a.TotalAcknowledged, a.TotalUnknown, a.TotalAborted, a.TotalFailed, a.TotalRejected, a.TotalDropped)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	case "server":
		bindAddr := net.JoinHostPort(cfg.Server.BindAddress, strconv.Itoa(cfg.Server.Port))
		if cfg.Server.BindAddress == "" {
			bindAddr = fmt.Sprintf("127.0.0.1:%d", cfg.Server.Port)
		}
		reportsDir := cfg.Ledger.ReportOutputDir
		if reportsDir == "" {
			reportsDir = "./reports"
		}

		webSrv, err := web.NewServer(web.ServerConfig{
			BindAddr:   bindAddr,
			Defaults:   cfg,
			ReportsDir: reportsDir,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, " [Error] Failed to initialize web server: %v\n", err)
			os.Exit(1)
		}
		if err := webSrv.Start(); err != nil {
			fmt.Fprintf(os.Stderr, " [Error] Failed to start web server: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf(" [Server] Embedded Web Dashboard & REST API live at: %s\n", webSrv.URL())
		fmt.Printf(" [Server] Press Ctrl+C to terminate.\n\n")

		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		<-ctx.Done()
		fmt.Println("\n [Server] Shutting down web server...")
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutdownCancel()
		if err := webSrv.Shutdown(shutdownCtx); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Println(" [Server] Server exited cleanly.")
	case "receiver":
		tcpAddr := ""
		if *receiverTCPPort > 0 {
			tcpAddr = fmt.Sprintf("127.0.0.1:%d", *receiverTCPPort)
		}
		hecAddr := ""
		if *receiverHECPort > 0 {
			hecAddr = fmt.Sprintf("127.0.0.1:%d", *receiverHECPort)
		}

		rcv := mockserver.NewMockReceiver(mockserver.ReceiverConfig{
			TCPAddr:       tcpAddr,
			HECAddr:       hecAddr,
			ExpectedToken: *receiverToken,
		})

		if err := rcv.Start(); err != nil {
			fmt.Fprintf(os.Stderr, " [Error] Failed to start mock receiver: %v\n", err)
			os.Exit(1)
		}
		defer rcv.Close()

		fmt.Printf(" [Receiver] Standalone Mock Spectra SIEM Receiver running!\n")
		if tcpAddr != "" {
			fmt.Printf("   -> TCP/Syslog Endpoint: %s (newline & RFC 5424)\n", rcv.TCPAddr())
		}
		if hecAddr != "" {
			fmt.Printf("   -> Splunk HEC Endpoint: http://%s/services/collector/{raw,event}\n", rcv.HECAddr())
		}
		fmt.Printf(" [Receiver] Press Ctrl+C to terminate.\n\n")

		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()

		ticker := time.NewTicker(1 * time.Second)
		defer ticker.Stop()

		startTime := time.Now()
		for {
			select {
			case <-ctx.Done():
				st := rcv.Stats()
				fmt.Printf("\n\n [Receiver] Stopped. Cumulative Ingest: %d events (%.2f MB) in %v\n",
					st.EventsReceived, float64(st.BytesReceived)/(1024*1024), time.Since(startTime).Round(time.Millisecond))
				return
			case <-ticker.C:
				st := rcv.Stats()
				fmt.Printf("\r [Receiver Live] Elapsed: %-6s | Current Ingest EPS: %-8.0f | Events: %-10d | Inbound: %-6.2f MB",
					time.Since(startTime).Round(time.Second), st.CurrentEPS, st.EventsReceived, float64(st.BytesReceived)/(1024*1024))
			}
		}
	default:
		fmt.Fprintf(os.Stderr, " [Error] Unknown mode %q (expected: run, server, receiver, benchmark)\n", *mode)
		os.Exit(1)
	}
}

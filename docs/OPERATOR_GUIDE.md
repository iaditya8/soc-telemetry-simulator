# Operator Guide, Configuration Reference & REST API Manual

## 1. Installation & Binary Build

The **SOC Telemetry Simulator** is built as a single, self-contained native executable with zero external runtime dependencies.

### Prerequisites
- Operating System: Windows 10/11 64-bit, Linux (kernel 4.x+), or macOS.
- Go Compiler: Go 1.27 or later.
- Virtualization: None required (**Zero Docker, Zero Podman, Zero VirtualBox/VMware**).

### Build Instructions

```powershell
# Clone the repository
git clone https://github.com/iaditya8/soc-telemetry-simulator.git
cd soc-telemetry-simulator

# Verify dependencies and run tests
go test -v ./...

# Build the optimized production binary
go build -ldflags="-s -w" -o bin/soc-sim.exe ./cmd/soc-sim

# Verify installation
.\bin\soc-sim.exe -version
```

---

## 2. CLI Operation Modes

The simulator supports four distinct execution modes via the `-mode` flag:

```text
Usage: soc-sim [flags]

Flags:
  -mode string
        Execution mode: run, server, receiver, benchmark (default "run")
  -config string
        Path to YAML configuration file (default "config.yaml")
  -eps int
        Override target EPS (events per second)
  -duration int
        Override run duration in seconds (0 = continuous until stopped)
  -receiver-tcp-port int
        Mock receiver TCP port (default 5140, 0 to disable)
  -receiver-hec-port int
        Mock receiver Splunk HEC port (default 8088, 0 to disable)
  -receiver-token string
        Optional required HEC token for mock receiver
  -version
        Display software version and exit
```

### 2.1 Mode: `run` (Headless CLI Simulation)
Executes a single simulation run according to `config.yaml`, streams events directly to the configured destination, and logs a real-time 1-second monitor to the console:
```powershell
.\bin\soc-sim.exe -mode run -eps 5000 -duration 60
```

### 2.2 Mode: `server` (Embedded Web Dashboard & REST API)
Launches the embedded management server at `http://127.0.0.1:8080`, hosting the interactive Single-Page Application (SPA), REST API, and WebSocket streaming telemetry hub:
```powershell
.\bin\soc-sim.exe -mode server -config config.yaml
```

### 2.3 Mode: `receiver` (Standalone Mock Spectra SIEM Receiver)
Launches an in-memory high-throughput mock ingestion receiver listening for streaming TCP/Syslog on port 5140 and Splunk HEC on port 8088:
```powershell
.\bin\soc-sim.exe -mode receiver -receiver-tcp-port 5140 -receiver-hec-port 8088
```

### 2.4 Isolated indexing benchmark

```powershell
.\bin\soc-sim.exe -mode benchmark -eps 110000 -duration 10
```

The benchmark ignores destination credentials and addresses. It creates a disposable loopback HTTP collector and SQLite index. See [performance measurements](../BENCHMARK_RESULTS.md).

## 3. Configuration

Start with [config.yaml](../config.yaml). This example runs locally without an existing collector.

```yaml
simulation:
  target_eps: 1000
  duration_seconds: 10
  normal_ratio: 0.95
  suspicious_ratio: 0.05
  active_scenarios: ["T1110.001", "T1046", "T1071.004"]
destination:
  transport: mock
  queue_capacity: 50000
  overflow_policy: pause
  batch_size_events: 500
  batch_flush_timeout_ms: 100
ledger:
  enable_sqlite: true
  database_path: soc_simulator.db
  report_output_dir: reports/output
```

- Omitting the YAML scenario list uses the three defaults shown above. Use `[]` for baseline only. Duplicate or unknown IDs fail validation. Other available IDs are `T1059.001`, `T1078.004` and `T1110.003`. When a scenario lacks required fleet roles the generator can substitute a baseline event. Review actual counts under `ByScenario`.
- `pause` blocks producers when the queue fills. A run can take longer than the configured generation window. `drop` discards incoming events on saturation. The sampled heap guardrail can refuse events under either policy.
- `tcp` and `tls` use newline framing. `hec`, `splunk_hec`, `http` and `fluentbit` post to `destination.path`. Use `/services/collector/raw` for raw frames, `/services/collector/event` for HEC events, or a custom path for JSON envelopes. Port 443 or `tls_verify: true` selects verified HTTPS. `file` writes under the report directory in `spool`.
- `-transport`, `-dest-host`, `-dest-port`, `-eps` and `-duration` override YAML for normal runs. Use `-duration 0` for continuous generation. A forwarding error stops new generation, resolves the attempted batch and counts unsent queued events as aborted.

## 4. Dashboard

Start `-mode server -transport mock` for an isolated session. Set `server.port` to an unused loopback port if 8080 is busy. The printed URL identifies the listener.

Choose scenarios, queue policy and destination in Run Configurator. Run Preflight Diagnostics and return to Live Monitor to start. Observe measured throughput during the run. Stop requests halt generation and drain pending data. The server rejects a second start while draining.

Reports Archive shows recent SQLite runs plus downloads for the latest `report.html`, `summary.json` and `breakdown.csv`. The SQL table stores redacted summaries without raw event bodies. Database and report paths come from server configuration.

## 5. Management REST API & WebSocket Reference

The embedded server exposes a complete HTTP/JSON REST API bound strictly to `127.0.0.1`:

| Endpoint | HTTP Method | Description |
| :--- | :---: | :--- |
| `/api/config` | `GET` | Returns the effective configuration with an empty token. |
| `/api/history` | `GET` | Reads the latest 100 summaries, newest first. |
| `/api/health` | `GET` | Returns runtime health, simulator state, uptime, and Go version. |
| `/api/fleet` | `GET` | Returns the active fleet inventory and endpoint count. |
| `/api/fleet/bulk` | `POST` | Replaces the fleet while idle. |
| `/api/catalog` | `GET` | Returns supported source families, event types, and ATT&CK mappings. |
| `/api/preflight` | `POST` | Checks connectivity, fleet, memory and formatters. |
| `/api/run/start` | `POST` | Launches a new simulation run with optional JSON config overrides. |
| `/api/run/stop` | `POST` | Gracefully halts an active simulation run and finalizes reports. |
| `/api/reports` | `GET` | Lists all generated run reports available on disk. |
| `/api/reports/download` | `GET` | Streams a specific report file (`?name=report.html`). |
| `/ws` / `/api/live/ws` | `GET (Upgrade)` | RFC 6455 WebSocket streaming live metrics at 4 Hz. |
| `/api/live/stream` | `GET` | Server-Sent Events (SSE) fallback stream for live metrics. |

### Local API example

```bash
curl -H "Content-Type: application/json" -d '{"simulation":{"target_eps":1000,"duration_seconds":5},"destination":{"transport":"mock"}}' http://127.0.0.1:8080/api/run/start
curl http://127.0.0.1:8080/api/history
```

## Recorded replay

Follow the [replay runbook](REPLAY.md) to synchronize the sibling dataset checkout, run the offline showcase, assess the rule inventory or use an isolated index.

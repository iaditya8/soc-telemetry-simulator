# SOC Telemetry Simulator

Generate synthetic Windows, Linux, firewall, DNS and cloud logs from a virtual fleet, or mix recorded Splunk attack data with synthetic and imported baseline logs. The CLI and embedded dashboard share the same Go pipeline for rate control, scenario selection, queueing, delivery and reporting.

See the [recorded replay guide](docs/REPLAY.md) for offline setup, the three-scenario showcase, rule discovery, coverage reports and isolated Spectra validation. Replay is disabled by default.

## 1. Choose a test

| Goal | Command | Evidence |
| --- | --- | --- |
| Check local delivery | `go run ./cmd/soc-sim -mode run -transport mock -eps 1000 -duration 5` | A private loopback receiver counts events |
| Use the dashboard locally | `go run ./cmd/soc-sim -mode server -transport mock` | Live counters, queue occupancy, failures and SQLite history |
| Verify all six sources independently | `python tools/verify_clickhouse.py` | A disposable ClickHouse container counts rows by source. The external timer includes the SQL query |
| Validate 100k indexed EPS | `go run ./cmd/soc-sim -mode benchmark -eps 110000 -duration 10` | HTTP ingestion and ordered SQLite readback |
| Send to a collector | `go run ./cmd/soc-sim -mode run -config config.yaml` | Transport outcomes and a worksheet for downstream checks |

The [independent ClickHouse run](docs/clickhouse-sample.json) measured **105,459 indexed EPS** with all six source counts matching. Only this optional test requires Docker.

The checked-in destination is `http://127.0.0.1:8888/http.events`. The benchmark always replaces the destination and token. Allow over 1 GB of temporary disk space. See [measured results and limitations](BENCHMARK_RESULTS.md).

## 2. System Architecture

```mermaid
flowchart TD
    subgraph ConfigFleet ["1. Configuration & Fleet Engine"]
        CFG["YAML Configuration<br/>(config.yaml)"] --> FM["Fleet Manager<br/>(Deterministic PRNG)"]
        FM --> EP["Virtual Fleet Inventory<br/>(250+ Logical Endpoints across 5 Subnets)"]
    end

    subgraph CoreEngine ["2. Generation & Scenario Pipeline"]
        EP --> Sched["Rate scheduler<br/>(10 ms ticks)"]
        Sched --> Orch["Scenario Orchestrator<br/>(Benign vs Threat Blending)"]
        Orch --> Normal["Benign Baseline Generator"]
        Orch --> Attack["MITRE ATT&CK Engine<br/>(T1110, T1046, T1071, T1059)"]
        Normal --> Formatter["Pooled Formatters<br/>(Windows XML, Syslog, PAN-OS, BIND9)"]
        Attack --> Formatter
        Pool["sync.Pool Reusable<br/>ByteBuffer"] <--> Formatter
    end

    subgraph ForwardingPipe ["3. Delivery & Forwarding Layer"]
        Formatter --> RingQ["Bounded ring buffer<br/>(FIFO, Backpressure Policy)"]
        RingQ --> Fwd["Batch writer"]
        Fwd -->|Streaming TCP / TLS| DestTCP["Spectra SIEM / Syslog<br/>(Port 5140)"]
        Fwd -->|Batched HTTP/S| DestHEC["Spectra HEC / Splunk<br/>(Port 8088)"]
    end

    subgraph AccountingLayer ["4. Accounting & Web Management"]
        Fwd --> Ledger["Delivery accounting"]
        Ledger --> SQLite[Redacted run history]
        Ledger --> Reports["Multi-Format Reports<br/>(HTML, JSON, CSV & Spectra Worksheet)"]
        Ledger --> Hub["Live Telemetry Hub<br/>(WebSocket & SSE Broadcaster)"]
        Hub --> UI["Embedded SPA Dashboard<br/>(http://127.0.0.1:8080)"]
    end
```

---

## 3. Quickstart Guide

### 3.1 Installation & Build
```powershell
# Clone the repository
git clone https://github.com/iaditya8/soc-telemetry-simulator.git
cd soc-telemetry-simulator

# Run all automated tests
go test -v ./...

# Build the optimized production binary
go build -ldflags="-s -w" -o bin/soc-sim.exe ./cmd/soc-sim
```

### 3.2 Running the simulator

#### Mode 1: Embedded Web Dashboard & REST API
Launches the embedded management dashboard at `http://127.0.0.1:8080`:
```powershell
.\bin\soc-sim.exe -mode server -config config.yaml
```

#### Mode 2: Headless CLI Simulation
Executes a scheduled run directly from the command line:
```powershell
.\bin\soc-sim.exe -mode run -eps 5000 -duration 30
```

#### Mode 3: Standalone Mock Spectra SIEM Receiver
Starts an in-memory test receiver listening for TCP on 5140 and Splunk HEC on 8088:
```powershell
.\bin\soc-sim.exe -mode receiver -receiver-tcp-port 5140 -receiver-hec-port 8088
```

#### Mode 4: 100k+ EPS Hardware Benchmark
Runs an automated stress benchmark verifying throughput and memory guardrails:
```powershell
.\bin\soc-sim.exe -mode benchmark -eps 110000 -duration 10
```

---

## 4. Supported Log Sources & MITRE ATT&CK Matrix

All supported telemetry formats are **Tier 2: Synthetic Schema-Conformant** (synthesized directly against official vendor schemas without artificial envelopes):

| Source Family | Format Identifier | Wire Standard | MITRE ATT&CK Mapping | Verification Method |
| :--- | :--- | :--- | :--- | :--- |
| **Windows Security** | `windows_xml` | Event Schema 2.0 (4624, 4625, 4688, 4720) | `T1110.001` (Brute Force), `T1059.001` (PowerShell) | Microsoft XML Schema Match |
| **Linux Syslog** | `linux_syslog` | RFC 3164 BSD & RFC 5424 Structured | `T1110.001` (SSH Brute Force) | RFC 5424 Header Regex |
| **Firewall** | `paloalto_panos`| PAN-OS 10.x/11.x 54-Column CSV | `T1046` (Network Port Scan) | Strict 54-Column Count |
| **DNS Server** | `bind9_dns` | ISC BIND 9 Query Standard | `T1071.004` (DNS C2 Beaconing) | BIND Client Regex Match |
| **AWS CloudTrail** | `aws_cloudtrail`| CloudTrail JSON 1.08 | `T1078.004` (Cloud Account Compromise) | JSON Schema & Field Match |
| **Microsoft Entra ID**| `azure_entraid` | Azure Monitor JSON | `T1110.003` (Password Spraying) | JSON Schema & Status Code Match |

---

## 5. Delivery Accounting & The Spectra Reconciliation Invariant

An HTTP acknowledgement records gateway acceptance. A successful TCP or TLS flush has no application receipt, so its outcome is `Unknown`. Check parsing, indexing and alerting separately. The HTML and CSV files include a worksheet for reconciling a run against an external SIEM.

## 6. Audit a run

The latest `summary.json`, `breakdown.csv` and `report.html` go to `ledger.report_output_dir`. When `ledger.enable_sqlite` is enabled, the `runs` table in `ledger.database_path` retains previous summaries. The dashboard reads the latest 100 through `GET /api/history`.

See [delivery invariants](docs/METRICS_AND_RECONCILIATION.md) and [benchmark evidence](BENCHMARK_RESULTS.md) for what each count establishes.

## 7. Complete Documentation Suite

For comprehensive technical specifications, developer manuals, and operator guides, consult the dedicated documentation:

- [System Architecture & Component Responsibilities](docs/ARCHITECTURE.md)
- [Log Sources, Fidelity Classification & Schema Catalog](docs/LOG_SOURCES_AND_FIDELITY.md)
- [Operator Guide, Configuration Reference & REST API Manual](docs/OPERATOR_GUIDE.md)
- [Metrics Definition, Delivery Accounting & Spectra Reconciliation](docs/METRICS_AND_RECONCILIATION.md)
- [Performance Benchmarks & Hardware Resource Assessment](docs/PERFORMANCE_BENCHMARKS.md)
- [Security Considerations & Reliability Architecture](docs/SECURITY_AND_RELIABILITY.md)
- [Testing Taxonomy, Verification Suite & Evidence Matrix](docs/TESTING_AND_VERIFICATION.md)
- [Troubleshooting Guide & Frequently Asked Questions (FAQ)](docs/TROUBLESHOOTING_AND_FAQ.md)
- [Changelog & Release Notes (v1.0.0)](docs/CHANGELOG.md)

---

## 8. License & Handover

This project is licensed under the MIT License. Prepared and audited for professional handover.

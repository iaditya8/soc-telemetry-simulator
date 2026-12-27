# System Architecture & Technical Specification

## 1. Shared run lifecycle

`pkg/pipeline.New` builds the fleet, queue and counters from validated settings. The CLI and embedded server each call `Run.Execute` once per run. The dashboard reads snapshots from that run. A cancellation stops generation, drains the queue and flushes the final partial batch before reports are written.

## 2. High-Level System Architecture

The CLI and dashboard use the same fleet, generator, delivery queue and counters.

```mermaid
flowchart TD
    subgraph Configuration ["1. Configuration & Fleet Layer"]
        CFG["YAML Configuration<br/>(config.yaml)"] --> FM["Fleet Manager<br/>(Deterministic PRNG)"]
        FM --> EP["Virtual Fleet Inventory<br/>(250+ Endpoints, 5 Subnets)"]
    end

    subgraph Generation ["2. Generation & Scenario Pipeline"]
        EP --> Sched["Rate scheduler<br/>(10 ms ticks)"]
        Sched --> Orch["Scenario Orchestrator<br/>(Normal vs Suspicious Blending)"]
        Orch --> Benign["Benign Generator<br/>(Routine Activity)"]
        Orch --> Attack["MITRE ATT&CK Engine<br/>(T1110, T1046, T1071, T1059)"]
        Benign --> Formatter["Pooled Native Formatters<br/>(Windows XML, Syslog, PAN-OS, BIND9)"]
        Attack --> Formatter
        Pool["sync.Pool Reusable<br/>ByteBuffer"] <--> Formatter
    end

    subgraph Forwarding ["3. Forwarding & Delivery Pipeline"]
        Formatter --> RingQ["Bounded ring buffer<br/>(FIFO, Backpressure Policy)"]
        RingQ --> FwdEngine["Batch writer"]
        FwdEngine -->|TCP/TLS Stream| DestTCP["Spectra SIEM / Syslog<br/>(Port 5140)"]
        FwdEngine -->|HTTP/S batches| DestHEC["Spectra HEC / Splunk<br/>(Port 8088)"]
    end

    subgraph Accounting ["4. Accounting & Management"]
        FwdEngine --> Ledger["Delivery accounting"]
        Ledger --> SQLite[Redacted run history]
        Ledger --> Reporter["Report Generator<br/>(HTML, JSON, CSV & Spectra Worksheet)"]
        Ledger --> Hub["Live Telemetry Hub<br/>(WebSocket & SSE Broadcaster)"]
        Hub --> UI["Embedded Single-Page UI<br/>(127.0.0.1:8080)"]
    end
```

---

## 3. Subsystem Breakdown & Component Responsibilities

### 3.1 Fleet Synthesis Subsystem (`pkg/fleet`)
- **`FleetManager`**: Synthesizes hundreds of persistent logical endpoints using a deterministic pseudo-random number generator seed (`cfg.Simulation.RandomSeed`).
- **Endpoint Attributes**: Each logical device maintains an isolated identity including Hostname, IP address (partitioned across 5 enterprise subnets: Corporate Workstations, Linux DMZ, Internal Servers, Firewalls, Active Directory Domain Controllers), MAC address, Operating System version, Assigned Role, and dynamic PID progression.
- **Subnet Gateway Reservation**: Ensures `.1` addresses within simulated subnets are reserved for default gateways and firewalls.

### 3.2 Core Generator Subsystem (`pkg/generator`, `pkg/buffer`)
- **`Engine`**: Coordinates workers and manages the lifecycle of active simulation runs.
- **`Scheduler`**: Uses elapsed 10 ms intervals to distribute integer worker quotas, with bounded catch-up after a missed tick.
- **`ByteBuffer` & `BufferPool`**: A zero-allocation byte slice management pool. Formatters write directly into pre-allocated memory slabs, formatting integers, timestamps, and strings without intermediate heap allocations (`0 allocs/op`).

### 3.3 Enterprise Formatter Subsystem (`pkg/formatter`)
- **`WindowsXMLFormatter`**: Generates conformant Windows Event Log XML schema 2.0 payloads for Security Events 4624 (Logon Success), 4625 (Logon Failure), 4688 (Process Creation with CLI), and 4720 (User Account Creation).
- **`LinuxSyslogFormatter`**: Produces RFC 3164 (traditional BSD) and RFC 5424 (structured) syslog records for `sshd`, `sudo`, and `systemd` facilities.
- **`PaloAltoFormatter`**: Generates 54-column CSV records strictly conforming to Palo Alto Networks PAN-OS 10.x/11.x wire format for `TRAFFIC` (allow/deny) and `THREAT` (vulnerability/spyware) logs.
- **`BIND9Formatter`**: Formats ISC BIND 9.x DNS standard query logs covering A, AAAA, TXT, MX, and CNAME query types.

### 3.4 Adversary Scenario Subsystem (`pkg/scenario`)
- **`ScenarioOrchestrator`**: Interweaves benign telemetry with coordinated, multi-stage cyber adversary attacks according to the configured `SuspiciousRatio`.
- **Supported MITRE ATT&CK Scenarios**:
  - `T1110.001`: Password Guessing (Brute Force) against Windows NTLM/Kerberos and Linux SSH.
  - `T1046`: Network Service Discovery (Port Scan) targeting sequential TCP services.
  - `T1071.004`: Application Layer Protocol (DNS C2 Beaconing) with randomized query subdomains.
  - `T1059.001`: Command and Scripting Interpreter (Obfuscated PowerShell Execution) executing base64 payloads.

### 3.5 Queue and delivery

`RunTo` transfers pooled buffers to a mutex-protected FIFO ring. The queue records admissions before publishing a buffer. In pause mode producers wait for space. In drop mode a full ring releases the incoming buffer and returns an error. A 100 ms heap sample feeds the memory guard.

The run owns batch limits, a flush timer, and per-source counts for the outstanding batch. The destination client copies each record into its writer before the buffer returns to the pool. The run resolves the batch after the flush. A fatal error stops producers and marks remaining queued records aborted.

### 3.6 Accounting, reports and web control

The accounting engine tracks lifecycle counts per source plus generated totals per endpoint and scenario. The web hub samples the same counters and queue every 250 ms. See [delivery reconciliation](METRICS_AND_RECONCILIATION.md) for the final checks.

`pkg/report` saves the latest HTML, JSON and CSV files. When enabled, SQLite stores one redacted JSON summary per run keyed by run ID. The benchmark uses a separate disposable database for raw indexed payloads, described in [benchmark results](../BENCHMARK_RESULTS.md).

## Recorded telemetry extension

With replay enabled, the pipeline prepares the capture selection before starting the run clock. An ordered producer merges the recorded timeline with the baseline using 10 ms quotas. Capture files from the same directory share a timeline. The producer sorts each capture in temporary SQLite storage, caching small selections in memory. A separate SQLite catalog holds persistent metadata. The producer passes the original source, sourcetype, host and event time alongside the pooled payload to the existing ring and writer.

The [recorded replay guide](REPLAY.md) describes the optional producer, offline catalog, Spectra integration and its evidence boundaries.

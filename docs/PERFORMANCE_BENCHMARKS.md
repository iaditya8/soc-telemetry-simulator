# Performance measurement guide

See [the current isolated benchmark](../BENCHMARK_RESULTS.md) for the reproducible command, measured indexed EPS, memory sampling and the validation criteria. The [sample JSON](benchmark-sample.json) includes source, endpoint and scenario totals.

## Interpreting component benchmarks

```powershell
go test -run '^$' -bench . -benchmem ./pkg/generator ./pkg/formatter ./pkg/forwarder ./pkg/ledger
```

Individual benchmarks isolate operations such as formatting a single record or buffering a TCP write. Compare them under the same workload and platform. Their rates cannot be combined into an indexed EPS estimate.

The historical tables below predate the shared pipeline. The earlier CLI benchmark consumed buffers in memory and supplied no receiver or index evidence.

## 2. Benchmark Test Environment

All benchmarks were conducted natively without virtualization or container runtimes:

| Component | Specification |
| :--- | :--- |
| **Operating System** | Microsoft Windows 11 Pro 64-bit (Build 22631) |
| **Processor (CPU)** | 12th Gen Intel(R) Core(TM) i5-12500H (12 physical cores: 4 P-cores + 8 E-cores, 16 logical threads, 2.50 GHz base, up to 4.50 GHz boost) |
| **System Memory (RAM)**| 16.0 GB DDR4/DDR5 |
| **Go Runtime Environment**| Go version `go1.24` (windows/amd64) |
| **Virtualization** | **Bare Metal Host** (Zero Docker, Zero Podman, Zero Hyper-V/WSL/VMware) |
| **Loopback Stack** | Microsoft Windows Loopback Adapter (`127.0.0.1`) |

---

## 3. Micro-Benchmark Suite Results

Measured via standard Go benchmark harness (`go test -bench="." -benchmem`):

### 3.1 Telemetry Engine & Rate Scheduler (`pkg/generator`)

| Benchmark Name | Iterations | Latency (ns/op) | Measured Throughput | Memory (B/op) | Allocs/op |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `BenchmarkMemoryGeneration100kEPS` | 2,165,017 | 541.9 ns/op | **1,845,358 EPS** | 0 B/op | **0 allocs/op** |
| `BenchmarkEngineThroughput100kEPS` | 1,528,936 | 774.2 ns/op | **1,291,655 EPS** | 0 B/op | **0 allocs/op** |
| `BenchmarkByteBufferAppend` | 96,981,451 | 12.85 ns/op | **77,805,447 ops/s** | 0 B/op | **0 allocs/op** |

### 3.2 Enterprise Raw Log Formatters (`pkg/formatter`)

Every formatter formats directly into pooled byte buffers without string concatenation or intermediate object allocation:

| Formatter Subsystem | Target Log Type | Iterations | Latency (ns/op) | Measured Throughput | Memory | Allocs/op |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| `LinuxSyslogFormatter` | RFC 3164 BSD Syslog | 6,507,933 | 166.8 ns/op | **5,995,203 logs/s** | 0 B/op | **0 allocs/op** |
| `LinuxSyslogFormatter` | RFC 5424 Structured Syslog | 5,020,604 | 412.8 ns/op | **2,422,480 logs/s** | 0 B/op | **0 allocs/op** |
| `BIND9Formatter` | DNS Query (A/AAAA/TXT) | 1,500,734 | 863.9 ns/op | **1,157,532 logs/s** | 0 B/op | **0 allocs/op** |
| `WindowsXMLFormatter` | Event 4688 Process Creation | 426,619 | 2,659.0 ns/op | **376,081 logs/s** | 0 B/op | **0 allocs/op** |
| `PaloAltoFormatter` | PAN-OS 54-Column CSV | 436,215 | 2,666.0 ns/op | **375,093 logs/s** | 0 B/op | **0 allocs/op** |
| `WindowsXMLFormatter` | Event 4624 Logon Success | 391,258 | 3,203.0 ns/op | **312,207 logs/s** | 0 B/op | **0 allocs/op** |

### 3.3 Universal Forwarder Pipeline (`pkg/forwarder`)

| Network Forwarder | Configuration / Wire Framing | Iterations | Latency (ns/op) | Measured Throughput | Allocs/op |
| :--- | :--- | :---: | :---: | :---: | :---: |
| `TCPForwarder` | Streaming TCP (`NewlineFraming`) | 10,173,922 | 118.2 ns/op | **8,460,236 EPS** | **0 allocs/op** |
| `HECForwarder` | Splunk HEC HTTP (Batched Gzip) | 6,169,322 | 224.9 ns/op | **4,446,420 EPS** | **0 allocs/op** |
| `MockReceiver` | Mock Spectra SIEM Receiver | 7,816,886 | 169.9 ns/op | **7,816,886 EPS** | 1 alloc/op |

### 3.4 Delivery Accounting & MITRE ATT&CK Engine (`pkg/ledger`, `pkg/scenario`)

| Component | Benchmark Target | Latency (ns/op) | Measured Throughput | Allocs/op |
| :--- | :--- | :---: | :---: | :---: |
| `ScenarioOrchestrator` | Adversary selection decision | 12.44 ns/op | **80,385,852 ops/s** | **0 allocs/op** |
| `Scenario` | Stateful ATT&CK step synthesis | 1,866.0 ns/op | **535,905 steps/s** | **0 allocs/op** |
| `xxHash64` | 64-bit payload fingerprinting | 43.01 ns/op | **23,250,406 hashes/s**| **0 allocs/op** |
| `AccountingEngine` | Atomic 7-state counter recording | 374.5 ns/op | **2,670,226 records/s**| **0 allocs/op** |
| `RingLedger` | Monotonic 32-byte circular ledger | 484.1 ns/op | **2,065,688 records/s**| **0 allocs/op** |

---

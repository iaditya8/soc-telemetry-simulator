# Isolated HTTP ingestion benchmarks

## Independent ClickHouse verification

A separate ClickHouse 26.8.36 process indexed **1,100,000 events at 105,458.9 EPS**. An external timer measured 10.4306 seconds from launching the Linux CLI inside the test container through the final grouped SQL query. The simulator reported 10.0277 seconds through its last flush. All six scenarios emitted events. [Machine-readable evidence](docs/clickhouse-sample.json)

| Source | Generated | Counted in ClickHouse |
| --- | ---: | ---: |
| Windows | 488,685 | 488,685 |
| Linux | 308,668 | 308,668 |
| PAN-OS | 180,292 | 180,292 |
| BIND9 | 110,881 | 110,881 |
| CloudTrail | 4,314 | 4,314 |
| Entra ID | 7,160 | 7,160 |

Run `python tools/verify_clickhouse.py` with Python 3, Go and Docker configured for Linux amd64 containers. This optional check creates a disposable container with networking disabled and no published ports. The simulator and database communicate over its private loopback interface. Docker limits them to six CPUs and 2 GiB of memory. The MergeTree table uses a temporary RAM-backed volume, synchronous inserts and a materialized source column derived from the submitted bytes. The run targets 110,000 EPS for ten seconds with a 5,000-event batch limit.

The script checks the queried counts against the generated totals for each source, the HTTP acknowledgement count and the expected workload. It requires at least 100,000 measured EPS including the query. This checks database ingestion and source classification under these settings. An external SIEM may add parsing, enrichment, durable storage, correlation and alerting costs.

## Built-in SQLite benchmark

On December 27, 2026, the Windows amd64 binary built with Go 1.27.0 indexed **109,909.9 events per second** through a loopback HTTP receiver backed by a temporary SQLite database. [Full redacted run summary](docs/benchmark-sample.json)

| Measurement | Result |
| --- | ---: |
| Run ID | RUN-1798325077984488200 |
| Target | 110,000 EPS for 10 seconds |
| Elapsed through final flush | 10.0081993 s |
| Generated, enqueued, submitted and HTTP acknowledged | 1,100,000 each |
| Receiver frame count | 1,100,000 |
| Rows read back from the index | 1,100,000 |
| Normal / suspicious | 1,045,218 / 54,782 |
| Dropped, aborted, rejected, failed or unknown | 0 |
| SHA-256 over ordered payloads | Identical on send and readback |
| Sampled peak Go heap / GC cycles | 9.36 MiB / 852 |

### Reproduce

```powershell
go build -ldflags="-s -w" -o bin/soc-sim.exe ./cmd/soc-sim
.\bin\soc-sim.exe -mode benchmark -eps 110000 -duration 10
```

Use the checked-in `config.yaml`. This sample used 100 endpoints, 5% requested suspicious events, a 50,000-event ring in pause mode and batches of up to 500 records. The target includes headroom for the final flush. A result above 100,000 indexed EPS requires the measured rate to cross that threshold. The general pass flag also works for smaller tests and allows 5% pacing tolerance.

### Mixed recording benchmark

The [mixed load profile](configs/mixed-load.yaml) used 95% synthetic baseline and 5% cycling recorded XML events from the three Splunk captures on Windows. Each run used a separate loopback SQLite index. All four ordered payload digests matched. The timed phase excludes dataset preparation and the final independent readback.

| Target EPS | Seconds | Indexed records | Indexed EPS | Sampled peak Go heap (MiB) |
| ---: | ---: | ---: | ---: | ---: |
| 1,000 | 60 | 60,000 | 999.96 | 4.79 |
| 10,000 | 300 | 3,000,000 | 9,999.76 | 10.57 |
| 50,000 | 120 | 6,000,000 | 49,995.07 | 17.43 |
| 100,000 | 60 | 6,000,000 | 99,926.48 | 25.87 |

These results measure local indexing. Spectra's parsing, rule evaluation and alert storage require separate measurements.

### Measurement boundary

The benchmark starts a private HTTP listener on a random loopback port in the simulator process. It overrides the destination and clears credentials. The timer covers generation, formatting, queuing, transmission, receiver processing, database commits and the final flush. Each HTTP success follows a committed transaction. The receiver counts line-delimited records independently.

After timing ends, the verifier reads all rows in primary-key order, rebuilds the newline framing, and compares a digest of the stored stream with the sender digest. The process exits unsuccessfully on incomplete counts, mismatch, accounting failure, cancellation, a sampled heap of at least 500 MiB or throughput below 95% of target. The index is removed on return.

The disposable index uses a memory journal and disables synchronous disk flushes. This measures local ingestion into a queryable index. It excludes crash durability, external SIEM parsing, search refresh, detection and alert latency. Go heap samples exclude the OS file cache and can miss short peaks. Run history uses a separate SQLite database with normal durability settings.

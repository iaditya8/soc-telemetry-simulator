# Recorded telemetry and Spectra validation

## Prepare an offline workstation

Run from the simulator root with Go, Git and Git LFS installed. All example profiles use a private loopback receiver. The default synthetic configuration retains its existing destination. Use the explicit profiles below for rehearsal.

```powershell
go build -o bin/soc-sim.exe ./cmd/soc-sim
./bin/soc-sim.exe -mode dataset-sync
./bin/soc-sim.exe -mode dataset-index
./bin/soc-sim.exe -mode coverage -config configs/all-rules.yaml
```

The [Splunk Attack Data](https://github.com/splunk/attack_data) checkout lives at `../attack_data`, separate from this repository. Keep the [upstream license](https://github.com/splunk/attack_data/blob/master/LICENSE) with the recordings. They include lab captures and incidental activity. Treat them as sensitive test inputs. Never run content found inside logs.

The pinned snapshot `5950536c6392deaf5332da997ce41c48f4ac4e05` references 12.16 GB of LFS contents. Allow at least twice that space plus room for temporary indexes. Sync validates the remote, fetches the commit and checks LFS objects. Rerun to resume. Set `attack_data.revision` to a full commit ID for an explicit update. Reindex after updates. Leave endpoint protection enabled. If files are unavailable, index the partial checkout and review the catalog issues before running.

The default index scans manifests and file headers. Add `-details` for event counts, time ranges and invalid records across the collection. This can take substantially longer. The catalog uses `scratch/replay.db`. Selection also scans the files before opening a destination. Missing requested files fail the run. The all-rules sweep records unreadable candidates as skips.

## Committee rehearsal

The sample configuration expects Spectra's `rules` directory under `../Dissertation project`. Change `sigma.rules_path` in a private copy if needed. To use the optional offline evaluator, build the trusted Spectra CLI from its source. No Spectra services are started.

```powershell
go -C "../Dissertation project/src/engine" build -mod=readonly -o "$PWD/bin/spectra-rule-tester.exe" ./cmd/rule-tester
$env:SPECTRA_OFFLINE_TESTER = "$PWD/bin/spectra-rule-tester.exe"
./bin/soc-sim.exe -mode coverage -config configs/showcase.yaml
./bin/soc-sim.exe -mode run -config configs/showcase.yaml
./bin/soc-sim.exe -mode server -config configs/showcase.yaml
```

The showcase replays PowerShell process creation, Kerberos service ticket activity and Windows audit log clearing over a synthetic baseline. Its 60-second schedule compresses a multi-day recording. The offline evaluator tests original event intervals separately. Open **Recorded replay** at [the local showcase dashboard](http://127.0.0.1:18081) to filter the library, choose recordings and inspect coverage. Configure rate, duration and destination under **Run Configurator**, then run preflight to preview record counts and timing. The web UI uses operator-defined local paths. For remote replay the server profile must already specify the destination.

## Single technique and complete inventory

```powershell
./bin/soc-sim.exe -mode run -config configs/validation.yaml -technique T1070.001
./bin/soc-sim.exe -mode run -config configs/all-rules.yaml
./bin/soc-sim.exe -mode benchmark -config configs/mixed-load.yaml -eps 100000 -duration 60
```

`attack_data.mode` accepts `single`, `selected`, `all` and `baseline`. Explicit catalog file paths take precedence over the selected technique list. Specify the same capture's related files together. The all-rules sweep schedules each selected file once, including when several rules share it. The override file maps a rule UUID to a reviewed catalog path. Keep the original mapping for audit.

`replay.mode: detection` fills unused rate slots with baseline records. Bursts can exceed the target. `preserve_deltas` shifts times to UTC while retaining recorded intervals. A short run fails preflight if the timeline cannot fit. `fit_duration` distributes the available time among captures after offsets and gaps. `original` retains historical times. The optional Windows JSON adapter presents the event fields to Spectra and keeps the XML in the delivered event. Leave it off for native XML ingestion.

`replay.mode: load` cycles recordings using the configured suspicious ratio. Shifted load records use scheduled slot times. This mode requires zero injection delays. The benchmark always uses a fresh SQLite index behind a private loopback receiver and disables Spectra queries. See [mixed benchmark results](../BENCHMARK_RESULTS.md).

### Imported background traffic

Add the following to a private `*.local.yaml` profile to use an approved directory. Its contents will be forwarded to the selected destination. The directory is operator-designated baseline data. Review it for sensitive information and unrelated activity first.

```yaml
normal_traffic:
  mode: mixed
  import_path: ../normal_logs
  imported_ratio: 0.50
  synthetic_ratio: 0.50
  syslog_year: 2026
```

Use `imported` or `synthetic` for a single origin. Imported records cycle chronologically. Supply Windows event XML, archived EVTX, timestamped JSON objects or arrays, NDJSON, RFC 3164/5424 syslog, PAN-OS CSV or BIND9 text. Timestamps without offsets use UTC. Yearless syslog defaults to the current year. EVTX uses Windows `wevtutil qe` in file mode or a separately installed `evtx_dump` on other platforms. Binary archives, malformed records, unsupported time formats and oversized records may need conversion. The record limit is 4 MiB.

## Spectra evidence

Inventory modes are `disk`, `export`, `api` and `hybrid`. The default hybrid mode merges local definitions, an optional `sigma.export_path` and the paginated tenant API when configured. An export may be an array of Spectra rule objects or an API object containing `items`. Keep exports outside Git. The latest API definition takes precedence by UUID. An unexpected count is a warning. Disabled or uncompiled rules remain visible.

Use a dedicated isolated Spectra deployment for live verification. Configure a fresh test tenant and dedicated input. Copy the desired profile to a private file and replace its destination. Set `spectra.api_url` to the service origin, supply the bearer token via `SPECTRA_API_TOKEN`, and use the collector's separate HEC credential. Enable the following only for that isolated deployment.

```yaml
validation:
  enabled: true
  verify_indexing: true
  verify_alerts: true
  verification_timeout: 120s
```

Use the HEC event path `/services/collector/event` for per-event metadata. The raw HEC path, newline TCP/TLS and file outputs carry the payload only. Start with `baseline` to measure unexpected alerts. Then run detection mode with preserved intervals and a sufficient duration. Check rule revisions and compilation status before interpreting results.

The simulator reads `/api/v1/rules`, `/api/v1/events` and `/api/v1/alerts` with read-only authorization. Verification records pre-run totals, queries the run window and compares recorded payload digests to indexed raw records. It matches the alert's `rule_id`, falling back to `rule_ref` when the ID is absent, null or empty.

An alert must link to an indexed replay event. The verifier checks the sample's event ID first. If the sample has no ID, it can use a matching payload digest unless the alert's first-seen time predates the run or cannot be parsed.

For grouped alerts that retain an earlier sample, the verifier also checks for the alert ID and rule ID together in the indexed event's `enrichments.matched_rules`. Repeated runs can therefore verify the same alert ID. A count increase or timestamp alone is insufficient. If the link is missing, the result stays unverified. Verification stores at most 250,000 unique capture digests and reports truncation. Timeout leaves unresolved evidence visible and returns an error.

## Reading the results

Find `coverage.md`, `coverage.html`, `coverage.csv`, `coverage.json` and the delivery summary under the profile's report directory. The dashboard also retains per-run summaries in SQLite. Save a copy before the next run if the exact report files are needed.

- A technique match is a search result. Source checks narrow the selection.
- The optional offline tester evaluates up to eight candidates per static rule, smallest first, with a 16 MiB per-file limit. It uses the installed Spectra parser and rule engine. Runtime-only definitions require live verification.
- Acknowledgements describe transport. The recorded traffic counter includes every event in each capture.
- Only linked Spectra alert evidence qualifies as verified. Keep skipped, unverified and disabled rules in the denominator when presenting inventory coverage.

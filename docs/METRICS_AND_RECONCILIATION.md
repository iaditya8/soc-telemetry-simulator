# Delivery accounting and SIEM reconciliation

During recorded replay, the suspicious counter measures all events from selected attack captures. Each event contributes once under the capture's first technique. Some captures include ordinary activity. Imported and synthetic background events contribute to normal traffic. Recorded and imported events use ordinal zero outside the generated fleet. See [replay evidence](REPLAY.md) for offline matches and verified alert attribution.

## What each total means

| Stage | Measurement |
| --- | --- |
| Generated | A formatted event, classified as normal or suspicious, with its source and one-based fleet ordinal |
| Enqueued | Admitted to the bounded ring |
| Dropped | Rejected locally by the overflow policy or memory guard |
| Submitted | Included in an attempted destination batch |
| Acknowledged | HTTP 2xx response, excluding explicit HEC error codes |
| Rejected | HTTP 4xx or an explicit nonzero HEC response code |
| Failed | Transport error, server failure or unsuccessful batch flush |
| Unknown | TCP, TLS or local file write without an application receipt |
| Aborted | Admitted to the ring but never submitted after a forwarding failure |
| Retries | Separate attempt counter. The shared writer stops on a failed batch to avoid ambiguous replay |

The dashboard samples generated EPS every 250 ms. The report divides generated events by elapsed time through drain. Only isolated benchmark reports include an independently measured indexed count.

## Reconcile a completed run

```text
Generated = Normal + Suspicious
Generated = Enqueued + Dropped
Enqueued = Submitted + Aborted
Submitted = Acknowledged + Rejected + Failed + Unknown
```

The pipeline also verifies queue admission, dequeue and drop totals, an empty final queue, source-level conservation, endpoint totals and scenario counts. A balanced run can still have delivery failures. Check the error field and the individual outcomes.

## External SIEM checks

1. Choose a dedicated input or isolated index and record its starting count. Save the run ID and timestamps from `summary.json`.
2. After the collector drains, query the index for this input and time window. Compare the increase with submitted and acknowledged totals. TCP writes cannot establish a receiver count.
3. Compare source totals, parsing errors, timestamps and field extraction. The normal and suspicious classifications describe generated events. Vendor payloads may lack those labels, so adapt worksheet queries to your schema.
4. Verify detections against the selected scenarios and the SIEM rules. Alerts may combine multiple records or require thresholds. Count indexed events and alerts separately.

The interactive worksheet is in `report.html`. Its CSV counterpart is included in `breakdown.csv`. SQLite retains the redacted JSON summary in `runs.summary`.

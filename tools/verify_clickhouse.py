"""Independent HTTP ingestion check in a disposable, network-isolated ClickHouse container."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
IMAGE = "clickhouse/clickhouse-server:26.8.36"
EPS = 110_000
SECONDS = 10
CONFIG = f"""
simulation:
  target_eps: {EPS}
  duration_seconds: {SECONDS}
  active_scenarios: ["T1110.001", "T1046", "T1071.004", "T1059.001", "T1078.004", "T1110.003"]
destination:
  transport: hec
  host: 127.0.0.1
  port: 8123
  path: /services/collector/raw
  batch_size_events: 5000
  batch_flush_timeout_ms: 1000
ledger:
  enable_sqlite: false
  report_output_dir: /tmp/soc-check
"""
HANDLER = """
<clickhouse>
  <http_handlers replace="replace">
    <rule>
      <url>/services/collector/raw</url>
      <methods>POST</methods>
      <handler>
        <type>predefined_query_handler</type>
        <query>INSERT INTO events (line) SETTINGS async_insert=0 FORMAT `LineAsString`</query>
      </handler>
    </rule>
    <defaults/>
  </http_handlers>
</clickhouse>
"""
# Derive the source from the stored bytes independently of simulator metadata.
TABLE = """
CREATE TABLE events (
  line String,
  family LowCardinality(String) MATERIALIZED multiIf(
    startsWith(line, '{"eventVersion":'), 'cloudtrail',
    startsWith(line, '{"id":'), 'entraid',
    startsWith(line, '<Event '), 'windows',
    startsWith(line, '1,'), 'paloalto',
    position(line, ' client @') > 0, 'bind9',
    startsWith(line, '<'), 'linux',
    'unclassified')
) ENGINE=MergeTree ORDER BY family
"""


def docker(*args):
    return subprocess.check_output(
        ["docker", *args], text=True, timeout=90, stderr=subprocess.STDOUT
    ).strip()


def verify(folder):
    binary = folder / "soc-sim"
    subprocess.run(["go", "build", "-o", str(binary), "./cmd/soc-sim"],
                   cwd=ROOT, env=dict(os.environ, GOOS="linux", GOARCH="amd64", CGO_ENABLED="0"),
                   check=True)
    binary.chmod(0o755)
    (folder / "config.yaml").write_text(CONFIG, encoding="utf-8")
    handler = folder / "collector.xml"
    handler.write_text(HANDLER, encoding="utf-8")
    container = docker(
        "run", "-d", "--rm", "--network", "none", "--cpus", "6", "--memory", "2g",
        "--tmpfs", "/var/lib/clickhouse:size=1g",
        "--mount", f"type=bind,src={folder},dst=/check,readonly",
        "--mount", f"type=bind,src={handler},dst=/etc/clickhouse-server/config.d/collector.xml,readonly",
        IMAGE,
    )

    def execute(*args):
        return docker("exec", container, *args)

    def query(sql):
        return execute("clickhouse-client", "--query", sql)

    try:
        for _ in range(60):
            try:
                if query("SELECT 1") == "1":
                    break
            except subprocess.CalledProcessError:
                pass
            time.sleep(0.5)
        else:
            raise RuntimeError("Isolated ClickHouse did not become ready")
        query(TABLE)
        start = time.perf_counter()
        output = execute("env", "GOMAXPROCS=3", "/check/soc-sim", "-mode", "run",
                         "-config", "/check/config.yaml")
        rows = query("SELECT family, count() FROM events GROUP BY family FORMAT TSV")
        elapsed = time.perf_counter() - start
        print(output.splitlines()[-1])
        summary = json.loads(execute("cat", "/tmp/soc-check/summary.json"))
        actual = {name: int(n) for name, n in (row.split("\t") for row in rows.splitlines())}
        accounting = summary["accounting"]
        expected = {k: v["Generated"] for k, v in accounting["BySourceFamily"].items()}
        count = sum(actual.values())
        rate = count / elapsed
        passed = (
            actual == expected and len(actual) == 6 and len(accounting["ByScenario"]) == 6
            and count == EPS * SECONDS == accounting["TotalAcknowledged"]
            and rate >= 100_000
        )
        evidence = {
            "image": IMAGE,
            "run_id": summary["run_id"],
            "generated_by_source": expected,
            "indexed_by_source": actual,
            "generated_by_scenario": accounting["ByScenario"],
            "acknowledged": accounting["TotalAcknowledged"],
            "indexed": count,
            "simulator_seconds": summary["duration_seconds"],
            "seconds_through_query": elapsed,
            "indexed_eps": rate,
            "passed": passed,
        }
        print(json.dumps(evidence, indent=2))
        if not passed:
            raise RuntimeError("Index verification failed")
    except subprocess.CalledProcessError as e:
        print(e.output[-480:])
        print(execute("grep", "Code:", "/var/log/clickhouse-server/clickhouse-server.err.log")[-650:])
        raise
    finally:
        docker("stop", "-t", "5", container)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="soc-check-") as tmp:
        verify(Path(tmp))

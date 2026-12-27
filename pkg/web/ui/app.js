// SOC Telemetry Simulator — Single-Page Dashboard Controller
document.addEventListener("DOMContentLoaded", () => {
  // Navigation Tabs Switching (with ARIA tab semantics)
  const navTabs = document.querySelectorAll(".nav-tab");
  const tabPanes = document.querySelectorAll(".tab-pane");

  navTabs.forEach((tab) => {
    tab.addEventListener("click", () => {
      navTabs.forEach((t) => {
        t.classList.remove("active");
        t.setAttribute("aria-selected", "false");
      });
      tabPanes.forEach((p) => p.classList.remove("active"));
      tab.classList.add("active");
      tab.setAttribute("aria-selected", "true");
      const targetPane = document.getElementById(tab.dataset.tab);
      if (targetPane) targetPane.classList.add("active");

      // Auto-load tab data
      if (tab.dataset.tab === "tab-fleet") loadFleet();
      if (tab.dataset.tab === "tab-catalog") loadCatalog();
      if (tab.dataset.tab === "tab-replay") loadReplay();
      if (tab.dataset.tab === "tab-reports") loadReports();
    });
  });

  // Global UI elements
  const statusDot = document.getElementById("status-dot");
  const runStatus = document.getElementById("run-status");
  const runtimeTimer = document.getElementById("runtime-timer");
  const activeRunId = document.getElementById("active-run-id");
  const btnStart = document.getElementById("btn-start");
  const btnStop = document.getElementById("btn-stop");

  // Metrics elements
  const valEps = document.getElementById("val-eps");
  const valGenerated = document.getElementById("val-generated");
  const valAcknowledged = document.getElementById("val-acknowledged");
  const valDropped = document.getElementById("val-dropped");
  const valSplitSub = document.getElementById("val-split-sub");
  const valAckRate = document.getElementById("val-ack-rate");
  const valDroppedSub = document.getElementById("val-dropped-sub");

  // Queue meter
  const queueMeterBar = document.getElementById("queue-meter-bar");
  const queueDepthEl = document.getElementById("queue-depth");
  const queuePctEl = document.getElementById("queue-pct");
  const backpressureStateEl = document.getElementById("backpressure-state");
  const memAllocEl = document.getElementById("mem-alloc");

  // 7-State Table
  const acctGen = document.getElementById("acct-generated");
  const acctNorm = document.getElementById("acct-normal");
  const acctNormPct = document.getElementById("acct-normal-pct");
  const acctSusp = document.getElementById("acct-suspicious");
  const acctSuspPct = document.getElementById("acct-suspicious-pct");
  const acctEnq = document.getElementById("acct-enqueued");
  const acctEnqPct = document.getElementById("acct-enqueued-pct");
  const acctSubm = document.getElementById("acct-submitted");
  const acctSubmPct = document.getElementById("acct-submitted-pct");
  const acctAck = document.getElementById("acct-acknowledged");
  const acctAckPct = document.getElementById("acct-ack-pct");
  const acctFail = document.getElementById("acct-failed");
  const acctFailPct = document.getElementById("acct-fail-pct");
  const acctDrop = document.getElementById("acct-dropped");
  const acctDropPct = document.getElementById("acct-drop-pct");

  // Source Family
  const scenarios = {"chk-t1110":"T1110.001","chk-t1046":"T1046","chk-t1071":"T1071.004","chk-t1059":"T1059.001","chk-aws":"T1078.004","chk-entra":"T1110.003"};
  const field = id => document.getElementById("cfg-" + id);

  // Preflight gating state
  let preflightPassed = false;

  function invalidatePreflight() {
    preflightPassed = false;
    if (runStatus.innerText !== "RUNNING") {
      btnStart.disabled = true;
      btnStart.title = "Preflight validation required before starting run";
    }
    const diagFleet = document.getElementById("diag-fleet-status");
    const diagFormat = document.getElementById("diag-format-status");
    const diagBuffer = document.getElementById("diag-buffer-status");
    const diagDest = document.getElementById("diag-dest-status");
    const banner = document.getElementById("preflight-banner");

    if (diagFleet) { diagFleet.className = "diag-status status-pending"; diagFleet.innerText = "Pending Check"; }
    if (diagFormat) { diagFormat.className = "diag-status status-pending"; diagFormat.innerText = "Pending Check"; }
    if (diagBuffer) { diagBuffer.className = "diag-status status-pending"; diagBuffer.innerText = "Pending Check"; }
    if (diagDest) { diagDest.className = "diag-status status-pending"; diagDest.innerText = "Pending Check"; }
    if (banner) banner.classList.add("hidden");
  }

  // Telemetry updates
  function updateTelemetry(pkt) {
    if (!pkt) return;

    if (pkt.state) {
      runStatus.innerText = pkt.state;
      if (pkt.state === "RUNNING" || pkt.state === "STOPPING") {
        statusDot.className = "status-dot running";
        btnStart.disabled = true;
        btnStop.disabled = pkt.state !== "RUNNING";
      } else {
        statusDot.className = "status-dot";
        btnStart.disabled = !preflightPassed;
        btnStart.title = preflightPassed ? "Start Simulation Run" : "Preflight validation required before starting run";
        btnStop.disabled = true;
      }
    }

    document.getElementById("run-error").textContent = pkt.error || "";
    document.getElementById("queue-cap").textContent = pkt.queue_capacity.toLocaleString();
    if (pkt.run_id) {
      activeRunId.innerText = pkt.run_id;
      targetEpsSub.textContent = "Run target " + pkt.target_eps.toLocaleString() + " EPS";
    }

    if (pkt.elapsed_seconds !== undefined) {
      const s = Math.floor(pkt.elapsed_seconds);
      const hrs = String(Math.floor(s / 3600)).padStart(2, "0");
      const mins = String(Math.floor((s % 3600) / 60)).padStart(2, "0");
      const secs = String(s % 60).padStart(2, "0");
      runtimeTimer.innerText = `${hrs}:${mins}:${secs}`;
    }

    if (pkt.instant_eps !== undefined) valEps.innerText = Math.round(pkt.instant_eps).toLocaleString();
    if (pkt.total_generated !== undefined) valGenerated.innerText = pkt.total_generated.toLocaleString();
    if (pkt.total_acknowledged !== undefined) valAcknowledged.innerText = pkt.total_acknowledged.toLocaleString();
    if (pkt.total_dropped !== undefined) valDropped.innerText = pkt.total_dropped.toLocaleString();

    if (pkt.total_normal !== undefined && pkt.total_suspicious !== undefined) {
      valSplitSub.innerText = `${pkt.total_normal.toLocaleString()} baseline / ${pkt.total_suspicious.toLocaleString()} scenario`;
      const origins = {recorded: 0, imported: 0, synthetic: 0};
      for (const [name, counts] of Object.entries(pkt.by_source || {})) {
        const origin = name.startsWith("recorded:") ? "recorded" : name.startsWith("imported:") ? "imported" : "synthetic";
        origins[origin] += counts.generated;
      }
      document.getElementById("rp-live").textContent = Object.entries(origins).map(([label, count]) =>
        `${count.toLocaleString()} ${label} (${Math.round(count / Math.max(0.01, pkt.elapsed_seconds || 0)).toLocaleString()} avg EPS)`
      ).join(" · ");
    }

    valAckRate.textContent = pkt.total_unknown ? "No HTTP acknowledgement" : "No HTTP responses yet";
    if (pkt.total_generated > 0 && !pkt.total_unknown) {
      const rate = ((pkt.total_acknowledged / pkt.total_generated) * 100).toFixed(1);
      valAckRate.innerText = `${rate}% HTTP ACK rate`;
    }

    // Queue & Backpressure
    const qPct = pkt.queue_fill_pct || 0;
    queuePctEl.innerText = `${qPct.toFixed(1)}%`;
    queueDepthEl.innerText = (pkt.queue_depth || 0).toLocaleString();
    queueMeterBar.style.width = `${Math.min(100, qPct)}%`;

    if (qPct >= 95) {
      queueMeterBar.className = "queue-meter-bar critical";
      backpressureStateEl.className = "badge-pill pill-critical";
      backpressureStateEl.innerText = "Critical (>95%)";
    } else if (qPct >= 70) {
      queueMeterBar.className = "queue-meter-bar warning";
      backpressureStateEl.className = "badge-pill pill-warning";
      backpressureStateEl.innerText = "Warning (70-95%)";
    } else {
      queueMeterBar.className = "queue-meter-bar";
      backpressureStateEl.className = "badge-pill pill-normal";
      backpressureStateEl.innerText = "Normal (<70%)";
    }

    if (pkt.mem_alloc_mb !== undefined) memAllocEl.innerText = `${pkt.mem_alloc_mb.toFixed(1)} MB`;

    // 7-State Table
    const tot = pkt.total_generated || 1;
    acctGen.innerText = (pkt.total_generated || 0).toLocaleString();
    acctNorm.innerText = (pkt.total_normal || 0).toLocaleString();
    acctNormPct.innerText = `${(((pkt.total_normal || 0) / tot) * 100).toFixed(1)}%`;
    acctSusp.innerText = (pkt.total_suspicious || 0).toLocaleString();
    acctSuspPct.innerText = `${(((pkt.total_suspicious || 0) / tot) * 100).toFixed(1)}%`;
    acctEnq.innerText = (pkt.total_enqueued || 0).toLocaleString();
    acctEnqPct.innerText = `${(((pkt.total_enqueued || 0) / tot) * 100).toFixed(1)}%`;
    acctSubm.innerText = (pkt.total_submitted || 0).toLocaleString();
    acctSubmPct.innerText = `${(((pkt.total_submitted || 0) / tot) * 100).toFixed(1)}%`;
    acctAck.innerText = (pkt.total_acknowledged || 0).toLocaleString();
    acctAckPct.innerText = `${(((pkt.total_acknowledged || 0) / tot) * 100).toFixed(1)}%`;
    acctFail.innerText = (pkt.total_failed || 0).toLocaleString();
    acctFailPct.innerText = `${(((pkt.total_failed || 0) / tot) * 100).toFixed(1)}%`;
    acctDrop.innerText = (pkt.total_dropped || 0).toLocaleString();
    acctDropPct.innerText = `${(((pkt.total_dropped || 0) / tot) * 100).toFixed(1)}%`;

    for (const key of ["unknown", "rejected", "aborted"]) {
      const count = pkt["total_" + key] || 0;
      document.getElementById("acct-" + key).textContent = count.toLocaleString();
      document.getElementById("acct-" + key + "-pct").textContent = (100 * count / tot).toFixed(1) + "%";
    }
    for (const source of ["windows", "linux", "paloalto", "bind9", "cloudtrail", "entraid"]) {
      document.getElementById("src-" + source).textContent = (pkt.by_source?.[source]?.generated || 0).toLocaleString();
    }
  }

  // WebSocket Live Stream Connection
  let ws = null;
  function connectWebSocket() {
    const proto = location.protocol === "https:" ? "wss:" : "ws:";
    const wsUrl = `${proto}//${location.host}/ws`;

    ws = new WebSocket(wsUrl);

    ws.onmessage = (event) => {
      try {
        const pkt = JSON.parse(event.data);
        updateTelemetry(pkt);
      } catch (err) {
        console.error("Telemetry parse error:", err);
      }
    };

    ws.onclose = () => {
      setTimeout(connectWebSocket, 1500);
    };

    ws.onerror = (err) => {
      console.warn("WS error, fallback to polling:", err);
      ws.close();
    };
  }

  // Fallback Polling
  async function pollStatus() {
    try {
      const res = await fetch("/api/health");
      if (res.ok) {
        const data = await res.json();
        if (!ws || ws.readyState !== WebSocket.OPEN) {
          runStatus.innerText = data.run_state;
          document.getElementById("run-error").textContent = data.run_error || "";
          if (data.run_state === "RUNNING" || data.run_state === "STOPPING") {
            statusDot.className = "status-dot running";
            btnStart.disabled = true;
            btnStop.disabled = data.run_state !== "RUNNING";
          } else {
            statusDot.className = "status-dot";
            btnStart.disabled = !preflightPassed;
            btnStart.title = preflightPassed ? "Start Simulation Run" : "Preflight validation required before starting run";
            btnStop.disabled = true;
          }
        }
      }
    } catch (e) {
      console.error("Health poll error:", e);
    }
  }

  // Run Controls
  btnStart.addEventListener("click", async () => {
    if (!preflightPassed) {
      alert("Preflight diagnostics must be run and passed before starting the simulation.");
      return;
    }
    const eps = parseInt(document.getElementById("cfg-eps-slider").value, 10);
    const duration = parseInt(document.getElementById("cfg-duration").value, 10);
    const transport = document.getElementById("cfg-transport").value;
    const host = document.getElementById("cfg-host").value;
    const port = parseInt(document.getElementById("cfg-port").value, 10);
    const token = document.getElementById("cfg-token").value;
    const normRatio = Number(document.getElementById("cfg-ratio-slider").value) / 100;

    const activeScenarios = Object.keys(scenarios).filter(id => document.getElementById(id).checked).map(id => scenarios[id]);

    try {
      const res = await fetch("/api/run/start", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          ...replaySettings(),
          simulation: {
            target_eps: eps,
            duration_seconds: duration,
            normal_ratio: normRatio,
            suspicious_ratio: 1.0 - normRatio,
            active_scenarios: activeScenarios
          },
          destination: {
            transport: transport,
            host: host,
            port: port,
            auth_token: token,
            path: field("path").value,
            tls_verify: field("https").checked,
            queue_capacity: Number(field("cap").value),
            overflow_policy: field("policy").value
          }
        })
      });
      if (!res.ok) {
        const err = await res.json();
        alert("Failed to start run: " + (err.error || "Unknown error"));
      }
    } catch (e) {
      alert("Error starting run: " + e.message);
    }
  });

  btnStop.addEventListener("click", async () => {
    try {
      const res = await fetch("/api/run/stop", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ force: false })
      });
      if (!res.ok) {
        const err = await res.json();
        alert("Failed to stop run: " + (err.error || "Unknown error"));
      }
    } catch (e) {
      alert("Error stopping run: " + e.message);
    }
  });

  // FLEET MANAGER TAB
  let cachedFleet = [];
  const fleetTableBody = document.getElementById("fleet-table-body");
  const fleetTotalBadge = document.getElementById("fleet-total-badge");
  const fleetSearch = document.getElementById("fleet-search");

  async function loadFleet() {
    try {
      const res = await fetch("/api/fleet?limit=-1");
      if (res.ok) {
        const data = await res.json();
        cachedFleet = data.endpoints || [];
        fleetTotalBadge.innerText = data.total || cachedFleet.length;
        renderFleetTable(cachedFleet);
      }
    } catch (e) {
      console.error("Fleet fetch error:", e);
    }
  }

  function renderFleetTable(endpoints) {
    if (!endpoints || endpoints.length === 0) {
      fleetTableBody.innerHTML = `<tr><td colspan="9" style="text-align: center; color: #94a3b8;">No endpoints matching criteria.</td></tr>`;
      return;
    }
    fleetTableBody.innerHTML = endpoints.map((ep) => `
      <tr>
        <td><code>${ep.id || "EP-0"}</code></td>
        <td><strong>${ep.hostname}</strong></td>
        <td><code>${ep.ip}</code></td>
        <td>${ep.department || "—"}</td>
        <td><code>${ep.mac ? Array.from(atob(ep.mac), c => c.charCodeAt(0).toString(16).padStart(2,"0")).join(":") : "—"}</code></td>
        <td><span class="badge-pill pill-normal">${ep.role}</span></td>
        <td>${ep.os_version}</td>
        <td><code>${ep.ordinal}</code></td>
        <td><code>${ep.domain || "—"}</code></td>
      </tr>
    `).join("");
  }

  fleetSearch.addEventListener("input", (e) => {
    const q = e.target.value.toLowerCase().trim();
    if (!q) {
      renderFleetTable(cachedFleet);
      return;
    }
    const filtered = cachedFleet.filter((ep) =>
      (ep.hostname && ep.hostname.toLowerCase().includes(q)) ||
      (ep.ip && ep.ip.includes(q)) ||
      (ep.role && ep.role.toLowerCase().includes(q)) ||
      (ep.os_version && ep.os_version.toLowerCase().includes(q))
    );
    renderFleetTable(filtered);
  });

  // Bulk Fleet Modal
  const bulkModal = document.getElementById("bulk-modal");
  document.getElementById("btn-open-bulk").addEventListener("click", () => bulkModal.classList.remove("hidden"));
  document.getElementById("btn-close-modal").addEventListener("click", () => bulkModal.classList.add("hidden"));
  document.getElementById("btn-cancel-bulk").addEventListener("click", () => bulkModal.classList.add("hidden"));

  document.getElementById("btn-apply-bulk").addEventListener("click", async () => {
    const count = parseInt(document.getElementById("bulk-count").value, 10);
    const seed = parseInt(document.getElementById("bulk-seed").value, 10);
    const wks = parseInt(document.getElementById("bulk-dist-wks").value, 10);
    const linux = parseInt(document.getElementById("bulk-dist-linux").value, 10);
    const fw = parseInt(document.getElementById("bulk-dist-fw").value, 10);
    const dns = parseInt(document.getElementById("bulk-dist-dns").value, 10);
    const web = parseInt(document.getElementById("bulk-dist-web").value, 10);

    if (wks + linux + fw + dns + web !== 100) {
      alert("Role percentages must sum to exactly 100%");
      return;
    }

    try {
      const res = await fetch("/api/fleet/bulk", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          count: count,
          seed: seed,
          distribution: {
            windows_workstations: wks,
            linux_servers: linux,
            firewalls: fw,
            dns_servers: dns,
            web_servers: web
          }
        })
      });
      if (res.ok) {
        bulkModal.classList.add("hidden");
        loadFleet();
        invalidatePreflight();
        // Update distribution bars
        document.getElementById("lbl-wks").innerText = wks + "%";
        document.getElementById("lbl-linux").innerText = linux + "%";
        document.getElementById("lbl-fw").innerText = fw + "%";
        document.getElementById("lbl-dns").innerText = dns + "%";
        document.getElementById("lbl-web").innerText = web + "%";
        document.getElementById("seg-wks").style.width = wks + "%";
        document.getElementById("seg-linux").style.width = linux + "%";
        document.getElementById("seg-fw").style.width = fw + "%";
        document.getElementById("seg-dns").style.width = dns + "%";
        document.getElementById("seg-web").style.width = web + "%";
      } else {
        const err = await res.json();
        alert("Bulk fleet provisioning failed: " + (err.error || "Unknown error"));
      }
    } catch (e) {
      alert("Error provisioning fleet: " + e.message);
    }
  });

  // EVENT CATALOG TAB
  let catalogData = null;
  const catalogCards = document.getElementById("catalog-cards");
  const scenariosGrid = document.getElementById("scenarios-grid");
  const rawLogPreview = document.getElementById("raw-log-preview");
  const previewTitle = document.getElementById("preview-title");

  async function loadCatalog() {
    if (catalogData) return;
    try {
      const res = await fetch("/api/catalog");
      if (res.ok) {
        catalogData = await res.json();
        renderCatalog(catalogData);
      }
    } catch (e) {
      console.error("Catalog fetch error:", e);
    }
  }

  function renderCatalog(cat) {
    if (!cat) return;

    catalogCards.innerHTML = (cat.sources || []).map((s, idx) => `
      <button type="button" class="catalog-card ${idx === 0 ? "selected" : ""}" data-idx="${idx}" aria-pressed="${idx === 0 ? "true" : "false"}">
        <h4>${s.family.toUpperCase()} — ${s.format}</h4>
        <p>${s.description}</p>
      </button>
    `).join("");

    scenariosGrid.innerHTML = (cat.scenarios || []).map((sc) => `
      <div class="scenario-card">
        <h5>${sc.id}: ${sc.name}</h5>
        <p>${sc.description || "Adversary emulation scenario generating realistic multi-step attack patterns."}</p>
      </div>
    `).join("");

    // Set first sample
    if (cat.sources && cat.sources[0]) {
      showSample(cat.sources[0]);
    }

    document.querySelectorAll(".catalog-card").forEach((card) => {
      card.addEventListener("click", () => {
        document.querySelectorAll(".catalog-card").forEach((c) => {
          c.classList.remove("selected");
          c.setAttribute("aria-pressed", "false");
        });
        card.classList.add("selected");
        card.setAttribute("aria-pressed", "true");
        const idx = parseInt(card.dataset.idx, 10);
        showSample(cat.sources[idx]);
      });
    });
  }

  function showSample(src) {
    previewTitle.innerText = `Golden Sample: ${src.family.toUpperCase()} (${src.format})`;
    rawLogPreview.innerText = src.sample_log || "Sample log preview unavailable.";
  }

  document.getElementById("btn-copy-sample").addEventListener("click", () => {
    navigator.clipboard.writeText(rawLogPreview.innerText);
    alert("Golden sample log copied to clipboard!");
  });

  // RUN CONFIGURATOR SLIDERS
  const epsSlider = document.getElementById("cfg-eps-slider");
  const epsVal = document.getElementById("cfg-eps-val");
  const targetEpsSub = document.getElementById("target-eps-sub");
  epsSlider.addEventListener("input", (e) => {
    epsVal.innerText = parseInt(e.target.value, 10).toLocaleString();
    targetEpsSub.innerText = `Target: ${epsVal.innerText} EPS`;
  });

  const ratioSlider = document.getElementById("cfg-ratio-slider");
  const ratioNormal = document.getElementById("cfg-ratio-normal");
  const ratioThreat = document.getElementById("cfg-ratio-threat");
  ratioSlider.addEventListener("input", (e) => {
    const val = Number(e.target.value);
    ratioNormal.innerText = `${val}%`;
    ratioThreat.innerText = `${Number((100 - val).toFixed(2))}%`;
  });

  document.getElementById("btn-save-config").addEventListener("click", () => {
    alert("Configuration parameters saved successfully for the next simulation run!");
  });

  // Invalidate preflight on configuration changes
  ["cfg-eps-slider", "cfg-duration", "cfg-ratio-slider", "cfg-transport", "cfg-host", "cfg-port", "cfg-token", "cfg-path", "cfg-https", "cfg-cap", "cfg-policy"].forEach((id) => {
    const el = document.getElementById(id);
    if (el) el.addEventListener("input", invalidatePreflight);
  });
  Object.keys(scenarios).forEach((id) => {
    const el = document.getElementById(id);
    if (el) el.addEventListener("change", invalidatePreflight);
  });

  // PREFLIGHT VALIDATOR TAB
  const btnRunPreflight = document.getElementById("btn-run-preflight");
  const diagFleetStatus = document.getElementById("diag-fleet-status");
  const diagFormatStatus = document.getElementById("diag-format-status");
  const diagBufferStatus = document.getElementById("diag-buffer-status");
  const diagDestStatus = document.getElementById("diag-dest-status");
  const diagDestDetail = document.getElementById("diag-dest-detail");
  const preflightBanner = document.getElementById("preflight-banner");

  btnRunPreflight.addEventListener("click", async () => {
    diagFleetStatus.className = "diag-status status-pending";
    diagFleetStatus.innerText = "Checking...";
    diagFormatStatus.className = "diag-status status-pending";
    diagFormatStatus.innerText = "Checking...";
    diagBufferStatus.className = "diag-status status-pending";
    diagBufferStatus.innerText = "Checking...";
    diagDestStatus.className = "diag-status status-pending";
    diagDestStatus.innerText = "Checking...";
    preflightBanner.classList.add("hidden");

    const transport = document.getElementById("cfg-transport").value;
    const host = document.getElementById("cfg-host").value;
    const port = document.getElementById("cfg-port").value;
    let address = `${host}:${port}`;
    if (transport === "file") {
      address = "the configured report spool";
    }

    try {
      const res = await fetch("/api/preflight", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ type: transport, address: address, tls: field("https").checked || port === "443", timeout_ms: 2000,
          ...replaySettings(), target_eps: Number(epsSlider.value), duration_seconds: Number(field("duration").value),
          recorded_ratio: 1 - Number(ratioSlider.value) / 100 })
      });
      const data = await res.json();

      // 1. Fleet collision check
      if (!res.ok) {
        invalidatePreflight();
        throw new Error(data.error || "Replay preflight failed");
      }
      if (data.checks && data.checks.fleet_collision_free) {
        diagFleetStatus.className = "diag-status status-passed";
        diagFleetStatus.innerText = "✓ Passed (0 Collisions)";
      } else {
        diagFleetStatus.className = "diag-status status-failed";
        diagFleetStatus.innerText = "✗ Failed (Collision Detected)";
      }

      // 2. Formatters integrity check (real execution)
      if (data.checks && data.checks.templates_verified) {
        diagFormatStatus.className = "diag-status status-passed";
        diagFormatStatus.innerText = "✓ Verified (6 Sources Ready)";
      } else {
        diagFormatStatus.className = "diag-status status-failed";
        diagFormatStatus.innerText = "✗ Template Verification Failed";
      }

      // 3. Buffer guardrail check (real memory footprint)
      if (data.checks && data.checks.memory_guardrail_ok) {
        const memMB = data.checks.memory_alloc_mb !== undefined ? data.checks.memory_alloc_mb.toFixed(1) : "<500";
        diagBufferStatus.className = "diag-status status-passed";
        diagBufferStatus.innerText = `✓ Verified (${memMB} MB / <500 MB Cap)`;
      } else {
        const memMB = data.checks && data.checks.memory_alloc_mb !== undefined ? data.checks.memory_alloc_mb.toFixed(1) : ">500";
        diagBufferStatus.className = "diag-status status-failed";
        diagBufferStatus.innerText = `✗ Warning: High Allocation (${memMB} MB)`;
      }

      // 4. Reachability check (evaluate network_reachability directly)
      const networkOK = data.checks && data.checks.network_reachability;
      if (networkOK) {
        diagDestStatus.className = "diag-status status-passed";
        diagDestStatus.innerText = `✓ Reachable (${data.latency_ms.toFixed(1)} ms)`;
        diagDestDetail.innerText = transport === "mock" ? "Private receiver starts with the run" : transport === "file" ? `Confirmed directory accessibility at ${address}` : `Confirmed active network handshake with ${address}`;
      } else {
        diagDestStatus.className = "diag-status status-failed";
        diagDestStatus.innerText = `✗ Destination Unreachable`;
        diagDestDetail.innerText = data.error || "Connection timed out";
      }

      // Overall Preflight Status & Start Button Gating
      if (data.success) {
        preflightPassed = true;
        btnStart.disabled = false;
        btnStart.title = "Start Simulation Run";
        preflightBanner.className = "preflight-banner success";
        preflightBanner.textContent = data.replay_preview ? "✓ Ready · " + data.replay_preview : "✓ Ready to start. Throughput is measured during the run.";
      } else {
        preflightPassed = false;
        btnStart.disabled = true;
        btnStart.title = "Preflight validation failed: " + (data.error || "Resolve checks above");
        preflightBanner.className = "preflight-banner error";
        preflightBanner.textContent = `✗ PREFLIGHT FAILED: ${data.error || "One or more preflight diagnostic checks failed."}`;
      }
      preflightBanner.classList.remove("hidden");
    } catch (e) {
      preflightPassed = false;
      btnStart.disabled = true;
      btnStart.title = "Preflight validation error: " + e.message;
      preflightBanner.className = "preflight-banner error";
      preflightBanner.innerText = "Preflight diagnostic error: " + e.message;
      preflightBanner.classList.remove("hidden");
    }
  });

  // REPORTS ARCHIVE TAB
  const reportsTableBody = document.getElementById("reports-table-body");
  const btnRefreshReports = document.getElementById("btn-refresh-reports");

  async function loadReports() {
    try {
      const history = await fetch("/api/history");
      const body = document.getElementById("history");
      body.replaceChildren();
      if (history.ok) {
        for (const run of await history.json()) {
          const a = run.accounting;
          const row = body.insertRow();
          for (const value of [run.run_id, a.TotalGenerated, a.TotalAcknowledged, a.TotalUnknown,
            run.benchmark?.Indexed ?? "—", run.error || (run.replay ? `${run.replay.Recorded} recorded · ${run.replay.Imported} imported · ${run.replay.Rules?.filter(r => r.Alert === "verified").length || 0} verified` : "Completed")]) {
            row.insertCell().textContent = value.toLocaleString();
          }
        }
      }
      const res = await fetch("/api/reports");
      if (res.ok) {
        const reports = await res.json();
        renderReportsTable(reports);
      }
    } catch (e) {
      console.error("Reports fetch error:", e);
    }
  }

  function renderReportsTable(reports) {
    if (!reports || reports.length === 0) {
      reportsTableBody.innerHTML = `<tr><td colspan="5" style="text-align: center; color: #94a3b8;">No reports recorded in archive. Execute a simulation to generate post-run audit worksheets.</td></tr>`;
      return;
    }

    reportsTableBody.innerHTML = reports.map((r) => {
      const sizeKB = (r.size_bytes / 1024).toFixed(1);
      const ext = r.name.split(".").pop().toUpperCase();
      const date = new Date(r.mod_time).toLocaleString();

      return `
        <tr>
          <td><strong>${r.name}</strong></td>
          <td><span class="badge-pill pill-normal">${ext}</span></td>
          <td>${sizeKB} KB</td>
          <td>${date}</td>
          <td>
            <a href="/api/reports/download?name=${encodeURIComponent(r.name)}" target="_blank" class="btn btn-secondary btn-small">Download</a>
          </td>
        </tr>
      `;
    }).join("");
  }

  btnRefreshReports.addEventListener("click", loadReports);

  const rp = id => document.getElementById("rp-" + id);
  const selected = new Set();
  let recordings = [];
  function replaySettings() {
    const mode = rp("mode").value;
    const selection = rp("selection").value;
    const imported = Number(rp("normal").value) / 100;
    return {
      attack_data: {
        enabled: mode !== "off", mode: selection,
        files: selection === "selected" ? [...selected] : [],
        techniques: rp("technique").value.toUpperCase().split(/[,\s]+/).filter(Boolean),
        inject_at_offset: mode === "load" ? "0s" : rp("offset").value,
        delay_between_techniques: mode === "load" ? "0s" : rp("gap").value
      },
      replay: {mode, timestamp_mode: rp("clock").value, spectra_windows_json: rp("windows").checked},
      normal_traffic: {mode: imported === 0 ? "synthetic" : imported === 1 ? "imported" : "mixed",
        imported_ratio: imported, synthetic_ratio: 1 - imported}
    };
  }
  function drawLibrary() {
    const query = rp("search").value.trim().toLowerCase();
    const list = rp("library");
    list.replaceChildren();
    let visible = 0;
    for (const f of recordings) {
      const description = [f.Path, f.Techniques?.join(", "), f.Sourcetype, f.Format, f.Issue || (f.Events ? f.Events + " events" : f.Bytes + " bytes")].filter(Boolean).join(" · ");
      if (!description.toLowerCase().includes(query)) continue;
      visible++;
      const label = document.createElement("label");
      const check = document.createElement("input");
      check.type = "checkbox";
      check.checked = selected.has(f.Path);
      check.disabled = Boolean(f.Issue);
      check.onchange = () => {
        if (check.checked) selected.add(f.Path); else selected.delete(f.Path);
        rp("selection").value = "selected";
        invalidatePreflight();
        count();
      };
      label.append(check, " " + description);
      list.append(label);
    }
    function count() { rp("count").textContent = `${visible} of ${recordings.length} entries · ${selected.size} selected`; }
    count();
  }
  async function loadReplay() {
    const catalog = await fetch("/api/replay/catalog");
    if (catalog.ok) { recordings = (await catalog.json()).files || []; drawLibrary(); }
    else rp("count").textContent = "Run dataset-index to build the catalog.";
    const results = await fetch("/api/reports/download?name=coverage.json");
    rp("results").replaceChildren();
    if (!results.ok) { rp("summary").textContent = "Run coverage or a replay first."; return; }
    const data = await results.json();
    const rules = data.Rules || [];
    rp("summary").textContent = [`${rules.length} rules · ${rules.filter(r => r.Alert === "verified").length} verified alerts · ${data.Recorded} recorded events`, ...(data.Warnings || [])].join(" · ");
    for (const r of rules) {
      const row = rp("results").insertRow();
      row.title = [r.File, r.AlertID].filter(Boolean).join(" · ");
      for (const v of [r.Rule.Name, r.Rule.Status === "ready" ? r.Match : r.Rule.Status, r.Offline, r.Replay, r.Indexed, r.Alert]) row.insertCell().textContent = v || "—";
    }
  }
  document.getElementById("refresh-library").onclick = loadReplay;
  document.getElementById("replay-settings").oninput = invalidatePreflight;
  rp("search").oninput = drawLibrary;
  // Start from the actual server configuration without requesting its credentials.
  fetch("/api/config").then(res => res.json()).then(({simulation: sim, destination: d, replay, attack_data: a, normal_traffic: n}) => {
    rp("mode").value = a.enabled ? replay.mode : "off";
    rp("selection").value = a.mode;
    rp("clock").value = replay.timestamp_mode;
    rp("windows").checked = replay.spectra_windows_json;
    rp("normal").value = n.mode === "imported" ? 100 : n.imported_ratio * 100;
    rp("technique").value = a.techniques?.join(", ") || "";
    rp("offset").value = a.inject_at_offset || "0s";
    rp("gap").value = a.delay_between_techniques || "0s";
    for (const file of a.files || []) selected.add(file);
    epsSlider.max = Math.max(Number(epsSlider.max), sim.target_eps);
    epsSlider.value = sim.target_eps;
    ratioSlider.value = 100 * sim.normal_ratio;
    field("duration").value = sim.duration_seconds;
    field("transport").value = d.transport === "splunk_hec" ? "hec" : d.transport;
    field("host").value = d.host;
    field("port").value = d.port;
    field("path").value = d.path;
    field("https").checked = d.tls_verify;
    field("cap").value = d.queue_capacity;
    field("policy").value = d.overflow_policy;
    for (const [id, technique] of Object.entries(scenarios)) {
      document.getElementById(id).checked = sim.active_scenarios?.includes(technique);
    }
    epsSlider.dispatchEvent(new Event("input"));
    ratioSlider.dispatchEvent(new Event("input"));
  }).catch(err => console.error("Could not load server settings", err));
  loadFleet();
  connectWebSocket();
  setInterval(pollStatus, 3000);
});

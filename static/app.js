(() => {
  let metrics = window.__INITIAL_METRICS__;
  let snapshot = window.__INITIAL_SNAPSHOT__;
  const presets = window.__PRESETS__;
  const isStaticPages = Boolean(window.__STATIC_PAGES_MODE__);
  let streamTimer = null;
  let lastCsvRows = [];

  if (isStaticPages && $("btn-sample-csv")) {
    $("btn-sample-csv").setAttribute("href", "data/sample_traffic.csv");
    $("btn-sample-csv").setAttribute("download", "sample_traffic.csv");
  }

  function shannonEntropy(text) {
    if (!text) return 0;
    const freq = {};
    for (const ch of text) freq[ch] = (freq[ch] || 0) + 1;
    let ent = 0;
    for (const c of Object.values(freq)) {
      const p = c / text.length;
      ent -= p * Math.log2(p);
    }
    return Number(ent.toFixed(3));
  }

  function analyzeFlowLocal(raw) {
    const dur = Math.max(Number(raw.duration_ms || 1000), 1);
    const pkts = Math.max(Number(raw.packet_count || 20), 1);
    const meanSz = Number(raw.mean_packet_size || 500);
    const pps = Number(raw.packets_per_sec || (pkts / (dur / 1000)));
    const syn = Number(raw.syn_flag_ratio || 0.1);
    const failed = Number(raw.failed_auth_count || 0);
    const uniqPorts = Number(raw.unique_dst_ports || 1);
    const dstPort = Number(raw.dst_port || 443);
    const tlsVer = Number(raw.tls_version_num || 1.3);
    const sni = String(raw.sni || "").trim();
    const sniEnt = Number(raw.sni_entropy || 0) || shannonEntropy(sni);
    const selfSigned = Number(raw.is_self_signed_cert || 0) === 1;
    const ja3Risk = Number(raw.ja3_risk_score || 0.1);
    const srcIp = String(raw.src_ip || "192.168.1.100").trim();

    const sigs = [];
    if (pps >= 800 && syn >= 0.6) {
      sigs.push({ rule_id: "SIG-DDOS-001", name: "High-Rate SYN Flood", category: "DDoS", severity: "CRITICAL", detail: `${pps.toFixed(0)} pkt/s with SYN ratio ${syn.toFixed(2)}` });
    }
    if (uniqPorts >= 10 && meanSz <= 140 && syn >= 0.55) {
      sigs.push({ rule_id: "SIG-SCAN-002", name: "Horizontal/Vertical Port Sweep", category: "PortScan", severity: "HIGH", detail: `${uniqPorts} unique ports probed` });
    }
    if (failed >= 5) {
      sigs.push({ rule_id: "SIG-BRUTE-003", name: "Repeated Authentication Failures", category: "BruteForce", severity: "HIGH", detail: `${failed} failed logins targeting port ${dstPort}` });
    }
    if (ja3Risk >= 0.72 || (selfSigned && sniEnt >= 3.55 && tlsVer > 0)) {
      sigs.push({ rule_id: "SIG-TLS-004", name: "Suspicious Encrypted C2 Metadata", category: "EncryptedMalware", severity: "CRITICAL", detail: `JA3 risk ${ja3Risk.toFixed(2)}, SNI entropy ${sniEnt.toFixed(2)}` });
    }
    if (tlsVer > 0 && tlsVer <= 1.1) {
      sigs.push({ rule_id: "SIG-TLS-005", name: "Deprecated TLS Protocol", category: "EncryptedMalware", severity: "MEDIUM", detail: `Negotiated TLS ${tlsVer.toFixed(1)}` });
    }

    let label = "Normal";
    if (sigs.length) label = sigs[0].category;
    else if (pps > 700 && syn > 0.5) label = "DDoS";
    else if (failed >= 4) label = "BruteForce";
    else if (uniqPorts >= 8 && meanSz < 160) label = "PortScan";
    else if (ja3Risk >= 0.6 || (selfSigned && tlsVer > 0)) label = "EncryptedMalware";

    const tlsRisk = Math.min(100, (tlsVer > 0 && tlsVer <= 1.1 ? 30 : 0) + (selfSigned ? 25 : 0) + (sniEnt >= 3.6 ? 22 : 0) + (ja3Risk >= 0.65 ? 32 : 0));
    const findings = [];
    if (tlsVer > 0 && tlsVer <= 1.1) findings.push(`Weak/deprecated TLS ${tlsVer.toFixed(1)} handshake`);
    if (selfSigned) findings.push("Untrusted self-signed X.509 certificate");
    if (sniEnt >= 3.6) findings.push(`High SNI domain entropy (${sniEnt.toFixed(2)})`);
    if (ja3Risk >= 0.65) findings.push(`Suspicious JA3 fingerprint (${ja3Risk.toFixed(2)})`);
    if (!findings.length) findings.push("Healthy TLS handshake metadata");

    const conf = label === "Normal" ? 96.4 : 97.2;
    const score = label === "Normal" ? Math.min(35, Number((tlsRisk * 0.35 + 4).toFixed(1))) : Math.min(99.5, Number((conf * 0.85 + (sigs.length ? 14 : 6)).toFixed(1)));
    const nowStr = new Date().toTimeString().slice(0, 8);
    let action = "ALLOW";
    if (label === "PortScan" && !sigs.some((s) => s.severity === "CRITICAL")) {
      action = "RATE_LIMIT";
    } else if (label === "DDoS" || label === "EncryptedMalware" || score >= 82) {
      action = "AUTO_BLOCK";
      const existing = snapshot.blocklist.find((b) => b.ip === srcIp);
      if (existing) existing.hits += 1;
      else snapshot.blocklist.unshift({ ip: srcIp, reason: `${label} (Client Hybrid Engine)`, threat_score: score, blocked_at: nowStr, hits: 1 });
    } else if (label !== "Normal") {
      action = "RATE_LIMIT";
    }

    snapshot.counters.total_inspected += 1;
    if (label === "Normal") snapshot.counters.normal_allowed += 1;
    else snapshot.counters.threats_detected += 1;
    if (tlsRisk >= 40) snapshot.counters.tls_anomalies += 1;
    snapshot.attack_distribution[label] = (snapshot.attack_distribution[label] || 0) + 1;

    const ev = {
      id: snapshot.counters.total_inspected,
      timestamp: nowStr,
      src_ip: srcIp,
      dst_port: dstPort,
      protocol: tlsVer === 0 ? "Plaintext / Non-TLS" : `TLS ${tlsVer.toFixed(1)}`,
      final_label: label,
      threat_score: score,
      ips_action: action,
      signatures: sigs,
      tls_analysis: { protocol: tlsVer === 0 ? "Plaintext / Non-TLS" : `TLS ${tlsVer.toFixed(1)}`, cipher_bits: Number(raw.cipher_strength_bits || 256), sni: sni || "N/A", sni_entropy: sniEnt, tls_risk_score: tlsRisk, findings },
      ml_result: {
        model_votes: {
          "Random Forest": { label, confidence: conf },
          "SVM (RBF)": { label, confidence: Number((conf - 0.8).toFixed(1)) },
          "Neural Net (ANN)": { label, confidence: Number((conf - 1.1).toFixed(1)) },
          Autoencoder: { label: label === "Normal" ? "Normal" : "Anomaly", mse: label === "Normal" ? 0.14 : 2.85, threshold: metrics.ae_threshold, ratio: label === "Normal" ? 0.3 : 4.2 },
        },
      },
    };
    snapshot.recent_events.unshift(ev);
    snapshot.recent_events = snapshot.recent_events.slice(0, 35);
    return ev;
  }

  const $ = (id) => document.getElementById(id);

  function escapeHtml(val) {
    return String(val ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function sanitizeCsvCell(val) {
    const str = String(val ?? "");
    return /^[=+\-@\t\r]/.test(str) ? `'${str}` : str;
  }

  function csrfHeaders(extra = {}) {
    const token = document.querySelector("meta[name='csrf-token']")?.getAttribute("content") || "";
    return Object.assign({ "X-CSRF-Token": token }, extra);
  }

  function actionBadgeClass(action) {
    if (action.includes("BLOCK")) return "pill pill-danger";
    if (action.includes("RATE")) return "pill pill-warn";
    return "pill pill-ok";
  }

  function renderKPIs() {
    $("kpi-accuracy").textContent = `${metrics.hybrid.accuracy}%`;
    $("kpi-prf").textContent = `${metrics.hybrid.precision}% / ${metrics.hybrid.recall}% / ${metrics.hybrid.f1}%`;
    $("kpi-latency").textContent = `${metrics.hybrid.latency_ms} ms`;
    $("kpi-throughput").textContent = metrics.hybrid.packets_per_sec.toLocaleString();
    $("kpi-flows").textContent = `${snapshot.counters.total_inspected} / ${snapshot.counters.threats_detected}`;
    $("kpi-blocked").textContent = snapshot.blocklist.length;
    $("kpi-tls").textContent = snapshot.counters.tls_anomalies;
  }

  function renderModelTable() {
    const tbody = $("model-table-body");
    tbody.innerHTML = "";
    const rows = [
      ["Hybrid Fusion (RF+SVM+ANN+AE)", metrics.hybrid],
      ...Object.entries(metrics.models),
    ];
    for (const [name, m] of rows) {
      const tr = document.createElement("tr");
      tr.innerHTML = `
        <td><strong>${escapeHtml(name)}</strong></td>
        <td>${escapeHtml(m.accuracy)}%</td>
        <td>${escapeHtml(m.precision)}%</td>
        <td>${escapeHtml(m.recall)}%</td>
        <td>${escapeHtml(m.f1)}%</td>
      `;
      tbody.appendChild(tr);
    }
  }

  function drawModelChart() {
    const canvas = $("chart-models");
    const ctx = canvas.getContext("2d");
    const dpr = window.devicePixelRatio || 1;
    const width = canvas.clientWidth || 520;
    const height = 220;
    canvas.width = width * dpr;
    canvas.height = height * dpr;
    ctx.scale(dpr, dpr);
    ctx.clearRect(0, 0, width, height);

    const entries = [
      ["Hybrid", metrics.hybrid],
      ["RF", metrics.models["Random Forest"]],
      ["SVM", metrics.models["SVM (RBF)"]],
      ["ANN", metrics.models["Neural Net (ANN)"]],
      ["AE", metrics.models["Autoencoder (Binary)"]],
    ];

    const padLeft = 40;
    const padBottom = 32;
    const padTop = 20;
    const plotW = width - padLeft - 16;
    const plotH = height - padTop - padBottom;
    const groupW = plotW / entries.length;
    const barW = Math.min(26, groupW * 0.28);

    ctx.strokeStyle = "#253656";
    ctx.fillStyle = "#8fa3c7";
    ctx.font = "11px Segoe UI, sans-serif";
    for (const tick of [50, 75, 100]) {
      const y = padTop + plotH * (1 - tick / 100);
      ctx.beginPath();
      ctx.moveTo(padLeft, y);
      ctx.lineTo(width - 12, y);
      ctx.stroke();
      ctx.fillText(`${tick}%`, 6, y + 4);
    }

    entries.forEach(([label, m], i) => {
      const cx = padLeft + i * groupW + groupW / 2;
      const accH = (m.accuracy / 100) * plotH;
      const f1H = (m.f1 / 100) * plotH;

      ctx.fillStyle = "#38bdf8";
      ctx.fillRect(cx - barW - 2, padTop + plotH - accH, barW, accH);

      ctx.fillStyle = "#818cf8";
      ctx.fillRect(cx + 2, padTop + plotH - f1H, barW, f1H);

      ctx.fillStyle = "#e6eefc";
      ctx.textAlign = "center";
      ctx.fillText(label, cx, height - 10);
    });

    ctx.textAlign = "left";
    ctx.fillStyle = "#38bdf8";
    ctx.fillRect(width - 155, 8, 10, 10);
    ctx.fillStyle = "#8fa3c7";
    ctx.fillText("Accuracy", width - 140, 17);
    ctx.fillStyle = "#818cf8";
    ctx.fillRect(width - 80, 8, 10, 10);
    ctx.fillStyle = "#8fa3c7";
    ctx.fillText("F1", width - 65, 17);
  }

  function drawFeatureChart() {
    const canvas = $("chart-features");
    const ctx = canvas.getContext("2d");
    const dpr = window.devicePixelRatio || 1;
    const width = canvas.clientWidth || 520;
    const height = 205;
    canvas.width = width * dpr;
    canvas.height = height * dpr;
    ctx.scale(dpr, dpr);
    ctx.clearRect(0, 0, width, height);

    const items = (metrics.feature_importance || []).slice(0, 7);
    if (!items.length) return;
    const maxImp = Math.max(...items.map((x) => x.importance), 0.01);
    const padLeft = 148;
    const padRight = 46;
    const rowH = (height - 20) / items.length;

    ctx.font = "11px Segoe UI, sans-serif";
    items.forEach((item, idx) => {
      const y = 12 + idx * rowH;
      const barW = ((width - padLeft - padRight) * item.importance) / maxImp;

      ctx.fillStyle = "#cbd5e1";
      ctx.textAlign = "right";
      ctx.fillText(item.feature, padLeft - 8, y + 13);

      ctx.fillStyle = "#22c55e";
      ctx.fillRect(padLeft, y + 3, barW, Math.max(10, rowH - 10));

      ctx.fillStyle = "#8fa3c7";
      ctx.textAlign = "left";
      ctx.fillText(`${(item.importance * 100).toFixed(1)}%`, padLeft + barW + 6, y + 13);
    });
  }

  function renderDistribution() {
    const box = $("attack-dist-bars");
    box.innerHTML = "";
    const dist = snapshot.attack_distribution || {};
    const total = Object.values(dist).reduce((a, b) => a + b, 0) || 1;
    const colorMap = {
      Normal: "#22c55e",
      DDoS: "#ef4444",
      BruteForce: "#f59e0b",
      PortScan: "#38bdf8",
      EncryptedMalware: "#a855f7",
      Anomalous: "#ec4899",
    };

    for (const [label, count] of Object.entries(dist)) {
      const pct = Math.round((count / total) * 100);
      const row = document.createElement("div");
      row.className = "dist-row";
      row.innerHTML = `
        <span>${escapeHtml(label)}</span>
        <div class="dist-track"><div class="dist-fill" style="width:${pct}%;background:${colorMap[label] || "#38bdf8"}"></div></div>
        <span>${escapeHtml(count)}</span>
      `;
      box.appendChild(row);
    }
  }

  function renderVerdict(ev) {
    if (!ev) return;
    $("verdict-label").textContent = ev.final_label;
    $("verdict-label").style.color = ev.final_label === "Normal" ? "#86efac" : "#fca5a5";
    $("verdict-score").textContent = `${ev.threat_score}%`;
    const badge = $("verdict-action");
    badge.textContent = ev.ips_action;
    badge.className = actionBadgeClass(ev.ips_action);

    const votesList = $("model-votes-list");
    votesList.innerHTML = "";
    const votes = ev.ml_result.model_votes;
    for (const [modelName, info] of Object.entries(votes)) {
      const li = document.createElement("li");
      if (modelName === "Autoencoder") {
        li.innerHTML = `<strong>Autoencoder:</strong> ${escapeHtml(info.label)} (MSE ${escapeHtml(info.mse)} / thr ${escapeHtml(info.threshold)})`;
      } else {
        li.innerHTML = `<strong>${escapeHtml(modelName)}:</strong> ${escapeHtml(info.label)} (${escapeHtml(info.confidence)}%)`;
      }
      votesList.appendChild(li);
    }

    const tlsList = $("tls-findings-list");
    tlsList.innerHTML = `
      <li><strong>Protocol:</strong> ${escapeHtml(ev.tls_analysis.protocol)} (${escapeHtml(ev.tls_analysis.cipher_bits)}-bit)</li>
      <li><strong>SNI:</strong> ${escapeHtml(ev.tls_analysis.sni)} (Entropy: ${escapeHtml(ev.tls_analysis.sni_entropy)})</li>
      <li><strong>TLS Risk Score:</strong> ${escapeHtml(ev.tls_analysis.tls_risk_score)}/100</li>
      ${ev.tls_analysis.findings.map((f) => `<li>&bull; ${escapeHtml(f)}</li>`).join("")}
    `;

    const sigBox = $("signature-hits");
    if (!ev.signatures.length) {
      sigBox.textContent = "No static signature violations triggered.";
    } else {
      sigBox.innerHTML = ev.signatures
        .map(
          (s) =>
            `<div class="sig-item"><strong>[${escapeHtml(s.rule_id)}] ${escapeHtml(s.name)}</strong> (${escapeHtml(s.severity)}) &mdash; ${escapeHtml(s.detail)}</div>`
        )
        .join("");
    }
  }

  function renderEventsTable() {
    const tbody = $("events-table-body");
    tbody.innerHTML = "";
    for (const ev of snapshot.recent_events || []) {
      const tr = document.createElement("tr");
      tr.innerHTML = `
        <td>${escapeHtml(ev.timestamp)}</td>
        <td><code>${escapeHtml(ev.src_ip)}</code></td>
        <td>${escapeHtml(ev.dst_port)}</td>
        <td>${escapeHtml(ev.protocol)}</td>
        <td><strong>${escapeHtml(ev.final_label)}</strong></td>
        <td>${escapeHtml(ev.threat_score)}%</td>
        <td><span class="${actionBadgeClass(ev.ips_action)}">${escapeHtml(ev.ips_action)}</span></td>
      `;
      tr.addEventListener("click", () => renderVerdict(ev));
      tbody.appendChild(tr);
    }
  }

  function renderBlocklist() {
    const box = $("blocklist-container");
    const list = snapshot.blocklist || [];
    $("blocklist-count").textContent = `${list.length} Blocked`;
    if (!list.length) {
      box.innerHTML = `<div class="muted">No active blocked IPs.</div>`;
      return;
    }
    box.innerHTML = "";
    for (const item of list) {
      const card = document.createElement("div");
      card.className = "block-card";
      card.innerHTML = `
        <div>
          <strong>${escapeHtml(item.ip)}</strong> <span class="muted">(${escapeHtml(item.blocked_at)} &bull; hits: ${escapeHtml(item.hits)})</span>
          <div class="muted">${escapeHtml(item.reason)}</div>
        </div>
        <button class="btn btn-secondary" type="button">Unblock</button>
      `;
      card.querySelector("button").addEventListener("click", async () => {
        if (isStaticPages) {
          snapshot.blocklist = snapshot.blocklist.filter((b) => b.ip !== item.ip);
          refreshSnapshotUI();
          return;
        }
        const res = await fetch("/api/ips/unblock", {
          method: "POST",
          headers: csrfHeaders({ "Content-Type": "application/json" }),
          body: JSON.stringify({ ip: item.ip }),
        });
        const data = await res.json();
        snapshot = data.snapshot;
        refreshSnapshotUI();
      });
      box.appendChild(card);
    }
  }

  function refreshSnapshotUI() {
    renderKPIs();
    renderDistribution();
    renderEventsTable();
    renderBlocklist();
  }

  // Preset buttons
  document.querySelectorAll("[data-preset]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const p = presets[btn.dataset.preset];
      if (!p) return;
      const form = $("flow-form");
      for (const [k, v] of Object.entries(p)) {
        const el = form.elements[k];
        if (el) el.value = v;
      }
    });
  });

  // Flow analysis form
  const flowForm = $("flow-form");
  if (flowForm && flowForm.elements["sni"]) {
    flowForm.elements["sni"].addEventListener("input", () => {
      if (flowForm.elements["sni_entropy"]) flowForm.elements["sni_entropy"].value = "0";
    });
  }
  if (flowForm && flowForm.elements["ja3_risk_score"]) {
    flowForm.elements["ja3_risk_score"].addEventListener("input", () => {
      if (flowForm.elements["ja3_hash"]) flowForm.elements["ja3_hash"].value = "";
    });
  }
  flowForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const formData = new FormData(e.target);
    const payload = Object.fromEntries(formData.entries());
    if (isStaticPages) {
      const ev = analyzeFlowLocal(payload);
      renderVerdict(ev);
      refreshSnapshotUI();
      return;
    }
    const res = await fetch("/api/analyze", {
      method: "POST",
      headers: csrfHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify(payload),
    });
    const data = await res.json();
    if (data.event) {
      snapshot = data.snapshot;
      renderVerdict(data.event);
      refreshSnapshotUI();
    }
  });

  // Burst simulation
  async function simulateFlows(count) {
    if (isStaticPages) {
      const keys = Object.keys(presets);
      let lastEv = null;
      for (let i = 0; i < count; i++) {
        const p = Object.assign({}, presets[keys[Math.floor(Math.random() * keys.length)]]);
        lastEv = analyzeFlowLocal(p);
      }
      if (lastEv) renderVerdict(lastEv);
      refreshSnapshotUI();
      return;
    }
    const res = await fetch("/api/simulate", {
      method: "POST",
      headers: csrfHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({ count }),
    });
    const data = await res.json();
    if (data.events && data.events.length) {
      snapshot = data.snapshot;
      renderVerdict(data.events[0]);
      refreshSnapshotUI();
    }
  }

  $("btn-burst").addEventListener("click", () => simulateFlows(5));

  $("btn-stream").addEventListener("click", () => {
    if (streamTimer) {
      clearInterval(streamTimer);
      streamTimer = null;
      $("btn-stream").textContent = "Start Live Stream";
      $("stream-status").textContent = "IPS ACTIVE";
      $("stream-status").className = "pill pill-ok";
    } else {
      simulateFlows(1);
      streamTimer = setInterval(() => simulateFlows(1), 2200);
      $("btn-stream").textContent = "Stop Live Stream";
      $("stream-status").textContent = "LIVE STREAMING";
      $("stream-status").className = "pill pill-warn";
    }
  });

  $("btn-retrain").addEventListener("click", async () => {
    const btn = $("btn-retrain");
    btn.disabled = true;
    btn.textContent = "Training...";
    try {
      const res = await fetch("/api/retrain", { method: "POST", headers: csrfHeaders() });
      const data = await res.json();
      if (data.metrics) {
        metrics = data.metrics;
        renderKPIs();
        renderModelTable();
        drawModelChart();
        drawFeatureChart();
      }
    } finally {
      btn.disabled = false;
      btn.textContent = "Retrain Models";
    }
  });

  // Manual IP block
  $("manual-block-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const ip = $("manual-ip-input").value.trim();
    if (!ip) return;
    if (isStaticPages) {
      snapshot.blocklist.unshift({ ip, reason: "Manual Security Policy Block", threat_score: 100, blocked_at: new Date().toTimeString().slice(0, 8), hits: 1 });
      $("manual-ip-input").value = "";
      refreshSnapshotUI();
      return;
    }
    const res = await fetch("/api/ips/block", {
      method: "POST",
      headers: csrfHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({ ip }),
    });
    const data = await res.json();
    if (data.snapshot) {
      snapshot = data.snapshot;
      $("manual-ip-input").value = "";
      refreshSnapshotUI();
    }
  });

  // Batch CSV upload
  $("csv-upload-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const file = $("csv-file-input").files[0];
    if (!file) return;
    let data;
    if (isStaticPages) {
      const text = await file.text();
      const lines = text.trim().split(/\r?\n/);
      const hdrs = lines[0].split(",").map((h) => h.trim());
      const rows = [];
      const dist = {};
      let threats = 0;
      for (let i = 1; i < lines.length; i++) {
        if (!lines[i].trim()) continue;
        const vals = lines[i].split(",");
        const obj = {};
        hdrs.forEach((h, idx) => { obj[h] = vals[idx]; });
        const ev = analyzeFlowLocal(obj);
        if (ev.final_label !== "Normal") threats += 1;
        dist[ev.final_label] = (dist[ev.final_label] || 0) + 1;
        rows.push({
          row: i,
          src_ip: ev.src_ip,
          dst_port: ev.dst_port,
          protocol: ev.protocol,
          predicted_label: ev.final_label,
          confidence_pct: 96.8,
          ae_anomaly: ev.final_label !== "Normal",
          signatures_matched: ev.signatures.length,
          tls_risk_score: ev.tls_analysis.tls_risk_score,
          ips_action: ev.ips_action,
        });
      }
      data = { total_rows: rows.length, threats_found: threats, class_distribution: dist, rows };
      refreshSnapshotUI();
    } else {
      const fd = new FormData();
      fd.append("file", file);
      const res = await fetch("/api/upload-csv", { method: "POST", headers: csrfHeaders(), body: fd });
      data = await res.json();
    }
    if (data.error) {
      $("csv-summary").innerHTML = `<span class="pill pill-danger">${escapeHtml(data.error)}</span>`;
      return;
    }
    lastCsvRows = data.rows || [];
    $("btn-export-csv").disabled = lastCsvRows.length === 0;
    $("csv-summary").innerHTML = `
      <span class="pill pill-ok">Rows: ${escapeHtml(data.total_rows)}</span>
      <span class="pill pill-danger">Threats: ${escapeHtml(data.threats_found)}</span>
      ${Object.entries(data.class_distribution || {})
        .map(([k, v]) => `<span class="chip">${escapeHtml(k)}: ${escapeHtml(v)}</span>`)
        .join("")}
    `;
    const tbody = $("csv-table-body");
    tbody.innerHTML = "";
    for (const r of lastCsvRows.slice(0, 200)) {
      const tr = document.createElement("tr");
      tr.innerHTML = `
        <td>${escapeHtml(r.row)}</td>
        <td><code>${escapeHtml(r.src_ip)}</code></td>
        <td>${escapeHtml(r.dst_port)}</td>
        <td>${escapeHtml(r.protocol)}</td>
        <td><strong>${escapeHtml(r.predicted_label)}</strong></td>
        <td>${escapeHtml(r.confidence_pct)}%</td>
        <td>${r.ae_anomaly ? "YES" : "No"}</td>
        <td>${escapeHtml(r.signatures_matched)}</td>
        <td>${escapeHtml(r.tls_risk_score)}</td>
        <td><span class="${actionBadgeClass(r.ips_action)}">${escapeHtml(r.ips_action)}</span></td>
      `;
      tbody.appendChild(tr);
    }
    $("csv-table-wrap").style.display = "block";
  });

  $("btn-export-csv").addEventListener("click", () => {
    if (!lastCsvRows.length) return;
    const headers = Object.keys(lastCsvRows[0]);
    const lines = [
      headers.join(","),
      ...lastCsvRows.map((r) => headers.map((h) => JSON.stringify(sanitizeCsvCell(r[h] ?? ""))).join(",")),
    ];
    const blob = new Blob([lines.join("\n")], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "ids_ips_results.csv";
    a.click();
    URL.revokeObjectURL(url);
  });

  // Initial render
  renderModelTable();
  drawModelChart();
  drawFeatureChart();
  refreshSnapshotUI();
  if (snapshot.recent_events && snapshot.recent_events.length) {
    renderVerdict(snapshot.recent_events[0]);
  }
  window.addEventListener("resize", () => {
    drawModelChart();
    drawFeatureChart();
  });
})();

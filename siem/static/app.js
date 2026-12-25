"use strict";

// All untrusted telemetry fields pass through esc() before insertion into HTML.
const esc = (v) =>
  String(v ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");

const state = {
  view: "overview",
  user: null,
  needsSetup: false,
  prodMode: false,
  summary: null,
  alerts: [],
  events: [],
  rules: [],
  scenarios: [],
  pipeline: null,
  activeAlertId: null,
  refreshTimer: null,
  eventSource: null,
};

const VIEW_TITLES = {
  overview: "SOC Overview",
  alerts: "Alert Triage Queue",
  events: "Normalized Events Explorer",
  rules: "Detection Rules",
  simulator: "Safe Attack Simulator",
  pipeline: "Alert Pipeline & Webhooks",
  admin: "Access Control & Audit Trail",
};

function rangeToSinceIso(rangeVal) {
  const map = { "15m": 15, "1h": 60, "24h": 1440, "7d": 10080 };
  const mins = map[rangeVal];
  if (!mins) return "";
  return new Date(Date.now() - mins * 60000).toISOString();
}

function pivotToIp(ip) {
  if (!ip) return;
  closeDrawer();
  document.getElementById("event-ip-filter").value = ip;
  switchView("events");
  showToast(`Filtered events to ${ip}`);
}

const hasPerm = (perm) => Boolean(state.user && (state.user.permissions || []).includes(perm));

function fmtTime(iso) {
  if (!iso) return "-";
  return iso.replace("T", " ").replace(/\.\d+Z$/, "Z").slice(0, 19);
}

function showToast(msg) {
  const el = document.getElementById("toast");
  el.textContent = msg;
  el.classList.remove("hidden");
  clearTimeout(showToast._t);
  showToast._t = setTimeout(() => el.classList.add("hidden"), 3200);
}

async function api(url, opts = {}) {
  const res = await fetch(url, {
    credentials: "same-origin",
    headers: { "Content-Type": "application/json", ...(opts.headers || {}) },
    ...opts,
  });
  const data = await res.json().catch(() => ({}));
  if (res.status === 401 && !url.startsWith("/api/auth/")) {
    disconnectSSE();
    state.user = null;
    await bootstrapAuth();
    throw new Error("Session expired — please sign in again");
  }
  if (!res.ok) {
    throw new Error(data.error || `Request failed (${res.status})`);
  }
  return data;
}

function applyRoleAndModeUI() {
  const isAdmin = hasPerm("admin");
  const modeBadge = document.getElementById("mode-badge");
  modeBadge.textContent = state.prodMode ? "PROD" : "LAB";
  modeBadge.className = state.prodMode ? "badge badge-prod" : "badge sev-info";
  document.getElementById("mode-subtitle").textContent = state.prodMode ? "Production Studio" : "Sunlit Security Studio";

  document.getElementById("nav-simulator").classList.toggle("hidden", state.prodMode || !isAdmin);
  document.getElementById("btn-quick-demo").classList.toggle("hidden", state.prodMode || !isAdmin);
  document.getElementById("nav-admin").classList.toggle("hidden", !isAdmin);
  document.getElementById("btn-reload-rules").classList.toggle("hidden", !isAdmin);
  document.getElementById("btn-new-rule").classList.toggle("hidden", !isAdmin);
  document.getElementById("btn-test-alert").classList.toggle("hidden", !isAdmin);
  document.getElementById("webhook-settings-panel").classList.toggle("hidden", !isAdmin);
  document.getElementById("allowlist-form").classList.toggle("hidden", !isAdmin);

  if (state.user) {
    document.getElementById("sidebar-username").textContent = state.user.username;
    const roleEl = document.getElementById("sidebar-role");
    roleEl.textContent = state.user.role;
    roleEl.className = `badge ${state.user.role === "admin" ? "sev-high" : state.user.role === "analyst" ? "st-dry_run" : "sev-info"}`;
  }
}

function showAuthScreen(needsSetup) {
  state.needsSetup = needsSetup;
  document.getElementById("app-shell").classList.add("hidden");
  document.getElementById("auth-screen").classList.remove("hidden");
  document.getElementById("auth-error").classList.add("hidden");
  document.getElementById("auth-username").value = "";
  document.getElementById("auth-password").value = "";

  if (needsSetup) {
    document.getElementById("auth-title").textContent = "Create First Admin Account";
    document.getElementById("auth-subtitle").textContent = "Initial setup required before accessing telemetry.";
    document.getElementById("auth-submit").textContent = "Create Admin & Launch";
    document.getElementById("auth-password").setAttribute("autocomplete", "new-password");
    document.getElementById("auth-hint").textContent = "Choose a strong unique password (12+ chars recommended). Passwords are stored salted with scrypt.";
  } else {
    document.getElementById("auth-title").textContent = "Sign in to Mini-SIEM";
    document.getElementById("auth-subtitle").textContent = "Authenticated access required for logs, alerts & controls.";
    document.getElementById("auth-submit").textContent = "Sign In";
    document.getElementById("auth-password").setAttribute("autocomplete", "current-password");
    document.getElementById("auth-hint").textContent = "Failed logins are rate-limited and recorded in the security audit trail.";
  }
}

async function bootstrapAuth() {
  const status = await fetch("/api/auth/status", { credentials: "same-origin" }).then((r) => r.json());
  state.prodMode = Boolean(status.prod_mode);
  if (!status.authenticated) {
    showAuthScreen(Boolean(status.needs_setup));
    return;
  }
  state.user = status.user;
  document.getElementById("auth-screen").classList.add("hidden");
  document.getElementById("app-shell").classList.remove("hidden");
  applyRoleAndModeUI();
  if ((state.prodMode || !hasPerm("admin")) && state.view === "simulator") state.view = "overview";
  if (!hasPerm("admin") && state.view === "admin") state.view = "overview";
  switchView(state.view);
  connectSSE();
}

function greetingForUser() {
  const hr = new Date().getHours();
  const part = hr < 12 ? "Good morning" : hr < 18 ? "Good afternoon" : "Good evening";
  const name = state.user?.username ? `, ${state.user.username}` : "";
  return `${part}${name}`;
}

function switchView(name) {
  state.view = name;
  document.querySelectorAll(".nav-item").forEach((b) => b.classList.toggle("active", b.dataset.view === name));
  document.querySelectorAll(".view").forEach((v) => v.classList.toggle("active", v.id === `view-${name}`));
  if (name === "overview") {
    document.getElementById("page-title").textContent = greetingForUser();
  }
  refreshActiveView();
}

function sevBadge(sev) {
  const s = (sev || "info").toLowerCase();
  return `<span class="badge sev-${esc(s)}">${esc(s)}</span>`;
}

function statusBadge(st, label) {
  const s = (st || "new").toLowerCase();
  const text = label || s.replace("_", " ");
  return `<span class="badge st-${esc(s)}">${esc(text)}</span>`;
}

function renderTimelineChart(points) {
  const box = document.getElementById("timeline-chart");
  if (!points || points.length === 0) {
    box.innerHTML = `<div class="empty-state">No telemetry yet — forward logs via API/tailer or run the lab simulator.</div>`;
    return;
  }
  const w = 680;
  const h = 190;
  const padL = 36;
  const padR = 14;
  const padT = 16;
  const padB = 30;
  const innerW = w - padL - padR;
  const innerH = h - padT - padB;
  const maxVal = Math.max(4, ...points.map((p) => Math.max(p.events, p.alerts)));
  const slotW = innerW / points.length;
  const barW = Math.max(6, Math.min(26, slotW * 0.34));

  const gridLines = [0, 0.25, 0.5, 0.75, 1]
    .map((f) => {
      const y = padT + innerH * (1 - f);
      const val = Math.round(maxVal * f);
      return `
        <line x1="${padL}" y1="${y}" x2="${w - padR}" y2="${y}" stroke="#e5d5c3" stroke-dasharray="3 4" />
        <text x="${padL - 8}" y="${y + 4}" text-anchor="end" fill="#856553" font-size="10" font-family="monospace">${val}</text>`;
    })
    .join("");

  const bars = points
    .map((p, idx) => {
      const cx = padL + slotW * idx + slotW / 2;
      const eh = (p.events / maxVal) * innerH;
      const ah = (p.alerts / maxVal) * innerH;
      const label = p.bucket.slice(11, 16);
      const showLabel = points.length <= 10 || idx % Math.ceil(points.length / 8) === 0;
      return `
        <rect x="${cx - barW - 1}" y="${padT + innerH - eh}" width="${barW}" height="${eh}" rx="5" fill="#647a52" opacity="0.92">
          <title>${esc(p.bucket)} — ${p.events} events</title>
        </rect>
        <rect x="${cx + 1}" y="${padT + innerH - ah}" width="${barW}" height="${ah}" rx="5" fill="#c25f41" opacity="0.95">
          <title>${esc(p.bucket)} — ${p.alerts} alerts</title>
        </rect>
        ${showLabel ? `<text x="${cx}" y="${h - 10}" text-anchor="middle" fill="#856553" font-size="10" font-family="monospace">${esc(label)}</text>` : ""}`;
    })
    .join("");

  box.innerHTML = `<svg viewBox="0 0 ${w} ${h}" role="img" aria-label="Events and Alerts timeline">${gridLines}${bars}</svg>`;
}

function renderBarList(elId, rows, colorFn) {
  const el = document.getElementById(elId);
  if (!rows || rows.length === 0) {
    el.innerHTML = `<div class="empty-state">No data yet</div>`;
    return;
  }
  const max = Math.max(1, ...rows.map((r) => r.value));
  el.innerHTML = rows
    .map((r) => {
      const pct = Math.max(r.value > 0 ? 4 : 0, Math.round((r.value / max) * 100));
      return `
        <div>
          <div class="bar-row-head"><span>${esc(r.label)}</span><span class="mono">${r.value}</span></div>
          <div class="bar-track">
            <svg class="bar-svg" viewBox="0 0 100 8" preserveAspectRatio="none" aria-hidden="true">
              <rect x="0" y="0" width="${pct}" height="8" rx="4" fill="${colorFn(r)}" />
            </svg>
          </div>
        </div>`;
    })
    .join("");
}

function updateGauge(ringId, textId, fraction, label) {
  const circumference = 2 * Math.PI * 26;
  const clamped = Math.max(0, Math.min(1, fraction));
  const ring = document.getElementById(ringId);
  const text = document.getElementById(textId);
  if (ring) ring.setAttribute("stroke-dashoffset", (circumference * (1 - clamped)).toFixed(2));
  if (text) text.textContent = label;
}

async function loadOverview() {
  const [summary, alertsData, rulesData] = await Promise.all([
    api("/api/metrics/summary"),
    api("/api/alerts?limit=8"),
    api("/api/rules"),
  ]);
  state.summary = summary;
  document.getElementById("page-title").textContent = greetingForUser();
  document.getElementById("nav-open-alerts").textContent = summary.open_alerts;
  document.getElementById("nav-rule-count").textContent = summary.rules_loaded;

  const srcCount = summary.events_by_source.length;
  const enabledRules = (rulesData.items || []).filter((r) => r.enabled).length;
  const totalRules = summary.rules_loaded || 1;
  const openRatio = summary.total_alerts > 0 ? summary.open_alerts / summary.total_alerts : 0;
  const delTotal = (summary.delivery_stats.sent || 0) + (summary.delivery_stats.dry_run || 0) + (summary.delivery_stats.failed || 0);

  document.getElementById("overview-subtitle").textContent =
    `${srcCount} telemetry source${srcCount === 1 ? "" : "s"} reporting · ${enabledRules} MITRE rules active · ` +
    `${summary.critical_open > 0 ? `${summary.critical_open} critical alert needs review.` : "no critical alerts pending."}`;

  // Update 3 radial SVG gauges
  updateGauge("gauge-pressure-ring", "gauge-pressure-text", openRatio, `${Math.round(openRatio * 100)}%`);
  updateGauge("gauge-rules-ring", "gauge-rules-text", enabledRules / totalRules, `${enabledRules}/${summary.rules_loaded}`);
  updateGauge("gauge-sources-ring", "gauge-sources-text", Math.min(1, srcCount / 6), String(srcCount));

  document.getElementById("kpi-open").textContent = `${summary.open_alerts} Open`;
  document.getElementById("kpi-crit-breakdown").textContent = `${summary.critical_open} critical · ${summary.high_open} high`;
  document.getElementById("kpi-rules").textContent = `${enabledRules} Active`;
  document.getElementById("kpi-total-alerts").textContent = `${summary.total_alerts} total alerts logged`;
  document.getElementById("kpi-events").textContent = `${summary.total_events} Events`;
  document.getElementById("kpi-sources").textContent = `Across ${srcCount} telemetry source${srcCount === 1 ? "" : "s"}`;

  // Update signature Terracotta Hero Card & Olive Signal Card (prioritize highest-severity open alert)
  const sevRank = { critical: 4, high: 3, medium: 2, low: 1 };
  const openItems = (alertsData.items || []).filter((a) => a.status === "new" || a.status === "investigating");
  openItems.sort((a, b) => (sevRank[b.severity] || 0) - (sevRank[a.severity] || 0));
  const topAlert = openItems[0] || (alertsData.items || [])[0];
  const heroCard = document.getElementById("hero-priority-card");
  if (topAlert) {
    heroCard.dataset.alertId = String(topAlert.id);
    document.getElementById("hero-priority-badge").textContent = `Top Priority · ${topAlert.severity.toUpperCase()}`;
    document.getElementById("hero-priority-title").textContent = topAlert.title;
    document.getElementById("hero-priority-meta").textContent = `${topAlert.entity} · ${topAlert.mitre_technique} · click to inspect`;
  } else {
    heroCard.dataset.alertId = "";
    document.getElementById("hero-priority-badge").textContent = "All Quiet";
    document.getElementById("hero-priority-title").textContent = "All quiet in the courtyard";
    document.getElementById("hero-priority-meta").textContent = "No alerts right now — connect a shipper or run the demo.";
  }

  document.getElementById("hero-signal-title").textContent =
    `${summary.suppressed_count || 0} Suppressed · ${delTotal} Deliveries`;
  document.getElementById("hero-signal-meta").textContent =
    `Tracking ${summary.unique_src_ips} unique source IP${summary.unique_src_ips === 1 ? "" : "s"} with salted scrypt auth & strict CSP.`;

  renderTimelineChart(summary.timeline);

  const sevColors = { critical: "#b03a2e", high: "#c25f41", medium: "#d49b2d", low: "#647a52" };
  renderBarList(
    "severity-bars",
    ["critical", "high", "medium", "low"].map((k) => ({ label: k.toUpperCase(), key: k, value: summary.alerts_by_severity[k] || 0 })),
    (r) => sevColors[r.key]
  );

  renderBarList(
    "events-by-source",
    summary.events_by_source.map((s) => ({ label: s.source_type, value: s.count })),
    () => "#647a52"
  );

  const atkEl = document.getElementById("top-attackers");
  atkEl.innerHTML = summary.top_attackers.length
    ? summary.top_attackers
        .map(
          (a) => `
          <div class="mini-row">
            <div class="mini-main"><button class="ip-link" data-pivot-ip="${esc(a.src_ip)}" type="button">${esc(a.src_ip)}</button><div class="mini-sub">Click to pivot to events</div></div>
            <div class="mini-count">${a.alert_count}</div>
          </div>`
        )
        .join("")
    : `<div class="empty-state">No alerting IPs yet</div>`;
  atkEl.querySelectorAll("[data-pivot-ip]").forEach((el) =>
    el.addEventListener("click", () => pivotToIp(el.dataset.pivotIp))
  );

  const mitreEl = document.getElementById("top-mitre");
  mitreEl.innerHTML = summary.top_mitre.length
    ? summary.top_mitre
        .map(
          (m) => `
          <div class="mini-row">
            <div class="mini-main"><div class="mini-title">${esc(m.technique)}</div><div class="mini-sub">${esc(m.tactic)}</div></div>
            <div class="mini-count">${m.count}</div>
          </div>`
        )
        .join("")
    : `<div class="empty-state">No MITRE matches yet</div>`;

  const tbody = document.getElementById("recent-alerts-body");
  tbody.innerHTML = alertsData.items.length
    ? alertsData.items
        .map(
          (a) => `
          <tr data-alert-id="${a.id}" class="row-clickable">
            <td>${sevBadge(a.severity)}</td>
            <td><strong>${esc(a.title)}</strong></td>
            <td class="mono">${esc(a.entity)}</td>
            <td class="mono truncate">${esc(a.mitre_technique)}</td>
            <td class="mono">${a.hit_count}</td>
            <td>${statusBadge(a.status)}</td>
            <td class="mono">${esc(fmtTime(a.last_seen))}</td>
          </tr>`
        )
        .join("")
    : `<tr><td colspan="7" class="empty-state">No alerts yet.</td></tr>`;

  tbody.querySelectorAll("tr[data-alert-id]").forEach((tr) =>
    tr.addEventListener("click", () => openAlertDrawer(Number(tr.dataset.alertId)))
  );
}

function buildAlertQuery() {
  const qs = new URLSearchParams();
  const search = document.getElementById("alert-search").value.trim();
  const severity = document.getElementById("alert-severity-filter").value;
  const status = document.getElementById("alert-status-filter").value;
  const since = rangeToSinceIso(document.getElementById("alert-range-filter").value);
  if (search) qs.set("search", search);
  if (severity) qs.set("severity", severity);
  if (status) qs.set("status", status);
  if (since) qs.set("since", since);
  return qs;
}

async function loadAlerts() {
  const qs = buildAlertQuery();
  qs.set("limit", "200");

  const data = await api(`/api/alerts?${qs.toString()}`);
  state.alerts = data.items;
  document.getElementById("alerts-total-label").textContent = `${data.total} alert${data.total === 1 ? "" : "s"}`;

  const tbody = document.getElementById("alerts-table-body");
  tbody.innerHTML = data.items.length
    ? data.items
        .map(
          (a) => `
          <tr data-alert-id="${a.id}">
            <td class="mono">#${a.id}</td>
            <td>${sevBadge(a.severity)}</td>
            <td><strong>${esc(a.title)}</strong></td>
            <td class="mono">${esc(a.entity)}</td>
            <td class="mono truncate">${esc(a.mitre_technique)}</td>
            <td class="mono">${a.hit_count}</td>
            <td>${statusBadge(a.status)}</td>
            <td class="mono">${esc(fmtTime(a.last_seen))}</td>
          </tr>`
        )
        .join("")
    : `<tr><td colspan="8" class="empty-state">No matching alerts found.</td></tr>`;

  tbody.querySelectorAll("tr[data-alert-id]").forEach((tr) =>
    tr.addEventListener("click", () => openAlertDrawer(Number(tr.dataset.alertId)))
  );
}

function buildEventQuery() {
  const qs = new URLSearchParams();
  const search = document.getElementById("event-search").value.trim();
  const source = document.getElementById("event-source-filter").value;
  const outcome = document.getElementById("event-outcome-filter").value;
  const ip = document.getElementById("event-ip-filter").value.trim();
  const since = rangeToSinceIso(document.getElementById("event-range-filter").value);
  if (search) qs.set("search", search);
  if (source) qs.set("source_type", source);
  if (outcome) qs.set("outcome", outcome);
  if (ip) qs.set("src_ip", ip);
  if (since) qs.set("since", since);
  return qs;
}

async function loadEvents() {
  const qs = buildEventQuery();
  qs.set("limit", "200");

  const data = await api(`/api/events?${qs.toString()}`);
  state.events = data.items;
  document.getElementById("events-total-label").textContent = `${data.total} event${data.total === 1 ? "" : "s"}`;

  const tbody = document.getElementById("events-table-body");
  tbody.innerHTML = data.items.length
    ? data.items
        .map(
          (ev, idx) => `
          <tr data-ev-idx="${idx}">
            <td class="mono">${esc(fmtTime(ev.timestamp))}</td>
            <td><span class="badge sev-info">${esc(ev.source_type)}</span></td>
            <td class="mono">${esc(ev.event_action)}</td>
            <td class="mono">${esc(ev.outcome)}</td>
            <td class="mono">${esc(ev.src_ip || "-")}</td>
            <td class="mono">${esc(ev.user || "-")}</td>
            <td class="mono truncate" title="${esc(ev.message)}">${esc(ev.message)}</td>
          </tr>`
        )
        .join("")
    : `<tr><td colspan="7" class="empty-state">No events ingested yet.</td></tr>`;

  tbody.querySelectorAll("tr[data-ev-idx]").forEach((tr) =>
    tr.addEventListener("click", () => {
      const ev = state.events[Number(tr.dataset.evIdx)];
      openModal(`Event #${ev.id} (${ev.source_type})`, JSON.stringify(ev, null, 2));
    })
  );
}

async function loadRules() {
  const data = await api("/api/rules");
  state.rules = data.items;
  document.getElementById("nav-rule-count").textContent = data.items.length;

  const errBox = document.getElementById("rule-errors-box");
  if (data.errors && data.errors.length > 0) {
    errBox.classList.remove("hidden");
    errBox.innerHTML = data.errors.map((e) => `<div><strong>${esc(e.file)}</strong>: ${esc(e.error)}</div>`).join("");
  } else {
    errBox.classList.add("hidden");
  }

  const isAdmin = hasPerm("admin");
  const grid = document.getElementById("rules-grid");
  grid.innerHTML = data.items
    .map(
      (r) => `
      <article class="feature-card ${r.enabled ? "" : "rule-disabled"}">
        <div class="feature-card-top">
          ${sevBadge(r.severity)}
          <div class="row-actions">
            ${r.custom ? `<span class="badge badge-prod">custom</span>` : ""}
            ${r.enabled ? `<span class="badge st-live">enabled</span>` : `<span class="badge st-disabled">disabled</span>`}
            <span class="badge st-dry_run">${esc(r.type)}</span>
          </div>
        </div>
        <h3>${esc(r.title)}</h3>
        <p>${esc(r.description)}</p>
        <div class="card-meta">
          <span>${esc(r.mitre_technique)}</span>
          <span>group: ${esc(r.group_by)}</span>
          ${r.type === "threshold" ? `<span>&gt;= ${r.threshold} / ${r.window_seconds}s</span>` : ""}
          ${r.type === "sequence" ? `<span>seq ${r.step_a_min_count}+ → B / ${r.window_seconds}s</span>` : ""}
          <span>cd: ${r.cooldown_seconds}s</span>
        </div>
        <div class="card-actions">
          <span class="mono meta-sub">${r.alerts_fired} alerts (${r.total_hits} hits)</span>
          <div class="row-actions">
            <button class="btn btn-ghost btn-sm" data-rule-id="${esc(r.id)}" type="button">YAML</button>
            ${isAdmin ? `<button class="btn btn-ghost btn-sm" data-toggle-rule="${esc(r.id)}" data-next="${r.enabled ? "0" : "1"}" type="button">${r.enabled ? "Disable" : "Enable"}</button>` : ""}
            ${isAdmin && r.custom ? `<button class="btn btn-danger btn-sm" data-delete-rule="${esc(r.id)}" type="button">Delete</button>` : ""}
          </div>
        </div>
      </article>`
    )
    .join("");

  grid.querySelectorAll("button[data-rule-id]").forEach((btn) =>
    btn.addEventListener("click", async () => {
      const detail = await api(`/api/rules/${encodeURIComponent(btn.dataset.ruleId)}`);
      openModal(`Rule: ${detail.file_path}`, detail.raw_yaml || "");
    })
  );
  grid.querySelectorAll("button[data-toggle-rule]").forEach((btn) =>
    btn.addEventListener("click", async () => {
      const enabled = btn.dataset.next === "1";
      await api(`/api/admin/rules/${encodeURIComponent(btn.dataset.toggleRule)}`, {
        method: "PATCH",
        body: JSON.stringify({ enabled }),
      });
      showToast(`Rule ${btn.dataset.toggleRule} ${enabled ? "enabled" : "disabled"}`);
      loadRules();
    })
  );
  grid.querySelectorAll("button[data-delete-rule]").forEach((btn) =>
    btn.addEventListener("click", async () => {
      if (!confirm(`Delete custom rule '${btn.dataset.deleteRule}'?`)) return;
      await api(`/api/admin/rules/${encodeURIComponent(btn.dataset.deleteRule)}`, { method: "DELETE" });
      showToast(`Deleted custom rule ${btn.dataset.deleteRule}`);
      loadRules();
    })
  );
}

async function loadSimulator() {
  const data = await api("/api/simulator/scenarios");
  const grid = document.getElementById("scenarios-grid");
  if (!data.enabled) {
    grid.innerHTML = `<div class="empty-state">Simulator is disabled in production mode.</div>`;
    return;
  }
  state.scenarios = data.items;
  grid.innerHTML = data.items
    .map(
      (s) => `
      <article class="feature-card">
        <div class="feature-card-top">
          ${sevBadge(s.severity)}
          <span class="mono meta-sub-xs">${esc(s.mitre)}</span>
        </div>
        <h3>${esc(s.name)}</h3>
        <p>${esc(s.description)}</p>
        <div class="card-actions">
          <span class="mono meta-sub-xs">${esc(s.id)}</span>
          <button class="btn btn-primary btn-sm" data-scenario="${esc(s.id)}" type="button">Run Scenario</button>
        </div>
      </article>`
    )
    .join("");

  grid.querySelectorAll("button[data-scenario]").forEach((btn) =>
    btn.addEventListener("click", () => runSimScenario(btn.dataset.scenario, btn))
  );
}

async function runSimScenario(scenarioId, btn) {
  if (btn) btn.disabled = true;
  try {
    const res = await api("/api/simulator/run", {
      method: "POST",
      body: JSON.stringify({ scenario: scenarioId }),
    });
    const fb = document.getElementById("sim-feedback");
    if (fb) {
      fb.classList.remove("hidden");
      fb.textContent = `${res.name}: ingested ${res.events_ingested} events → ${res.alerts_created} new alerts, ${res.alerts_updated} deduplicated hits.`;
    }
    showToast(`Executed ${res.name}: +${res.alerts_created} alerts`);
    await refreshActiveView();
    if (state.view !== "overview") loadOverview();
  } catch (err) {
    showToast(`Simulation error: ${err.message}`);
  } finally {
    if (btn) btn.disabled = false;
  }
}

function renderShipperSnippet(osName) {
  const origin = window.location.origin;
  const snippets = {
    linux: `export SIEM_URL="${origin}"\nexport SIEM_API_KEY="msiem_YOUR_INGEST_KEY"\n\n# Tail SSH auth logs (or use 'nginx /var/log/nginx/access.log' or 'journal ssh')\nbash shippers/linux/ship_logs.sh auth /var/log/auth.log`,
    windows: `# Run in elevated PowerShell for Security event log access\n$env:SIEM_URL = "${origin}"\n$env:SIEM_API_KEY = "msiem_YOUR_INGEST_KEY"\n.\\shippers\\windows\\ship_win_events.ps1`,
    docker: `SIEM_URL="${origin}" SIEM_API_KEY="msiem_YOUR_INGEST_KEY" \\\n  python3 shippers/docker/ship_docker_logs.py --container my-nginx --parser nginx`,
    curl: `curl -X POST "${origin}/api/ingest/raw" \\\n  -H "Authorization: Bearer msiem_YOUR_INGEST_KEY" \\\n  -H "Content-Type: application/json" \\\n  -d '{"parser":"nginx","line":"198.51.100.42 - - [26/Dec/2026:12:00:00 +0000] \\"GET /admin HTTP/1.1\\" 404 120 \\"-\\" \\"gobuster/3.6\\""}'`,
  };
  document.getElementById("shipper-snippet").textContent = snippets[osName] || snippets.linux;
  document.querySelectorAll("#shipper-tabs .pill-btn").forEach((b) =>
    b.classList.toggle("active", b.dataset.os === osName)
  );
}

async function loadPipeline() {
  const isAdmin = hasPerm("admin");
  const reqs = [
    api("/api/pipeline/status"),
    api("/api/allowlist"),
    api("/api/rules"),
    api("/api/sources/heartbeats"),
  ];
  if (isAdmin) reqs.push(api("/api/admin/settings/webhooks"));
  const [data, allowData, rulesData, hbData, whSettings] = await Promise.all(reqs);
  state.pipeline = data;
  document.getElementById("pipeline-meta").textContent =
    `Retention: ${data.retention_days}d (pruned every ${data.prune_interval_minutes}m) · Min alert severity: ${data.min_severity} · Offsets: ${data.offsets_path}`;

  if (isAdmin && whSettings) {
    document.getElementById("wh-discord-state").textContent = whSettings.discord_configured ? `(set: ${whSettings.discord_preview})` : "(not set)";
    document.getElementById("wh-slack-state").textContent = whSettings.slack_configured ? `(set: ${whSettings.slack_preview})` : "(not set)";
    document.getElementById("wh-teams-state").textContent = whSettings.teams_configured ? `(set: ${whSettings.teams_preview})` : "(not set)";
    document.getElementById("wh-tg-state").textContent = whSettings.telegram_configured ? `(chat: ${whSettings.telegram_chat_id})` : "(not set)";
    document.getElementById("wh-smtp-state").textContent = whSettings.smtp_configured ? `(${whSettings.smtp_host} → ${whSettings.smtp_to})` : "(not set)";
    document.getElementById("wh-generic-state").textContent = whSettings.generic_configured ? `(set: ${whSettings.generic_preview})` : "(not set)";
    document.getElementById("wh-secret-state").textContent = whSettings.generic_secret_configured ? "(secret configured)" : "(not set)";
    document.getElementById("wh-min-sev").value = whSettings.min_alert_severity || "low";
    document.getElementById("wh-dry-run").checked = Boolean(whSettings.dry_run_when_unconfigured);
  }

  document.getElementById("heartbeat-threshold-label").textContent =
    hbData.stale_source_minutes > 0 ? `Alert after ${hbData.stale_source_minutes}m silent` : "Stale alerts off (set SIEM_STALE_SOURCE_MINUTES)";
  const hbBody = document.getElementById("heartbeats-table-body");
  hbBody.innerHTML = (hbData.items || []).length
    ? hbData.items
        .map(
          (h) => `
          <tr>
            <td class="mono">${esc(h.host)}</td>
            <td><span class="badge sev-info">${esc(h.source_type)}</span></td>
            <td class="mono">${h.event_count}</td>
            <td class="mono">${esc(fmtTime(h.last_seen_at))}</td>
            <td>${h.stale_alerted ? statusBadge("failed", "silent") : statusBadge("live", "reporting")}</td>
          </tr>`
        )
        .join("")
    : `<tr><td colspan="5" class="empty-state">No log sources observed yet.</td></tr>`;

  document.getElementById("suppressed-count-label").textContent = `${allowData.suppressed_count || 0} alerts suppressed`;
  const ruleSel = document.getElementById("allow-rule");
  const currentRuleVal = ruleSel.value || "*";
  ruleSel.innerHTML =
    `<option value="*">All rules (*)</option>` +
    (rulesData.items || []).map((r) => `<option value="${esc(r.id)}">${esc(r.id)}</option>`).join("");
  ruleSel.value = currentRuleVal;

  const allowBody = document.getElementById("allowlist-table-body");
  allowBody.innerHTML = allowData.items.length
    ? allowData.items
        .map(
          (a) => `
          <tr>
            <td class="mono"><strong>${esc(a.cidr)}</strong></td>
            <td class="mono">${esc(a.rule_id)}</td>
            <td>${esc(a.reason || "-")}</td>
            <td class="mono">${esc(a.created_by)}</td>
            <td class="mono">${esc(fmtTime(a.created_at))}</td>
            <td>${isAdmin ? `<button class="btn btn-danger btn-sm" data-del-allow="${a.id}" type="button">Remove</button>` : "-"}</td>
          </tr>`
        )
        .join("")
    : `<tr><td colspan="6" class="empty-state">No suppression entries configured.</td></tr>`;

  allowBody.querySelectorAll("button[data-del-allow]").forEach((btn) =>
    btn.addEventListener("click", async () => {
      await api(`/api/admin/allowlist/${btn.dataset.delAllow}`, { method: "DELETE" });
      showToast("Removed allowlist entry");
      loadPipeline();
    })
  );

  const activeOs = document.querySelector("#shipper-tabs .pill-btn.active")?.dataset.os || "linux";
  renderShipperSnippet(activeOs);

  const cGrid = document.getElementById("channels-grid");
  cGrid.innerHTML = data.channels
    .map(
      (c) => `
      <article class="feature-card">
        <div class="feature-card-top">
          <h3 class="mono">${esc(c.channel)}</h3>
          ${statusBadge(c.mode)}
        </div>
        <p>${
          c.mode === "live"
            ? c.target
              ? `Writing live to ${esc(c.target)}`
              : c.channel === "console"
              ? "Streaming live alerts to stdout console"
              : "Active webhook delivery enabled"
            : c.mode === "dry_run"
            ? "Unconfigured — logging formatted JSON previews safely"
            : "Disabled via config"
        }</p>
        ${c.hmac_signed ? `<div class="card-meta"><span>HMAC-SHA256 signed</span></div>` : ""}
      </article>`
    )
    .join("");

  const tbody = document.getElementById("deliveries-table-body");
  tbody.innerHTML = data.deliveries.length
    ? data.deliveries
        .map(
          (d, idx) => `
          <tr data-del-idx="${idx}">
            <td class="mono">${esc(fmtTime(d.created_at))}</td>
            <td class="mono">${esc(d.channel)}</td>
            <td class="mono">${d.alert_id ? "#" + d.alert_id : "test"}</td>
            <td>${statusBadge(d.status)}</td>
            <td class="mono">${d.http_status ?? "-"}</td>
            <td class="mono">${d.attempts}</td>
            <td class="mono">${d.latency_ms}ms</td>
            <td class="truncate">${esc(d.error_message || "Delivered")}</td>
          </tr>`
        )
        .join("")
    : `<tr><td colspan="8" class="empty-state">No webhook deliveries yet.</td></tr>`;

  tbody.querySelectorAll("tr[data-del-idx]").forEach((tr) =>
    tr.addEventListener("click", () => {
      const d = state.pipeline.deliveries[Number(tr.dataset.delIdx)];
      let formatted = d.payload_preview;
      try {
        formatted = JSON.stringify(JSON.parse(d.payload_preview), null, 2);
      } catch (_) {}
      openModal(`Delivery Payload (${d.channel} · ${d.status})`, formatted);
    })
  );
}

async function loadAdmin() {
  if (!hasPerm("admin")) return;
  const [usersData, keysData, auditData] = await Promise.all([
    api("/api/admin/users"),
    api("/api/admin/api-keys"),
    api("/api/admin/audit?limit=100"),
  ]);

  const uBody = document.getElementById("users-table-body");
  uBody.innerHTML = usersData.items
    .map(
      (u) => `
      <tr>
        <td class="mono"><strong>${esc(u.username)}</strong></td>
        <td>
          <select data-role-user="${u.id}">
            ${["viewer", "analyst", "admin"]
              .map((r) => `<option value="${r}" ${u.role === r ? "selected" : ""}>${r}</option>`)
              .join("")}
          </select>
        </td>
        <td>${u.is_active ? statusBadge("live", "active") : statusBadge("disabled", "disabled")}</td>
        <td class="mono">${esc(fmtTime(u.last_login_at))}</td>
        <td>
          <div class="row-actions">
            <button class="btn btn-ghost btn-sm" data-toggle-user="${u.id}" data-active="${u.is_active ? "1" : "0"}" type="button">${u.is_active ? "Disable" : "Enable"}</button>
            <button class="btn btn-danger btn-sm" data-del-user="${u.id}" data-name="${esc(u.username)}" type="button">Delete</button>
          </div>
        </td>
      </tr>`
    )
    .join("");

  uBody.querySelectorAll("select[data-role-user]").forEach((sel) =>
    sel.addEventListener("change", async () => {
      try {
        await api(`/api/admin/users/${sel.dataset.roleUser}`, {
          method: "PATCH",
          body: JSON.stringify({ role: sel.value }),
        });
        showToast(`Updated role → ${sel.value}`);
        loadAdmin();
      } catch (err) {
        showToast(err.message);
        loadAdmin();
      }
    })
  );
  uBody.querySelectorAll("button[data-toggle-user]").forEach((btn) =>
    btn.addEventListener("click", async () => {
      try {
        const nextActive = btn.dataset.active !== "1";
        await api(`/api/admin/users/${btn.dataset.toggleUser}`, {
          method: "PATCH",
          body: JSON.stringify({ is_active: nextActive }),
        });
        showToast(nextActive ? "User enabled" : "User disabled & sessions revoked");
        loadAdmin();
      } catch (err) {
        showToast(err.message);
      }
    })
  );
  uBody.querySelectorAll("button[data-del-user]").forEach((btn) =>
    btn.addEventListener("click", async () => {
      if (!confirm(`Delete user '${btn.dataset.name}'?`)) return;
      try {
        await api(`/api/admin/users/${btn.dataset.delUser}`, { method: "DELETE" });
        showToast(`Deleted user ${btn.dataset.name}`);
        loadAdmin();
      } catch (err) {
        showToast(err.message);
      }
    })
  );

  const kBody = document.getElementById("keys-table-body");
  kBody.innerHTML = keysData.items.length
    ? keysData.items
        .map(
          (k) => `
          <tr>
            <td><strong>${esc(k.name)}</strong></td>
            <td class="mono">${esc(k.key_prefix)}…</td>
            <td class="mono">${esc((k.scopes || []).join(", "))}</td>
            <td>${k.active ? statusBadge("live", "active") : statusBadge("disabled", "revoked")}</td>
            <td>${k.active ? `<button class="btn btn-danger btn-sm" data-revoke-key="${k.id}" type="button">Revoke</button>` : "-"}</td>
          </tr>`
        )
        .join("")
    : `<tr><td colspan="5" class="empty-state">No API keys generated yet.</td></tr>`;

  kBody.querySelectorAll("button[data-revoke-key]").forEach((btn) =>
    btn.addEventListener("click", async () => {
      if (!confirm("Revoke this API key immediately? Log forwarders using it will stop working.")) return;
      await api(`/api/admin/api-keys/${btn.dataset.revokeKey}/revoke`, { method: "POST", body: "{}" });
      showToast("API key revoked");
      loadAdmin();
    })
  );

  document.getElementById("audit-total-label").textContent = `${auditData.total} entries`;
  const aBody = document.getElementById("audit-table-body");
  aBody.innerHTML = auditData.items.length
    ? auditData.items
        .map(
          (row) => `
          <tr>
            <td class="mono">${esc(fmtTime(row.created_at))}</td>
            <td class="mono">${esc(row.actor)}</td>
            <td class="mono">${esc(row.actor_ip || "-")}</td>
            <td class="mono">${esc(row.action)}</td>
            <td class="mono">${esc(row.target)}</td>
            <td class="mono truncate">${esc(JSON.stringify(row.details || {}))}</td>
          </tr>`
        )
        .join("")
    : `<tr><td colspan="6" class="empty-state">No audit events recorded yet.</td></tr>`;
}

async function openAlertDrawer(alertId) {
  state.activeAlertId = alertId;
  const alert = await api(`/api/alerts/${alertId}`);
  const canTriage = hasPerm("triage");
  const badge = document.getElementById("drawer-severity-badge");
  badge.className = `badge sev-${alert.severity}`;
  badge.textContent = alert.severity;
  document.getElementById("drawer-title").textContent = alert.title;

  const evidenceHtml = (alert.evidence_events || [])
    .map(
      (ev) => `
      <div class="evidence-item">
        <div class="evidence-head"><span>#${ev.id} · ${esc(ev.source_type)} · ${esc(ev.event_action)}</span><span>${esc(fmtTime(ev.timestamp))}</span></div>
        <div class="evidence-raw">${esc(ev.raw || ev.message)}</div>
      </div>`
    )
    .join("");

  document.getElementById("drawer-body").innerHTML = `
    <p class="muted triage-desc">${esc(alert.description)}</p>
    <div class="detail-grid">
      <div class="detail-kv"><div class="detail-k">Entity</div><div class="detail-v">${esc(alert.entity)}</div></div>
      <div class="detail-kv"><div class="detail-k">Rule ID</div><div class="detail-v">${esc(alert.rule_id)}</div></div>
      <div class="detail-kv"><div class="detail-k">MITRE Tactic</div><div class="detail-v">${esc(alert.mitre_tactic)}</div></div>
      <div class="detail-kv"><div class="detail-k">MITRE Technique</div><div class="detail-v">${esc(alert.mitre_technique)}</div></div>
      <div class="detail-kv"><div class="detail-k">First Seen</div><div class="detail-v">${esc(fmtTime(alert.first_seen))}</div></div>
      <div class="detail-kv"><div class="detail-k">Last Seen / Hits</div><div class="detail-v">${esc(fmtTime(alert.last_seen))} (${alert.hit_count}x)</div></div>
    </div>

    <div class="triage-box">
      <div>
        <label for="triage-status">Incident Status</label>
        <select id="triage-status" ${canTriage ? "" : "disabled"}>
          ${["new", "investigating", "resolved", "false_positive"]
            .map((s) => `<option value="${s}" ${alert.status === s ? "selected" : ""}>${s.replace("_", " ")}</option>`)
            .join("")}
        </select>
      </div>
      <div>
        <label for="triage-note">Analyst Investigation Note</label>
        <textarea id="triage-note" rows="3" ${canTriage ? "" : "disabled"} placeholder="Record containment steps, false-positive rationale, or ticket reference...">${esc(alert.analyst_note || "")}</textarea>
      </div>
      <div class="triage-actions">
        ${alert.src_ip ? `<button class="btn btn-ghost btn-sm" id="btn-drawer-pivot" type="button">Pivot IP Events</button><button class="btn btn-ghost btn-sm" id="btn-drawer-intel" type="button">IP Intel</button>` : ""}
        <a class="btn btn-ghost btn-sm" href="/api/alerts/${alert.id}/report?format=md" target="_blank" rel="noopener">Report .md</a>
        <a class="btn btn-ghost btn-sm" href="/api/alerts/${alert.id}/report?format=html" target="_blank" rel="noopener">Report .html</a>
        ${canTriage
          ? `<button class="btn btn-primary btn-sm" id="btn-save-triage" type="button">Save Triage Update</button>`
          : `<span class="meta-sub">Read-only viewer role</span>`}
      </div>
    </div>
    <div id="drawer-intel-box" class="intel-box hidden"></div>

    <h3 class="triage-heading">Correlated Evidence Events (${(alert.evidence_events || []).length})</h3>
    ${evidenceHtml || `<div class="empty-state">No linked raw events recorded.</div>`}
  `;

  const pivotBtn = document.getElementById("btn-drawer-pivot");
  if (pivotBtn) pivotBtn.addEventListener("click", () => pivotToIp(alert.src_ip));

  const intelBtn = document.getElementById("btn-drawer-intel");
  if (intelBtn) {
    intelBtn.addEventListener("click", async () => {
      const box = document.getElementById("drawer-intel-box");
      box.classList.remove("hidden");
      box.textContent = "Checking IP intelligence...";
      try {
        const info = await api(`/api/intel/${encodeURIComponent(alert.src_ip)}`);
        box.textContent =
          `IP: ${info.ip} | Scope: ${info.ip_scope} | Country: ${info.country || "n/a"} | ` +
          `ISP: ${info.isp || "n/a"} | Abuse Score: ${info.abuse_score ?? "n/a"} | Provider: ${info.provider}${info.cached ? " (cached)" : ""}`;
      } catch (err) {
        box.textContent = `Intel lookup failed: ${err.message}`;
      }
    });
  }

  const saveBtn = document.getElementById("btn-save-triage");
  if (saveBtn) {
    saveBtn.addEventListener("click", async () => {
      const status = document.getElementById("triage-status").value;
      const analyst_note = document.getElementById("triage-note").value;
      try {
        await api(`/api/alerts/${alert.id}`, {
          method: "PATCH",
          body: JSON.stringify({ status, analyst_note }),
        });
        showToast(`Alert #${alert.id} updated → ${status.replace("_", " ")}`);
        await refreshActiveView();
        if (state.view !== "overview") loadOverview();
      } catch (err) {
        showToast(`Update failed: ${err.message}`);
      }
    });
  }

  document.getElementById("drawer-backdrop").classList.remove("hidden");
  document.getElementById("alert-drawer").classList.remove("hidden");
}

function closeDrawer() {
  state.activeAlertId = null;
  document.getElementById("drawer-backdrop").classList.add("hidden");
  document.getElementById("alert-drawer").classList.add("hidden");
}

function openModal(title, content) {
  document.getElementById("modal-title").textContent = title;
  document.getElementById("modal-content").textContent = content;
  document.getElementById("modal-backdrop").classList.remove("hidden");
  document.getElementById("detail-modal").classList.remove("hidden");
}

function closeModal() {
  document.getElementById("modal-backdrop").classList.add("hidden");
  document.getElementById("detail-modal").classList.add("hidden");
}

const DEFAULT_CUSTOM_RULE_YAML = `id: custom_suspicious_endpoint
title: Sensitive Admin Endpoint Probe
description: Detects access attempts to internal /metrics or /actuator paths.
severity: medium
type: match
enabled: true
group_by: src_ip
cooldown_seconds: 120
mitre:
  tactic: Discovery (TA0007)
  technique: "T1083 - File and Directory Discovery"
tags:
  - custom
  - web
conditions:
  - field: source_type
    op: equals
    value: web
  - field: http_path
    op: regex
    value: '(/actuator|/metrics|/debug/pprof)'
`;

function openRuleModal() {
  document.getElementById("rule-modal-error").classList.add("hidden");
  document.getElementById("rule-backtest-box").classList.add("hidden");
  document.getElementById("rule-yaml-editor").value = DEFAULT_CUSTOM_RULE_YAML;
  document.getElementById("rule-modal-backdrop").classList.remove("hidden");
  document.getElementById("rule-modal").classList.remove("hidden");
}

function closeRuleModal() {
  document.getElementById("rule-modal-backdrop").classList.add("hidden");
  document.getElementById("rule-modal").classList.add("hidden");
}

async function refreshActiveView() {
  if (!state.user) return;
  try {
    if (state.view === "overview") await loadOverview();
    else if (state.view === "alerts") await loadAlerts();
    else if (state.view === "events") await loadEvents();
    else if (state.view === "rules") await loadRules();
    else if (state.view === "simulator") await loadSimulator();
    else if (state.view === "pipeline") await loadPipeline();
    else if (state.view === "admin") await loadAdmin();
    document.getElementById("last-updated").textContent = `Updated ${new Date().toLocaleTimeString()}`;
  } catch (err) {
    showToast(`Sync error: ${err.message}`);
  }
}

function scheduleRefresh() {
  clearTimeout(state.refreshTimer);
  state.refreshTimer = setTimeout(() => {
    refreshActiveView();
    if (state.view !== "overview") loadOverview().catch(() => {});
  }, 350);
}

function disconnectSSE() {
  if (state.eventSource) {
    state.eventSource.close();
    state.eventSource = null;
  }
}

function connectSSE() {
  disconnectSSE();
  const chip = document.getElementById("live-status");
  const text = document.getElementById("live-status-text");
  try {
    const es = new EventSource("/api/stream");
    state.eventSource = es;
    es.addEventListener("connected", () => {
      chip.classList.remove("poll");
      text.textContent = "LIVE SSE";
    });
    es.addEventListener("alert", scheduleRefresh);
    es.addEventListener("event", scheduleRefresh);
    es.addEventListener("reset", scheduleRefresh);
    es.onerror = () => {
      chip.classList.add("poll");
      text.textContent = "RECONNECTING";
    };
  } catch (_) {
    chip.classList.add("poll");
    text.textContent = "POLLING";
    setInterval(refreshActiveView, 5000);
  }
}

function wireEvents() {
  document.getElementById("auth-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const errEl = document.getElementById("auth-error");
    errEl.classList.add("hidden");
    const username = document.getElementById("auth-username").value.trim();
    const password = document.getElementById("auth-password").value;
    const endpoint = state.needsSetup ? "/api/auth/setup" : "/api/auth/login";
    try {
      const res = await fetch(endpoint, {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username, password }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        errEl.textContent = data.error || "Authentication failed";
        errEl.classList.remove("hidden");
        return;
      }
      await bootstrapAuth();
      showToast(state.needsSetup ? "Admin account created" : `Signed in as ${data.user.username}`);
    } catch (err) {
      errEl.textContent = err.message;
      errEl.classList.remove("hidden");
    }
  });

  document.getElementById("btn-logout").addEventListener("click", async () => {
    disconnectSSE();
    await fetch("/api/auth/logout", { method: "POST", credentials: "same-origin" });
    state.user = null;
    await bootstrapAuth();
    showToast("Signed out");
  });

  document.querySelectorAll(".nav-item").forEach((btn) =>
    btn.addEventListener("click", () => switchView(btn.dataset.view))
  );
  document.getElementById("btn-refresh").addEventListener("click", refreshActiveView);
  document.getElementById("btn-view-all-alerts").addEventListener("click", () => switchView("alerts"));
  document.getElementById("hero-priority-card").addEventListener("click", (e) => {
    const id = Number(e.currentTarget.dataset.alertId || 0);
    if (id > 0) openAlertDrawer(id);
  });
  document.getElementById("btn-quick-demo").addEventListener("click", (e) => runSimScenario("full_chain", e.currentTarget));
  document.getElementById("btn-reload-rules").addEventListener("click", async () => {
    try {
      const res = await api("/api/rules/reload", { method: "POST", body: "{}" });
      showToast(`Reloaded ${res.rules_loaded} rules (${res.errors.length} errors)`);
      loadRules();
    } catch (err) {
      showToast(err.message);
    }
  });
  document.getElementById("btn-new-rule").addEventListener("click", openRuleModal);
  document.getElementById("rule-modal-close").addEventListener("click", closeRuleModal);
  document.getElementById("rule-modal-cancel").addEventListener("click", closeRuleModal);
  document.getElementById("rule-modal-backdrop").addEventListener("click", closeRuleModal);
  document.getElementById("rule-modal-backtest").addEventListener("click", async () => {
    const errEl = document.getElementById("rule-modal-error");
    const btEl = document.getElementById("rule-backtest-box");
    errEl.classList.add("hidden");
    btEl.classList.add("hidden");
    try {
      const res = await api("/api/admin/rules/backtest", {
        method: "POST",
        body: JSON.stringify({ yaml: document.getElementById("rule-yaml-editor").value, limit: 2000 }),
      });
      btEl.classList.remove("hidden");
      btEl.textContent =
        `Backtest complete (${res.rule_id}): scanned ${res.scanned_events} event(s) → ` +
        `would trigger ${res.alerts_would_fire} alert(s) (${res.suppressed_by_allowlist} suppressed by allowlist).`;
    } catch (err) {
      errEl.textContent = err.message;
      errEl.classList.remove("hidden");
    }
  });
  document.getElementById("rule-modal-save").addEventListener("click", async () => {
    const errEl = document.getElementById("rule-modal-error");
    errEl.classList.add("hidden");
    try {
      const saved = await api("/api/admin/rules", {
        method: "POST",
        body: JSON.stringify({ yaml: document.getElementById("rule-yaml-editor").value }),
      });
      closeRuleModal();
      showToast(`Saved custom rule ${saved.id}`);
      loadRules();
    } catch (err) {
      errEl.textContent = err.message;
      errEl.classList.remove("hidden");
    }
  });

  document.getElementById("webhook-settings-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await api("/api/admin/settings/webhooks", {
        method: "POST",
        body: JSON.stringify({
          discord_webhook_url: document.getElementById("wh-discord").value.trim(),
          slack_webhook_url: document.getElementById("wh-slack").value.trim(),
          teams_webhook_url: document.getElementById("wh-teams").value.trim(),
          telegram_bot_token: document.getElementById("wh-tg-token").value.trim(),
          telegram_chat_id: document.getElementById("wh-tg-chat").value.trim(),
          smtp_host: document.getElementById("wh-smtp-host").value.trim(),
          smtp_to: document.getElementById("wh-smtp-to").value.trim(),
          smtp_user: document.getElementById("wh-smtp-user").value.trim(),
          smtp_password: document.getElementById("wh-smtp-pass").value,
          generic_webhook_url: document.getElementById("wh-generic").value.trim(),
          generic_webhook_secret: document.getElementById("wh-secret").value,
          clear_discord: document.getElementById("wh-clear-discord").checked,
          clear_slack: document.getElementById("wh-clear-slack").checked,
          clear_teams: document.getElementById("wh-clear-teams").checked,
          clear_telegram: document.getElementById("wh-clear-tg").checked,
          clear_smtp: document.getElementById("wh-clear-smtp").checked,
          clear_generic: document.getElementById("wh-clear-generic").checked,
          clear_generic_secret: document.getElementById("wh-clear-secret").checked,
          min_alert_severity: document.getElementById("wh-min-sev").value,
          dry_run_when_unconfigured: document.getElementById("wh-dry-run").checked,
        }),
      });
      e.target.reset();
      showToast("Webhook settings saved and hot-reloaded");
      loadPipeline();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById("allowlist-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const entry = await api("/api/admin/allowlist", {
        method: "POST",
        body: JSON.stringify({
          cidr: document.getElementById("allow-cidr").value.trim(),
          rule_id: document.getElementById("allow-rule").value,
          reason: document.getElementById("allow-reason").value.trim(),
        }),
      });
      e.target.reset();
      showToast(`Added allowlist ${entry.cidr} (${entry.rule_id})`);
      loadPipeline();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.querySelectorAll("#shipper-tabs .pill-btn").forEach((btn) =>
    btn.addEventListener("click", () => renderShipperSnippet(btn.dataset.os))
  );
  document.getElementById("btn-copy-shipper").addEventListener("click", async () => {
    const text = document.getElementById("shipper-snippet").textContent || "";
    try {
      await navigator.clipboard.writeText(text);
      showToast("Shipper command copied");
    } catch (_) {
      showToast("Select and copy the snippet manually");
    }
  });
  document.getElementById("btn-test-alert").addEventListener("click", async () => {
    try {
      await api("/api/pipeline/test", { method: "POST", body: "{}" });
      showToast("Dispatched pipeline verification alert");
      loadPipeline();
    } catch (err) {
      showToast(err.message);
    }
  });
  document.getElementById("btn-reset-lab").addEventListener("click", async () => {
    if (!confirm("Clear all lab events, alerts, and delivery logs?")) return;
    try {
      await api("/api/lab/reset", { method: "POST", body: "{}" });
      showToast("Lab database reset");
      await Promise.all([loadOverview(), loadSimulator()]);
    } catch (err) {
      showToast(err.message);
    }
  });
  document.getElementById("btn-ingest-raw").addEventListener("click", async () => {
    const raw = document.getElementById("raw-ingest-input").value.trim();
    const parser = document.getElementById("raw-ingest-parser").value;
    if (!raw) return showToast("Paste at least one log line first");
    try {
      const res = await api("/api/ingest/raw", {
        method: "POST",
        body: JSON.stringify({ lines: raw.split(/\r?\n/), parser }),
      });
      showToast(`Ingested ${res.events_ingested} event(s), +${res.alerts_created} alert(s)`);
      document.getElementById("raw-ingest-input").value = "";
      loadOverview();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById("create-user-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const username = document.getElementById("new-user-name").value.trim();
      const password = document.getElementById("new-user-pass").value;
      const role = document.getElementById("new-user-role").value;
      await api("/api/admin/users", {
        method: "POST",
        body: JSON.stringify({ username, password, role }),
      });
      e.target.reset();
      showToast(`Created user ${username} (${role})`);
      loadAdmin();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById("create-key-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const scopes = [];
    if (document.getElementById("scope-ingest").checked) scopes.push("ingest");
    if (document.getElementById("scope-read").checked) scopes.push("read");
    if (document.getElementById("scope-admin").checked) scopes.push("admin");
    if (!scopes.length) return showToast("Select at least one scope");
    try {
      const name = document.getElementById("new-key-name").value.trim();
      const created = await api("/api/admin/api-keys", {
        method: "POST",
        body: JSON.stringify({ name, scopes }),
      });
      e.target.reset();
      document.getElementById("scope-ingest").checked = true;
      const banner = document.getElementById("new-key-banner");
      banner.classList.remove("hidden");
      banner.innerHTML =
        `<strong>Save this key now — it will not be shown again:</strong>` +
        `<code class="key-reveal">${esc(created.key)}</code>` +
        `<div class="meta-sub mt-18">Example forwarder header: <code>Authorization: Bearer ${esc(created.key)}</code></div>`;
      loadAdmin();
    } catch (err) {
      showToast(err.message);
    }
  });

  ["alert-search", "alert-severity-filter", "alert-status-filter", "alert-range-filter"].forEach((id) =>
    document.getElementById(id).addEventListener("input", () => loadAlerts())
  );
  ["event-search", "event-source-filter", "event-outcome-filter", "event-range-filter", "event-ip-filter"].forEach((id) =>
    document.getElementById(id).addEventListener("input", () => loadEvents())
  );
  document.getElementById("btn-export-alerts-csv").addEventListener("click", () => {
    window.location.href = `/api/export/alerts?format=csv&${buildAlertQuery().toString()}`;
  });
  document.getElementById("btn-export-alerts-json").addEventListener("click", () => {
    window.location.href = `/api/export/alerts?format=json&${buildAlertQuery().toString()}`;
  });
  document.getElementById("btn-export-events-csv").addEventListener("click", () => {
    window.location.href = `/api/export/events?format=csv&${buildEventQuery().toString()}`;
  });
  document.getElementById("btn-export-events-json").addEventListener("click", () => {
    window.location.href = `/api/export/events?format=json&${buildEventQuery().toString()}`;
  });
  document.getElementById("btn-db-backup").addEventListener("click", async () => {
    try {
      const res = await api("/api/admin/backup", { method: "POST", body: "{}" });
      document.getElementById("backup-feedback").textContent = `Backup saved: ${res.filename} (${res.size_bytes} bytes)`;
      showToast(`Backup created: ${res.filename}`);
      loadAdmin();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById("drawer-close").addEventListener("click", closeDrawer);
  document.getElementById("drawer-backdrop").addEventListener("click", closeDrawer);
  document.getElementById("modal-close").addEventListener("click", closeModal);
  document.getElementById("modal-backdrop").addEventListener("click", closeModal);
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      closeDrawer();
      closeModal();
      closeRuleModal();
    }
  });
}

document.addEventListener("DOMContentLoaded", () => {
  wireEvents();
  bootstrapAuth();
});

let API_BASE = localStorage.getItem("pentivo_api_base") || "http://127.0.0.1:8000";

let state = { sessionId: null, ranked: [], selectedHost: null, readonly: false, attempts: [] };
const BRUTE_SERVICES = ["ssh", "ftp", "mysql", "postgresql", "postgres", "telnet", "smb", "microsoft-ds"];
let network = null, gNodes = null, gEdges = null;

function setStatus(msg) { const el = document.getElementById("status"); if (el) el.textContent = msg; }

// access key for exploitation actions — asked once, kept for the session
function apiKey() {
    let k = sessionStorage.getItem("pentivo_key") || localStorage.getItem("pentivo_key");
    if (!k) {
        k = (prompt("Enter the Pentivo access key to run actions:") || "").trim();
        if (k) sessionStorage.setItem("pentivo_key", k);
    }
    return k;
}
function cssId(s) { return (s || "").replace(/[^a-zA-Z0-9]/g, "_"); }
function esc(s) { if (s == null) return ""; return String(s).replace(/</g, "&lt;").replace(/>/g, "&gt;"); }
function sevClass(sev) {
    const s = (sev || "").toLowerCase();
    if (s === "critical") return "sev-critical";
    if (s === "high") return "sev-high";
    if (s === "medium") return "sev-medium";
    if (s === "low") return "sev-low";
    return "sev-unknown";
}

/* ========================= view navigation ========================= */
function go(view) {
    document.querySelectorAll(".tab").forEach(t => t.classList.toggle("active", t.dataset.view === view));
    document.querySelectorAll(".view").forEach(s => s.classList.toggle("active", s.id === "view-" + view));
    if (view === "attack" && network) { network.redraw(); network.fit(); }
    if (view === "reports") loadSessionsTable();
    if (view === "settings") loadSettings();
}
function toggleAsk() {
    const p = document.getElementById("ask-panel");
    if (!p) return;
    const opening = !p.classList.contains("open");
    p.classList.toggle("open");
    if (opening) { const f = document.getElementById("ask-field"); if (f) f.focus(); }
}

/* ========================= toasts ========================= */
function ensureToastContainer() {
    let c = document.getElementById("toast-container");
    if (!c) { c = document.createElement("div"); c.id = "toast-container"; document.body.appendChild(c); }
    return c;
}
function showToast(type, title, message, timeout = 7000) {
    const el = document.createElement("div");
    el.className = "toast " + type;
    el.innerHTML = `
        <div class="toast-dot"></div>
        <div class="toast-body">
            <div class="toast-title">${esc(title)}</div>
            ${message ? `<div class="toast-msg">${esc(message)}</div>` : ""}
        </div>
        <button class="toast-close" title="Dismiss" aria-label="Dismiss">&times;</button>`;
    el.querySelector(".toast-close").onclick = () => el.remove();
    ensureToastContainer().appendChild(el);
    if (timeout) setTimeout(() => el.remove(), timeout);
}
function showError(title, message)   { showToast("error", title, message, 9000); }
function showSuccess(title, message) { showToast("success", title, message, 5000); }

function describeFailure(res) {
    if (!res) return { title: "Can't reach Pentivo", message: "The backend isn't responding. Make sure it's running and try again." };
    const s = res.status;
    if (s === 503) return { title: "Scan engine offline", message: "The engine didn't respond. Make sure it's running, then retry." };
    if (s === 504) return { title: "Request timed out", message: "This took too long. Try again, or scan fewer hosts at once." };
    if (s === 401) return { title: "Access denied", message: "Wrong or missing access key — you'll be asked for it again." };
    if (s === 403) return { title: "Target not allowed", message: "That target isn't in the authorized scope for testing." };
    if (s === 400) return { title: "Invalid request", message: "Something about that request wasn't valid. Check your input and try again." };
    if (s >= 500) return { title: "Something went wrong", message: "The server hit an unexpected error. Try again in a moment." };
    return { title: "Request failed", message: "Please try again." };
}
function failedResponse(res) {
    if (res.ok) return false;
    if (res.status === 401) { sessionStorage.removeItem("pentivo_key"); localStorage.removeItem("pentivo_key"); }
    const info = describeFailure(res);
    showError(info.title, info.message);
    return true;
}
function networkError() {
    showError("Can't reach Pentivo", "The backend isn't responding. Make sure it's running and try again.");
}
function setBusy(on) {
    const r = document.getElementById("btn-recon");
    if (r) r.disabled = on;
    document.querySelectorAll("button.ctl").forEach(b => b.disabled = on);
    let bar = document.getElementById("loading-bar");
    if (on && !bar) { bar = document.createElement("div"); bar.id = "loading-bar"; bar.className = "loading-bar"; document.body.appendChild(bar); }
    else if (!on && bar) { bar.remove(); }
}

/* ========================= transparency log ========================= */
function logAttempt(type, target, label, outcome, outcomeClass) {
    const time = new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
    state.attempts.push({ time, type, target, label, outcome, outcomeClass });
    renderAttempts();
}
function renderAttempts() {
    const countEl = document.getElementById("attempts-count");
    if (countEl) countEl.textContent = state.attempts.length;
    const list = document.getElementById("attempts-list");
    if (!list) return;
    if (!state.attempts.length) { list.innerHTML = '<p class="muted">No attempts yet.</p>'; return; }
    const icons = { success: "✅", fail: "❌", info: "◦" };
    list.innerHTML = state.attempts.slice().reverse().map(a => `
        <div class="attempt ${a.outcomeClass}">
            <div class="attempt-dot">${icons[a.outcomeClass] || "◦"}</div>
            <div class="attempt-body">
                <div class="attempt-title">${esc(a.type)} — ${esc(a.label)}</div>
                <div class="attempt-meta">Target: ${esc(a.target)} · ${esc(a.outcome)}</div>
                <div class="attempt-time">${esc(a.time)}</div>
            </div>
        </div>`).join("");
}
function toggleAttempts() { const d = document.getElementById("attempts-drawer"); if (d) d.classList.toggle("open"); }

/* ========================= custom wordlist ========================= */
function toggleWordlist() { const d = document.getElementById("wordlist-drawer"); if (d) d.classList.toggle("open"); }
function updateWordlistPreview() {
    const el = document.getElementById("brute-seeds");
    if (!el) return;
    const words = el.value.split(/[\n,]+/).map(s => s.trim()).filter(Boolean);
    const cnt = document.getElementById("wl-count");
    if (cnt) cnt.textContent = words.length;
    const names = words.filter(w => !/^\d+$/.test(w));
    const years = words.filter(w => /^\d+$/.test(w));
    const ex = [];
    if (names.length) {
        const n = names[0];
        const cap = n.charAt(0).toUpperCase() + n.slice(1);
        if (years.length) { ex.push(cap + "@" + years[0], cap + years[0]); }
        ex.push(cap + "@123", n + "123");
    }
    const prev = document.getElementById("wl-preview");
    if (prev) prev.innerHTML = ex.length ? "Examples it will try: <span class='mono'>" + ex.slice(0, 4).map(esc).join(", ") + "</span>" : "";
}

function looksLikeTarget(t) {
    const m = t.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:\/(\d{1,2}))?$/);
    if (!m) return false;
    for (let i = 1; i <= 4; i++) { if (+m[i] > 255) return false; }
    if (m[5] !== undefined && +m[5] > 32) return false;
    return true;
}

/* ========================= recon ========================= */
async function runRecon() {
    const target = document.getElementById("target-input").value.trim();
    if (!target) { showError("No target", "Enter a target IP or network first."); return; }
    if (!looksLikeTarget(target)) { showError("Invalid target", "Enter a valid IP or network, e.g. 192.168.1.0/24."); return; }
    setBusy(true);
    setStatus("Running recon on " + target + "… this can take a few minutes (the AI assesses each vulnerability).");
    try {
        const res = await fetch(`${API_BASE}/recon`, {
            method: "POST", headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ target_range: target }),
        });
        if (failedResponse(res)) { setStatus("Recon failed."); return; }
        const data = await res.json();
        if (data.status === "failed") { showError("Recon failed", data.error || "Unknown error"); setStatus("Recon failed."); return; }
        state.sessionId = data.session_id;
        state.ranked = data.ranked || [];
        state.readonly = false;
        state.selectedHost = null;
        state.attempts = []; renderAttempts();
        buildTree(); renderSummary(); initGraph(); clearDecision();
        setStatus("Recon complete: " + state.ranked.length + " findings ranked.");
        showSuccess("Recon finished", state.ranked.length + " findings. Pick a host in Operation to continue.");
        go("overview");
    } catch (e) {
        networkError(); setStatus("Recon failed.");
    } finally {
        setBusy(false);
    }
}

async function loadLatestSession() {
    setStatus("Loading latest session…");
    try {
        const res = await fetch(`${API_BASE}/sessions`);
        if (failedResponse(res)) { setStatus("Couldn't load sessions."); return; }
        const data = await res.json();
        const sessions = data.sessions || [];
        if (!sessions.length) { setStatus("No sessions yet. Run recon first."); showToast("info", "No sessions", "Run recon first."); return; }
        const sid = sessions[0].id;
        const fres = await fetch(`${API_BASE}/sessions/${sid}/findings`);
        if (failedResponse(fres)) { setStatus("Couldn't load findings."); return; }
        const fdata = await fres.json();
        const findings = (fdata.findings || []).map(f => ({ ...f, ready_to_execute: !!f.ready_to_execute, exploit_info: null }));
        state.sessionId = sid; state.ranked = findings; state.readonly = true; state.selectedHost = null;
        buildTree(); renderSummary(); initGraph(); clearDecision();
        setStatus("Loaded " + findings.length + " findings (read-only — run a new recon to exploit).");
        go("overview");
    } catch (e) {
        networkError(); setStatus("Couldn't load session.");
    }
}

/* ========================= overview ========================= */
function renderSummary() {
    const r = state.ranked;
    const sub = document.getElementById("session-label");
    const set = (id, v) => { const el = document.getElementById(id); if (el) el.textContent = v; };
    if (!r.length) {
        if (sub) sub.textContent = "No active session yet — run recon to begin.";
        ["kpi-hosts","kpi-findings","kpi-critical","kpi-ready","kpi-top"].forEach(i => set(i, "—"));
        const tp = document.getElementById("top-paths");
        if (tp) tp.innerHTML = '<tr><td colspan="8" class="empty">No findings yet. Run recon to populate the dashboard.</td></tr>';
        return;
    }
    const sevOf = x => (x.ai_severity || x.severity || "").toLowerCase();
    const hosts = new Set(r.map(x => x.host || "unknown")).size;
    const ready = r.filter(x => x.ready_to_execute).length;
    const crit = r.filter(x => sevOf(x) === "critical").length;
    const high = r.filter(x => sevOf(x) === "high").length;
    const med = r.filter(x => sevOf(x) === "medium").length;
    const low = r.filter(x => sevOf(x) === "low").length;
    const sorted = r.slice().sort((a, b) => (b.priority_score || 0) - (a.priority_score || 0));
    const top = sorted[0] || {};

    set("kpi-hosts", hosts); set("kpi-findings", r.length);
    set("kpi-critical", crit); set("kpi-ready", ready);
    set("kpi-top", top.priority_score != null ? top.priority_score : "—");

    if (sub) sub.textContent = "Session #" + (state.sessionId ?? "—") + " · " + r.length + " findings · " + (state.readonly ? "read-only" : "recon complete");

    // posture bar
    const total = Math.max(1, crit + high + med + low);
    const bar = document.getElementById("posture-bar");
    if (bar) bar.innerHTML =
        `<span style="width:${crit/total*100}%;background:var(--crit)"></span>` +
        `<span style="width:${high/total*100}%;background:var(--high)"></span>` +
        `<span style="width:${med/total*100}%;background:var(--med)"></span>` +
        `<span style="width:${low/total*100}%;background:var(--low)"></span>`;
    const leg = document.getElementById("posture-legend");
    if (leg) leg.innerHTML =
        `<span><i style="background:var(--crit)"></i>${crit} Critical</span><span><i style="background:var(--high)"></i>${high} High</span>` +
        `<span><i style="background:var(--med)"></i>${med} Medium</span><span><i style="background:var(--low)"></i>${low} Low</span>`;
    const ptxt = document.getElementById("posture-txt");
    if (ptxt) ptxt.innerHTML = ready + " of " + r.length + " findings are exploitable with an approved module." +
        (top.cve_id ? ` The highest-priority path is <span class="mono" style="color:var(--ink)">${esc(top.cve_id)}</span> on <span class="mono" style="color:var(--ink)">${esc(top.host)}</span>.` : "");

    // session card
    set("sess-id", "#" + (state.sessionId ?? "—"));
    set("sess-target", document.getElementById("target-input").value || "—");
    set("sess-status", state.readonly ? "read-only" : "recon complete");
    set("sess-findings", r.length);

    // top exploitable paths
    const tp = document.getElementById("top-paths");
    if (tp) tp.innerHTML = sorted.slice(0, 12).map((v, i) => `
        <tr>
            <td><span class="rank-pill">${i + 1}</span></td>
            <td><span class="cve">${esc(v.cve_id || "")}</span> <span style="color:var(--ink-3);font-size:12px">${esc(v.product || "")} ${esc(v.version || "")}</span></td>
            <td><span class="host">${esc(v.host || "unknown")}</span></td>
            <td><span class="badge ${sevClass(v.ai_severity || v.severity)}">${esc(v.ai_severity || v.severity || "?")}</span></td>
            <td>${v.mitre && v.mitre.id ? '<span class="badge mitre">' + esc(v.mitre.id) + '</span>' : '<span style="color:var(--ink-3)">—</span>'}</td>
            <td class="mono" style="color:var(--med);font-weight:600">${v.priority_score != null ? v.priority_score : "?"}</td>
            <td>${v.ready_to_execute ? '<span class="badge ready">● Ready</span>' : '<span class="badge notready">recon only</span>'}</td>
            <td><button class="btn btn-ghost btn-sm" onclick="go('operation');selectHost('${esc(v.host || "unknown")}')">Open</button></td>
        </tr>`).join("");
}

/* ========================= tree ========================= */
function groupByHost(items) {
    const hosts = {};
    items.forEach((it, idx) => {
        const h = it.host || "unknown";
        if (!hosts[h]) hosts[h] = {};
        const key = (it.port || "?") + "/" + (it.protocol || "tcp");
        if (!hosts[h][key]) hosts[h][key] = { port: it.port, protocol: it.protocol, service: it.service, product: it.product, version: it.version, vulns: [] };
        hosts[h][key].vulns.push({ ...it, _idx: idx });
    });
    return hosts;
}
function buildTree() {
    const pane = document.getElementById("tree");
    const hosts = groupByHost(state.ranked);
    const hostKeys = Object.keys(hosts);
    if (!hostKeys.length) { pane.innerHTML = '<p class="muted">Run recon to see the network.</p>'; return; }
    let html = "";
    hostKeys.forEach(h => {
        const svcs = hosts[h];
        let vulnCount = 0;
        Object.values(svcs).forEach(s => vulnCount += s.vulns.length);
        html += `<div class="host-node" id="tree-host-${cssId(h)}" onclick="selectHost('${h}')">
            <span class="host-ip">${h}</span><span class="muted"> · ${vulnCount} vulns</span></div>`;
        Object.values(svcs).forEach(s => {
            html += `<div class="service-line">${s.port}/${s.protocol} · ${esc(s.service)} ${esc(s.product)} ${esc(s.version)}</div>`;
            s.vulns.sort((a, b) => (b.priority_score || 0) - (a.priority_score || 0));
            s.vulns.forEach(v => {
                const ready = v.ready_to_execute ? '<span class="badge ready">● Ready</span>' : '<span class="badge notready">—</span>';
                html += `<div class="vuln-line">
                    <span class="cve">${v.cve_id || ""}</span>
                    <span class="badge ${sevClass(v.ai_severity || v.severity)}">${v.ai_severity || v.severity || "?"}</span>
                    <span class="badge ease">${v.exploitability_estimate || "?"}</span>
                    ${v.mitre ? '<span class="badge mitre">' + v.mitre.id + '</span>' : ""}
                    ${ready}
                    <span class="prio">${v.priority_score != null ? v.priority_score : "?"}</span></div>`;
            });
        });
    });
    pane.innerHTML = html;
}

function clearDecision() {
    document.getElementById("decision").innerHTML = '<p class="muted">Select a host from the network tree to see the Mind\'s recommendation and begin.</p>';
}
function selectHost(host) {
    state.selectedHost = host;
    document.querySelectorAll(".host-node").forEach(n => n.classList.remove("active"));
    const el = document.getElementById("tree-host-" + cssId(host));
    if (el) el.classList.add("active");
    highlightGraphHost(host);
    renderDecision(host);
}
function hostVulns(host) {
    return state.ranked.map((it, idx) => ({ ...it, _idx: idx }))
        .filter(it => (it.host || "unknown") === host)
        .sort((a, b) => (b.priority_score || 0) - (a.priority_score || 0));
}

function renderDecision(host) {
    const vulns = hostVulns(host);
    const pane = document.getElementById("decision");
    if (!vulns.length) { pane.innerHTML = '<p class="muted">No vulnerabilities for this host.</p>'; return; }
    const ready = vulns.filter(v => v.ready_to_execute && v.exploit_info);

    let html = `<div class="sel-host">${host}</div>`;
    html += `<div id="reco-box" class="reco"><div class="reco-label">◆ The Mind is choosing the best vulnerability…</div></div>`;
    html += `<div class="choices-label">All vulnerabilities on this host (pick yourself)</div>`;
    vulns.forEach(v => {
        const canExploit = v.ready_to_execute && v.exploit_info && !state.readonly;
        let btn;
        if (canExploit) {
            btn = `<button class="exploit-btn sm" onclick="exploitVuln(${v._idx})">Exploit</button>`;
        } else if (v.cve_id && !state.readonly) {
            btn = `<button class="exploit-btn sm" style="background:transparent;border:1px solid var(--line);color:var(--ink-2)" title="Try a module from Metasploit's catalog (needs MSF_CATALOG_FALLBACK on the agent)" onclick="exploitVuln(${v._idx})">Try catalog</button>`;
        } else {
            btn = `<span class="badge notready">no module</span>`;
        }
        const why = [];
        if (v.mitre && v.mitre.id) why.push(v.mitre.id + (v.mitre.name ? " · " + v.mitre.name : ""));
        if (v.reasoning) { let r = String(v.reasoning); if (r.length > 160) r = r.slice(0, 160) + "…"; why.push(r); }
        const whyHtml = why.length ? `<div class="vuln-why">◆ ${esc(why.join(" — "))}</div>` : "";
        html += `<div class="choice-block"><div class="choice-row">
            <div><span class="cve">${v.cve_id || ""}</span>
            <span class="badge ${sevClass(v.ai_severity || v.severity)}">${v.ai_severity || v.severity || "?"}</span>
            <span class="prio">P:${v.priority_score != null ? v.priority_score : "?"}</span></div>
            ${btn}</div>${whyHtml}</div>`;
    });
    const svcMap = {};
    vulns.forEach(v => {
        const s = (v.service || "").toLowerCase();
        if (BRUTE_SERVICES.includes(s)) {
            const key = s + ":" + (v.port || "");
            if (!svcMap[key]) svcMap[key] = { service: v.service, port: v.port };
        }
    });
    const bruteSvcs = Object.values(svcMap);
    if (bruteSvcs.length && !state.readonly) {
        html += `<div class="choices-label">Credential attacks (brute force)</div>`;
        bruteSvcs.forEach(s => {
            html += `<div class="choice-row">
                <div><span class="cve">${esc(s.service)}</span> <span class="muted">:${s.port}</span></div>
                <button class="exploit-btn sm" style="background:var(--mind)" onclick="bruteForce('${esc(s.service)}', ${s.port}, '${host}')">Brute force</button>
            </div>`;
        });
    }
    const isDC = vulns.some(v => [88, 389, 464].includes(Number(v.port)) || /kerberos|ldap/i.test(v.service || ""));
    if (isDC && !state.readonly) {
        html += `<div class="choices-label">Active Directory</div>`;
        html += `<div class="choice-row"><div><span class="cve">Kerberoasting</span> <span class="muted">needs domain creds</span></div>
            <button class="exploit-btn sm" style="background:var(--mind)" onclick="kerberoastAD('${host}')">🎯 Kerberoast</button></div>`;
    }
    html += `<div id="result-log"></div>`;
    pane.innerHTML = html;

    if (ready.length && !state.readonly) getAIRecommendation(host, ready);
    else document.getElementById("reco-box").innerHTML = state.readonly
        ? '<span class="muted">Read-only — run a new recon to exploit.</span>'
        : '<span class="muted">No exploitable vulnerability for this host.</span>';
}

async function getAIRecommendation(host, candidates) {
    const box = document.getElementById("reco-box");
    let chosen = candidates[0], reason = "Highest priority";
    try {
        const res = await fetch(`${API_BASE}/recommend`, {
            method: "POST", headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ candidates: candidates }),
        });
        const data = await res.json();
        const match = candidates.find(c => c.cve_id === data.chosen_cve);
        if (match) { chosen = match; reason = data.reason || reason; }
    } catch (e) {}
    box.innerHTML = `
        <div class="reco-label">◆ The Mind recommends</div>
        <div class="reco-cve">${chosen.cve_id} · ${esc(chosen.product)}</div>
        <div class="reco-mod">${esc(chosen.exploit_info.module)}</div>
        <div class="reco-reason">${esc(reason)}</div>
        ${chosen.confidence != null ? '<div class="conf-wrap"><div class="conf-lbl">AI confidence: ' + Math.round(chosen.confidence * 100) + '%</div><div class="conf-bar"><div class="conf-fill" style="width:' + Math.round(chosen.confidence * 100) + '%"></div></div></div>' : ''}
        <button class="exploit-btn" onclick="exploitVuln(${chosen._idx})">▸ Exploit this</button>`;
}

async function exploitVuln(idx) {
    const item = state.ranked[idx];
    if (!item) return;
    // exploit_info may be empty for catalog-resolved CVEs — the agent resolves the module by cve_id.
    document.querySelectorAll(".exploit-btn").forEach(b => b.disabled = true);
    appendLog(`<div class="log-item running">⏳ Exploiting ${item.cve_id} on ${item.host}…</div>`);
    setStatus("Exploiting " + item.cve_id + " on " + item.host + "…");
    try {
        const res = await fetch(`${API_BASE}/exploit`, {
            method: "POST", headers: { "Content-Type": "application/json", "X-Pentivo-Key": apiKey() },
            body: JSON.stringify({
                session_id: state.sessionId, target: item.host, exploit_info: item.exploit_info || {},
                cve_id: item.cve_id, ranked: state.ranked, current_index: idx,
            }),
        });
        if (failedResponse(res)) { setStatus("Execution failed."); return; }
        const data = await res.json();
        renderResult(item, data);
        updateGraphAfterExploit(item, data);
        const er = data.execution_result || {};
        if (er.session_created && er.session_id != null) {
            appendLog(`<div class="post-ex-bar"><button class="exploit-btn sm" onclick="postExploit('${er.session_id}', '${item.host}')">🔎 Gather intel (post-exploit)</button></div>`);
        }
        const ra = data.analysis || {};
        let oc = "fail", ot = ra.status || "failed";
        if (ra.status === "success") { oc = "success"; ot = ra.is_root ? "Root shell" : "Shell (user)"; }
        else if (ra.status === "completed_no_session") { oc = "info"; ot = "Executed (no session)"; }
        logAttempt("Exploit", item.host, item.cve_id, ot, oc);
        setStatus("Finished exploiting " + item.cve_id + ".");
    } catch (e) {
        networkError(); setStatus("Execution failed.");
    } finally {
        document.querySelectorAll(".exploit-btn").forEach(b => b.disabled = false);
    }
}

async function bruteForce(service, port, host) {
    const seedsEl = document.getElementById("brute-seeds");
    const seeds = seedsEl ? seedsEl.value.split(/[\n,]+/).map(s => s.trim()).filter(Boolean) : [];
    appendLog(`<div class="log-item running">⏳ Brute forcing ${esc(service)} on ${host}:${port}${seeds.length ? " (+" + seeds.length + " custom words)" : ""}…</div>`);
    setStatus("Brute forcing " + service + " on " + host + "…");
    document.querySelectorAll(".exploit-btn").forEach(b => b.disabled = true);
    try {
        const res = await fetch(`${API_BASE}/bruteforce`, {
            method: "POST", headers: { "Content-Type": "application/json", "X-Pentivo-Key": apiKey() },
            body: JSON.stringify({ target: host, service: service, port: port, scan_session_id: state.sessionId, seeds: seeds }),
        });
        if (failedResponse(res)) { setStatus("Brute force failed."); return; }
        const data = await res.json();
        if (data.success && (data.credentials || []).length) {
            const creds = data.credentials.map(c => esc(c)).join(", ");
            appendLog(`<div class="log-item root"><div class="log-title">🔑 Credentials found — ${esc(service)}</div><div class="mono">${creds}</div></div>`);
            setStatus("Found credentials on " + service + "."); showSuccess("Credentials found", service + " — " + data.credentials.length + " valid login(s).");
            logAttempt("Brute force", host, service, "Credentials found", "success");
            const first = String(data.credentials[0] || "");
            const ci = first.indexOf(":");
            const cu = ci >= 0 ? first.slice(0, ci) : first;
            const cp = ci >= 0 ? first.slice(ci + 1) : "";
            appendLog(`<div class="post-ex-bar"><button class="exploit-btn sm" onclick="exploitWithCreds('${esc(host)}','${esc(service)}',${port || 'null'},'${encodeURIComponent(cu)}','${encodeURIComponent(cp)}')">🔓 Exploit with these creds</button></div>`);
            appendLog(`<div class="post-ex-bar"><button class="exploit-btn sm" style="background:var(--mind)" onclick="reuseCreds('${esc(service)}',${port || 'null'},'${encodeURIComponent(cu)}','${encodeURIComponent(cp)}')">♻️ Reuse these creds on all hosts</button></div>`);
        } else {
            appendLog(`<div class="log-item fail"><div class="log-title">🔒 No credentials found — ${esc(service)}</div></div>`);
            setStatus("No credentials found on " + service + "."); logAttempt("Brute force", host, service, "No credentials", "fail");
        }
    } catch (e) {
        networkError(); setStatus("Brute force failed.");
    } finally {
        document.querySelectorAll(".exploit-btn").forEach(b => b.disabled = false);
    }
}

async function exploitWithCreds(host, service, port, uEnc, pEnc) {
    const username = decodeURIComponent(uEnc), password = decodeURIComponent(pEnc);
    document.querySelectorAll(".exploit-btn").forEach(b => b.disabled = true);
    appendLog(`<div class="log-item running">⏳ Authenticated exploit on ${esc(host)} (${esc(service)}) as ${esc(username)}…</div>`);
    setStatus("Running authenticated exploit on " + host + "…");
    try {
        const res = await fetch(`${API_BASE}/exploit_creds`, {
            method: "POST", headers: { "Content-Type": "application/json", "X-Pentivo-Key": apiKey() },
            body: JSON.stringify({
                session_id: state.sessionId, target: host, service: service, port: port,
                username: username, password: password, ranked: state.ranked, current_index: 0,
            }),
        });
        if (failedResponse(res)) { setStatus("Authenticated exploit failed."); return; }
        const data = await res.json();
        const er = data.execution_result || {};
        const ok = er.session_created || er.success;
        appendLog(`<div class="log-item ${ok ? 'root' : 'fail'}"><div class="log-title">${ok ? '🔓 Authenticated exploit succeeded' : '✖ Authenticated exploit failed'} — ${esc(service)}</div></div>`);
        if (er.session_id) appendLog(`<div class="post-ex-bar"><button class="exploit-btn sm" onclick="postExploit('${er.session_id}', '${esc(host)}')">🔎 Gather intel (post-exploit)</button></div>`);
        logAttempt("Authed exploit", host, service, ok ? "Session" : "Failed", ok ? "success" : "fail");
        setStatus("Finished authenticated exploit.");
    } catch (e) { networkError(); setStatus("Authenticated exploit failed."); }
    finally { document.querySelectorAll(".exploit-btn").forEach(b => b.disabled = false); }
}

function appendLog(html) { const log = document.getElementById("result-log"); if (log) log.insertAdjacentHTML("beforeend", html); }

function renderResult(item, data) {
    const a = data.analysis || {}, na = data.next_action || {};
    let cls = "fail", title = "❌ " + (a.status || "failed");
    if (a.status === "success") { cls = a.is_root ? "root" : "shell"; title = a.is_root ? "✅ ROOT!" : "✅ Shell (not root)"; }
    else if (a.status === "completed_no_session") { cls = "aux"; title = "✔ Executed (auxiliary — no session)"; }
    let body = "";
    if (a.current_user) body += `<div>User: <b>${esc(a.current_user)}</b></div>`;
    if (a.hostname) body += `<div>Host: ${esc(a.hostname)}</div>`;
    if (a.os_info) body += `<div class="mono">${esc(a.os_info)}</div>`;
    if (a.reason) body += `<div class="muted">${esc(a.reason)}</div>`;
    let next = "";
    if (na.action === "execute_next" && na.next_item) next = `<div class="next">➡️ Next step: ${esc(na.next_item.cve_id)} on ${esc(na.next_item.host)}</div>`;
    else if (na.action === "privilege_escalation") next = `<div class="next">⬆️ Got a shell but not root — privilege escalation needed.</div>`;
    else if (na.action === "stop") next = `<div class="next">🏁 ${esc(na.reason)}</div>`;
    appendLog(`<div class="log-item ${cls}"><div class="log-title">${title} — ${item.cve_id}</div>${body}${next}</div>`);
}

/* ========================= graph (vis-network, themed) ========================= */
function initGraph() {
    const host_el = document.getElementById("graph");
    if (!host_el || typeof vis === "undefined") return;
    const hosts = [...new Set(state.ranked.map(it => it.host || "unknown"))];
    const nodes = [{ id: "attacker", label: "Pentivo\n(attacker)", shape: "box",
        color: { background: "#0A0E1A", border: "#00C896" }, font: { color: "#7FEAD0", face: "monospace" }, borderWidth: 2 }];
    const edges = [];
    hosts.forEach(h => {
        nodes.push({ id: "host-" + h, label: h, shape: "box",
            color: { background: "#16223A", border: "#4A5870" }, font: { color: "#E8EFF9", face: "monospace" } });
        edges.push({ from: "attacker", to: "host-" + h, color: { color: "#2a3c5c" } });
    });
    gNodes = new vis.DataSet(nodes);
    gEdges = new vis.DataSet(edges);
    const options = {
        physics: { stabilization: true, barnesHut: { gravitationalConstant: -8000, springLength: 150 } },
        nodes: { borderWidth: 2, shapeProperties: { borderRadius: 6 }, margin: 10 },
        edges: { smooth: true, arrows: "to", width: 1.4 },
        interaction: { hover: true },
    };
    network = new vis.Network(host_el, { nodes: gNodes, edges: gEdges }, options);
    network.on("click", params => { if (params.nodes.length && String(params.nodes[0]).startsWith("host-")) selectHost(params.nodes[0].slice(5)); });
}
function highlightGraphHost(host) {
    if (!gNodes) return;
    gNodes.forEach(n => { if (!String(n.id).startsWith("host-")) return; gNodes.update({ id: n.id, borderWidth: n.id === "host-" + host ? 4 : 2 }); });
}
function updateGraphAfterExploit(item, data) {
    if (!gNodes) return;
    const a = data.analysis || {};
    const hostId = "host-" + item.host;
    const vulnId = "vuln-" + item.host + "-" + item.cve_id;
    if (a.status === "success") {
        const color = a.is_root ? "#F5C542" : "#FF8A3D";
        gNodes.update({ id: hostId, color: { background: "#1B2942", border: color }, borderWidth: 4, label: item.host + (a.is_root ? "\n[ROOT]" : "\n[shell]") });
        if (!gNodes.get(vulnId)) { gNodes.add({ id: vulnId, label: item.cve_id + (item.mitre ? "\n" + item.mitre.id : ""), shape: "dot", size: 14, color: color, font: { color: "#E8EFF9", size: 11 } }); gEdges.add({ from: hostId, to: vulnId, color: { color: color } }); }
    } else if (a.status === "completed_no_session") {
        if (!gNodes.get(vulnId)) { gNodes.add({ id: vulnId, label: item.cve_id + "\n(aux)", shape: "dot", size: 12, color: "#00C896", font: { color: "#E8EFF9", size: 10 } }); gEdges.add({ from: hostId, to: vulnId, color: { color: "#00C896" }, dashes: true }); }
    } else {
        if (!gNodes.get(vulnId)) { gNodes.add({ id: vulnId, label: item.cve_id + "\n✗", shape: "dot", size: 10, color: "#4A5870", font: { color: "#E8EFF9", size: 10 } }); gEdges.add({ from: hostId, to: vulnId, color: { color: "#4A5870" }, dashes: true }); }
    }
    renderRail();
}
function renderRail() {
    const el = document.getElementById("rail-hosts");
    if (!el) return;
    const hosts = [...new Set(state.ranked.map(it => it.host || "unknown"))];
    if (!hosts.length) { el.innerHTML = '<p class="muted" style="padding:0 16px">Run recon to list hosts.</p>'; return; }
    el.innerHTML = hosts.map(h => {
        const node = gNodes && gNodes.get("host-" + h);
        let col = "var(--fail)", st = "untouched";
        if (node && node.label && node.label.includes("[ROOT]")) { col = "var(--root)"; st = "root"; }
        else if (node && node.label && node.label.includes("[shell]")) { col = "var(--shell)"; st = "shell"; }
        return `<div class="rail-item"><span class="dot" style="background:${col}"></span><span class="ip">${esc(h)}</span><span class="st" style="color:${col}">${st}</span></div>`;
    }).join("");
}

/* ========================= reports ========================= */
async function loadSessionsTable() {
    const tb = document.getElementById("sessions-table");
    if (!tb) return;
    tb.innerHTML = '<tr><td colspan="5" class="empty">Loading…</td></tr>';
    try {
        const res = await fetch(`${API_BASE}/sessions`);
        if (!res.ok) { tb.innerHTML = '<tr><td colspan="5" class="empty">Couldn\'t load sessions.</td></tr>'; return; }
        const data = await res.json();
        const sessions = data.sessions || [];
        if (!sessions.length) { tb.innerHTML = '<tr><td colspan="5" class="empty">No sessions yet. Run recon first.</td></tr>'; return; }
        tb.innerHTML = sessions.map(s => `
            <tr>
                <td class="mono">#${esc(s.id)}</td>
                <td class="host">${esc(s.target_range || s.target || "—")}</td>
                <td class="host">${esc((s.created_at || "").toString().slice(0, 16).replace("T", " "))}</td>
                <td><span class="badge ${s.status === "failed" ? "sev-critical" : "ready"}">${esc(s.status || "—")}</span></td>
                <td>
                    <button class="btn btn-ghost btn-sm" onclick="openReport(${s.id},'bi')">AR+EN</button>
                    <button class="btn btn-ghost btn-sm" onclick="openReport(${s.id},'en')">EN</button>
                    <button class="btn btn-ghost btn-sm" onclick="downloadPdf(${s.id})">PDF</button>
                    <button class="btn btn-ghost btn-sm" onclick="window.open('${API_BASE}/sessions/${s.id}/export','_blank')">JSON</button>
                </td>
            </tr>`).join("");
    } catch (e) {
        tb.innerHTML = '<tr><td colspan="5" class="empty">Can\'t reach the backend.</td></tr>';
    }
}
function openReport(sid, lang) { const q = lang === "en" ? "?lang=en" : ""; window.open(`${API_BASE}/sessions/${sid}/report${q}`, "_blank"); }
async function downloadPdf(sid) {
    try {
        const r = await fetch(`${API_BASE}/sessions/${sid}/report.pdf`);
        if (!r.ok) {
            let detail = "PDF export failed on the server.";
            try { detail = (await r.json()).detail || detail; } catch (_) {}
            showError("PDF not available", detail + " You can still open the report and use Print / Save as PDF.");
            return;
        }
        const blob = await r.blob();
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url; a.download = `pentivo_report_${sid}.pdf`;
        document.body.appendChild(a); a.click(); a.remove();
        URL.revokeObjectURL(url);
        showSuccess("PDF downloaded", `Report for session #${sid} saved.`);
    } catch (e) { networkError(e); }
}
function exportSession() { if (!state.sessionId) { showError("No session", "Run recon first."); return; } window.open(`${API_BASE}/sessions/${state.sessionId}/export`, "_blank"); }
function viewReport(lang) { if (!state.sessionId) { showError("No session", "Run recon first to generate a report."); return; } openReport(state.sessionId, lang); }
function runRetest() {
    const oldId = (document.getElementById("retest-old").value || "").trim().replace("#", "");
    const newId = (document.getElementById("retest-new").value || "").trim().replace("#", "");
    if (!oldId || !newId) { showError("Two sessions needed", "Enter the earlier and the later session id."); return; }
    window.open(`${API_BASE}/retest/${oldId}/${newId}`, "_blank");
}

/* ========================= ask pentivo (advisory, grounded) ========================= */
function ask(preset) {
    const f = document.getElementById("ask-field");
    const q = preset || (f ? f.value.trim() : "");
    if (!q) return;
    if (f && !preset) f.value = "";
    const log = document.getElementById("ask-log");
    log.insertAdjacentHTML("beforeend", `<div class="ask-msg me"><div class="ask-ava">▸</div><div class="ask-bubble">${esc(q)}</div></div>`);
    const think = document.createElement("div");
    think.className = "ask-msg ai"; think.innerHTML = `<div class="ask-ava">◆</div><div class="ask-bubble">…</div>`;
    log.appendChild(think); log.scrollTop = log.scrollHeight;
    askBackend(q).then(ans => { think.querySelector(".ask-bubble").innerHTML = ans; log.scrollTop = log.scrollHeight; });
}
async function askBackend(q) {
    try {
        const res = await fetch(`${API_BASE}/ask`, {
            method: "POST", headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ session_id: state.sessionId, question: q }),
        });
        if (!res.ok) throw new Error("http " + res.status);
        const data = await res.json();
        return esc(data.answer || "").replace(/\n/g, "<br>") || "No answer.";
    } catch (e) {
        return "I couldn't reach the Mind just now. Make sure the backend is running and a session is loaded, then ask again.";
    }
}

/* ========================= settings ========================= */
function loadSettings() {
    const api = document.getElementById("set-api"); if (api) api.value = localStorage.getItem("pentivo_api_base") || "http://127.0.0.1:8000";
    const remembered = localStorage.getItem("pentivo_key");
    const rk = document.getElementById("set-remember-key"); if (rk) rk.checked = !!remembered;
    const key = document.getElementById("set-key"); if (key) key.value = remembered || sessionStorage.getItem("pentivo_key") || "";
}
function saveSettings() {
    const api = document.getElementById("set-api").value.trim();
    const key = document.getElementById("set-key").value.trim();
    const remember = document.getElementById("set-remember-key").checked;
    if (api) { localStorage.setItem("pentivo_api_base", api); API_BASE = api; }
    if (key) {
        if (remember) { localStorage.setItem("pentivo_key", key); sessionStorage.removeItem("pentivo_key"); }
        else { sessionStorage.setItem("pentivo_key", key); localStorage.removeItem("pentivo_key"); }
    }
    const s = document.getElementById("set-saved"); s.style.display = "block"; setTimeout(() => { s.style.display = "none"; }, 2000);
    showSuccess("Saved", "Settings updated.");
}
function clearKey() {
    sessionStorage.removeItem("pentivo_key"); localStorage.removeItem("pentivo_key");
    const key = document.getElementById("set-key"); if (key) key.value = "";
    const rk = document.getElementById("set-remember-key"); if (rk) rk.checked = false;
    showToast("info", "Access key cleared", "You'll be asked for it next time you run an action.");
}

async function killSwitch() {
    if (!confirm("Stop all active sessions?")) return;
    setStatus("Stopping all sessions…");
    try {
        const res = await fetch(`${API_BASE}/kill`, { method: "POST", headers: { "X-Pentivo-Key": apiKey() } });
        if (failedResponse(res)) { setStatus("Kill failed."); return; }
        const data = await res.json();
        const n = (data.killed_sessions || []).length;
        setStatus("Stopped " + n + " session(s)."); showSuccess("Kill switch", "Stopped " + n + " active session(s).");
    } catch (e) { networkError(); setStatus("Kill failed."); }
}

async function postExploit(sessionId, host) {
    appendLog(`<div class="log-item running">🔎 Gathering intel on ${host} (session ${sessionId})…</div>`);
    setStatus("Running post-exploitation on " + host + "…");
    try {
        const res = await fetch(`${API_BASE}/postexploit`, {
            method: "POST", headers: { "Content-Type": "application/json", "X-Pentivo-Key": apiKey() },
            body: JSON.stringify({ session_id: sessionId, target: host, scan_session_id: state.sessionId }),
        });
        if (failedResponse(res)) { setStatus("Post-exploit failed."); return; }
        const data = await res.json();
        renderPostExploit(host, data);
        if (data.success) logAttempt("Post-exploit", host, "session " + sessionId, data.is_root ? "Root — intel gathered" : "Intel gathered", data.is_root ? "success" : "info");
        else logAttempt("Post-exploit", host, "session " + sessionId, "Failed", "fail");
        setStatus("Post-exploitation on " + host + " done.");
    } catch (e) { networkError(); setStatus("Post-exploit failed."); }
}
function renderPostExploit(host, data) {
    if (!data.success) { appendLog(`<div class="log-item fail">❌ Post-exploit failed: ${esc(data.error || "unknown")}</div>`); return; }
    const intel = data.intel || {}, hints = data.privesc_hints || [];
    let body = "";
    if (intel.id) body += `<div class="mono">${esc(intel.id)}</div>`;
    if (intel.uname) body += `<div class="mono">${esc(intel.uname)}</div>`;
    if (intel.sudo) body += `<div><b>sudo -l:</b><div class="mono">${esc(intel.sudo)}</div></div>`;
    if (intel.suid) body += `<div><b>SUID files:</b><div class="mono">${esc(intel.suid)}</div></div>`;
    if (intel.passwd) body += `<div><b>/etc/passwd:</b><div class="mono">${esc(intel.passwd)}</div></div>`;
    const hintsHtml = hints.map(h => `<li>${esc(h)}</li>`).join("");
    const cls = data.is_root ? "root" : "shell";
    const lootBtn = data.session_id ? `<div class="post-ex-bar"><button class="exploit-btn sm" onclick="gatherLoot('${data.session_id}','${esc(host)}')">🔑 Dump credentials & loot</button></div>` : "";
    const privescBtn = (data.session_id && !data.is_root) ? `<div class="post-ex-bar"><button class="exploit-btn sm" onclick="suggestPrivesc('${data.session_id}','${esc(host)}')">⬆️ Suggest privilege escalation</button></div>` : "";
    const pivotBtn = data.session_id ? `<div class="post-ex-bar"><button class="exploit-btn sm" onclick="pivotHost('${data.session_id}','${esc(host)}')">🔀 Pivot &amp; scan deeper subnet</button></div>` : "";
    appendLog(`<div class="log-item ${cls}"><div class="log-title">🔎 Post-exploitation — ${esc(host)}${data.is_root ? " [ROOT]" : ""}</div>${body}<div class="privesc-box"><b>⬆️ Privilege-escalation paths:</b><ul>${hintsHtml}</ul></div>${lootBtn}${privescBtn}${pivotBtn}</div>`);
}

async function gatherLoot(sessionId, host) {
    appendLog(`<div class="log-item running">🔑 Dumping credentials & loot on ${esc(host)} (session ${sessionId})…</div>`);
    setStatus("Gathering credentials on " + host + "…");
    try {
        const res = await fetch(`${API_BASE}/loot`, {
            method: "POST", headers: { "Content-Type": "application/json", "X-Pentivo-Key": apiKey() },
            body: JSON.stringify({ session_id: sessionId, target: host, scan_session_id: state.sessionId }),
        });
        if (failedResponse(res)) { setStatus("Loot failed."); return; }
        const data = await res.json();
        renderLoot(host, data);
        logAttempt("Loot", host, "session " + sessionId, data.success ? "Credentials gathered" : "Failed", data.success ? "success" : "fail");
        setStatus("Credential gathering on " + host + " done.");
    } catch (e) { networkError(); setStatus("Loot failed."); }
}

function renderLoot(host, data) {
    if (!data.success) { appendLog(`<div class="log-item fail">❌ Loot failed: ${esc(data.error || "unknown")}</div>`); return; }
    const loot = data.loot || {}, summary = data.credentials_summary || [];
    const summaryHtml = summary.map(s => `<li>${esc(s)}</li>`).join("");
    let detail = "";
    if (loot.shadow) detail += `<div><b>/etc/shadow:</b><div class="mono">${esc(loot.shadow)}</div></div>`;
    if (loot.ssh_keys) detail += `<div><b>SSH private keys:</b><div class="mono">${esc(loot.ssh_keys)}</div></div>`;
    if (loot.cred_grep) detail += `<div><b>Credentials in files:</b><div class="mono">${esc(loot.cred_grep)}</div></div>`;
    const cls = data.has_hashes ? "root" : "shell";
    appendLog(`<div class="log-item ${cls}"><div class="log-title">🔑 Credentials & loot — ${esc(host)}</div><div class="privesc-box"><b>Summary:</b><ul>${summaryHtml}</ul></div>${detail}</div>`);
}

async function suggestPrivesc(sessionId, host) {
    appendLog(`<div class="log-item running">⬆️ Suggesting privilege-escalation exploits for session ${sessionId}…</div>`);
    setStatus("Suggesting privilege escalation on " + host + "…");
    try {
        const res = await fetch(`${API_BASE}/privesc_suggest`, {
            method: "POST", headers: { "Content-Type": "application/json", "X-Pentivo-Key": apiKey() },
            body: JSON.stringify({ session_id: sessionId, target: host }),
        });
        if (failedResponse(res)) { setStatus("Privesc suggestion failed."); return; }
        const data = await res.json();
        renderPrivescSuggestions(host, sessionId, data);
        setStatus("Privesc suggestions ready.");
    } catch (e) { networkError(); setStatus("Privesc suggestion failed."); }
}

function renderPrivescSuggestions(host, sessionId, data) {
    if (!data.success) { appendLog(`<div class="log-item fail">❌ Privesc suggestion failed: ${esc(data.error || "unknown")}</div>`); return; }
    const mods = data.suggested || [];
    if (!mods.length) { appendLog(`<div class="log-item"><div class="log-title">⬆️ No applicable local privesc exploits were suggested.</div></div>`); return; }
    const rows = mods.map(m => `<div class="choice-row"><span class="mono">${esc(m)}</span><button class="exploit-btn sm" onclick="runPrivesc('${sessionId}','${esc(host)}','${esc(m)}')">Run</button></div>`).join("");
    appendLog(`<div class="log-item"><div class="log-title">⬆️ Suggested privilege-escalation exploits — pick one</div>${rows}</div>`);
}

async function runPrivesc(sessionId, host, module) {
    appendLog(`<div class="log-item running">⬆️ Escalating via ${esc(module)}…</div>`);
    setStatus("Running privilege escalation on " + host + "…");
    document.querySelectorAll(".exploit-btn").forEach(b => b.disabled = true);
    try {
        const res = await fetch(`${API_BASE}/privesc_run`, {
            method: "POST", headers: { "Content-Type": "application/json", "X-Pentivo-Key": apiKey() },
            body: JSON.stringify({ session_id: sessionId, module: module, target: host, scan_session_id: state.sessionId }),
        });
        if (failedResponse(res)) { setStatus("Privesc failed."); return; }
        const data = await res.json();
        const ok = data.success, root = data.is_root;
        appendLog(`<div class="log-item ${root ? 'root' : (ok ? 'shell' : 'fail')}"><div class="log-title">${root ? '👑 Escalated to ROOT' : (ok ? '⬆️ New session gained' : '✖ Privesc failed')} — ${esc(module)}</div>${data.error ? `<div class="mono">${esc(data.error)}</div>` : ""}</div>`);
        if (ok && data.session_id) appendLog(`<div class="post-ex-bar"><button class="exploit-btn sm" onclick="postExploit('${data.session_id}', '${esc(host)}')">🔎 Gather intel (new session)</button></div>`);
        logAttempt("Privesc", host, module, root ? "Root" : (ok ? "Session" : "Failed"), ok ? "success" : "fail");
        setStatus("Privilege escalation done.");
    } catch (e) { networkError(); setStatus("Privesc failed."); }
    finally { document.querySelectorAll(".exploit-btn").forEach(b => b.disabled = false); }
}

async function reuseCreds(service, port, uEnc, pEnc) {
    const username = decodeURIComponent(uEnc), password = decodeURIComponent(pEnc);
    const hosts = [...new Set(state.ranked.map(f => f.host).filter(Boolean))];
    if (!hosts.length) { showError("No hosts", "Run a recon first so there are hosts to try."); return; }
    appendLog(`<div class="log-item running">♻️ Trying '${esc(username)}' on ${hosts.length} host(s) over ${esc(service)}…</div>`);
    setStatus("Reusing credentials across hosts…");
    try {
        const res = await fetch(`${API_BASE}/cred_reuse`, {
            method: "POST", headers: { "Content-Type": "application/json", "X-Pentivo-Key": apiKey() },
            body: JSON.stringify({ session_id: state.sessionId, username, password, hosts, service, port }),
        });
        if (failedResponse(res)) { setStatus("Credential reuse failed."); return; }
        const data = await res.json();
        renderReuse(service, data);
        logAttempt("Cred reuse", (data.successful_hosts || []).join(", ") || "—", service, (data.successful_hosts || []).length + " host(s)", (data.successful_hosts || []).length ? "success" : "info");
        setStatus("Credential reuse done.");
    } catch (e) { networkError(); setStatus("Credential reuse failed."); }
}

function renderReuse(service, data) {
    if (!data.success) { appendLog(`<div class="log-item fail">❌ Reuse failed: ${esc(data.error || "unknown")}</div>`); return; }
    const hits = data.successful_hosts || [];
    const pth = data.is_hash ? " (Pass-the-Hash)" : "";
    if (!hits.length) { appendLog(`<div class="log-item"><div class="log-title">♻️ Credentials didn't work on other hosts${pth} — ${esc(service)}</div></div>`); return; }
    const rows = hits.map(h => `<li class="mono">${esc(h)}</li>`).join("");
    appendLog(`<div class="log-item root"><div class="log-title">♻️ Credential reuse${pth} — works on ${hits.length} host(s) over ${esc(service)}</div><ul>${rows}</ul></div>`);
}

async function pivotHost(sessionId, host) {
    const subnet = prompt("Subnet to scan through this host (CIDR), e.g. 10.0.0.0/24");
    if (!subnet) return;
    appendLog(`<div class="log-item running">🔀 Pivoting through ${esc(host)} into ${esc(subnet)}…</div>`);
    setStatus("Pivoting through " + host + "…");
    try {
        const res = await fetch(`${API_BASE}/pivot`, {
            method: "POST", headers: { "Content-Type": "application/json", "X-Pentivo-Key": apiKey() },
            body: JSON.stringify({ session_id: sessionId, subnet: subnet, scan_session_id: state.sessionId }),
        });
        if (failedResponse(res)) { setStatus("Pivot failed."); return; }
        const data = await res.json();
        renderPivot(host, data);
        logAttempt("Pivot", host, subnet, (data.hosts_found || 0) + " host(s)", (data.hosts_found || 0) ? "success" : "info");
        setStatus("Pivot scan done.");
    } catch (e) { networkError(); setStatus("Pivot failed."); }
}

function renderPivot(host, data) {
    if (!data.success) { appendLog(`<div class="log-item fail">❌ Pivot failed: ${esc(data.error || "unknown")}</div>`); return; }
    const disc = data.discovered || {};
    const keys = Object.keys(disc);
    if (!keys.length) { appendLog(`<div class="log-item"><div class="log-title">🔀 Pivot into ${esc(data.subnet)} — no new hosts found</div></div>`); return; }
    const rows = keys.map(h => `<li class="mono">${esc(h)} — ports ${esc(disc[h].join(", "))}</li>`).join("");
    appendLog(`<div class="log-item root"><div class="log-title">🔀 Pivot into ${esc(data.subnet)} — ${keys.length} new host(s) via ${esc(host)}</div><ul>${rows}</ul></div>`);
}

async function kerberoastAD(host) {
    const domain = prompt("AD domain (e.g. CORP.LOCAL)"); if (!domain) return;
    const username = prompt("Domain username (any valid account)"); if (!username) return;
    const password = prompt("Password for " + username) || "";
    appendLog(`<div class="log-item running">🎯 Kerberoasting ${esc(host)} (${esc(domain)}) as ${esc(username)}…</div>`);
    setStatus("Kerberoasting " + host + "…");
    try {
        const res = await fetch(`${API_BASE}/kerberoast`, {
            method: "POST", headers: { "Content-Type": "application/json", "X-Pentivo-Key": apiKey() },
            body: JSON.stringify({ session_id: state.sessionId, dc_ip: host, domain, username, password }),
        });
        if (failedResponse(res)) { setStatus("Kerberoast failed."); return; }
        const data = await res.json();
        renderKerberoast(host, data);
        logAttempt("Kerberoast", host, domain, (data.hashes_found || 0) + " hash(es)", (data.hashes_found || 0) ? "success" : "info");
        setStatus("Kerberoast done.");
    } catch (e) { networkError(); setStatus("Kerberoast failed."); }
}

function renderKerberoast(host, data) {
    if (!data.success) { appendLog(`<div class="log-item fail">❌ Kerberoast failed: ${esc(data.error || "unknown")}</div>`); return; }
    const n = data.hashes_found || 0;
    if (!n) { appendLog(`<div class="log-item"><div class="log-title">🎯 Kerberoast — no SPN hashes returned (check the creds/domain, or the account has no SPNs)</div></div>`); return; }
    const rows = (data.hashes || []).map(h => `<li class="mono" style="word-break:break-all">${esc(String(h).slice(0, 120))}…</li>`).join("");
    appendLog(`<div class="log-item root"><div class="log-title">🎯 Kerberoast — ${n} crackable hash(es) from ${esc(data.domain)}</div><div class="muted">${esc(data.note || "")}</div><ul>${rows}</ul></div>`);
}

/* ========================= AI engine (live switch + real label) ========================= */
async function loadEngine() {
    try {
        const r = await fetch(`${API_BASE}/engine`);
        if (!r.ok) return;
        const d = await r.json();
        const label = document.getElementById("engine-label");
        if (label) label.textContent = "Mind · " + (d.label || d.model || d.mode || "—");
        const sel = document.getElementById("engine-select");
        if (sel && d.mode) sel.value = d.mode;
    } catch (e) { /* backend not up yet — leave the placeholder */ }
}
async function switchEngine(mode) {
    try {
        const r = await fetch(`${API_BASE}/engine`, {
            method: "POST",
            headers: { "Content-Type": "application/json", "X-Pentivo-Key": apiKey() },
            body: JSON.stringify({ mode }),
        });
        if (failedResponse(r)) return;
        const d = await r.json();
        if (d.ok) { showSuccess("Engine switched", d.label); loadEngine(); }
        else { showError("Couldn't switch engine", d.error || "error"); loadEngine(); }
    } catch (e) { networkError(); }
}

/* ========================= scheduled scans ========================= */
async function loadSchedules() {
    try {
        const r = await fetch(`${API_BASE}/schedules`);
        if (!r.ok) return;
        const d = await r.json();
        const el = document.getElementById("sched-list");
        if (!el) return;
        const items = d.schedules || [];
        el.innerHTML = items.length ? items.map(s =>
            `<div class="choice-row"><span class="mono">${esc(s.target)} · every ${s.interval_hours}h${s.last_run ? "" : " · pending"}</span><button class="btn btn-ghost btn-sm" onclick="removeSchedule(${s.id})">Remove</button></div>`
        ).join("") : `<p class="muted">No scheduled scans.</p>`;
    } catch (e) { /* backend not up yet */ }
}
async function addSchedule() {
    const target = (document.getElementById("sched-target").value || "").trim();
    const interval = parseFloat(document.getElementById("sched-interval").value) || 24;
    if (!target) { showError("No target", "Enter a target CIDR to schedule."); return; }
    try {
        const r = await fetch(`${API_BASE}/schedule`, {
            method: "POST", headers: { "Content-Type": "application/json", "X-Pentivo-Key": apiKey() },
            body: JSON.stringify({ target, interval_hours: interval }),
        });
        if (failedResponse(r)) return;
        document.getElementById("sched-target").value = "";
        showSuccess("Scheduled", target + " every " + interval + "h");
        loadSchedules();
    } catch (e) { networkError(); }
}
async function removeSchedule(id) {
    try {
        const r = await fetch(`${API_BASE}/schedule/${id}`, { method: "DELETE", headers: { "X-Pentivo-Key": apiKey() } });
        if (failedResponse(r)) return;
        loadSchedules();
    } catch (e) { networkError(); }
}

/* ========================= boot ========================= */
renderSummary();
renderRail();
loadEngine();
loadSchedules();
window.addEventListener("resize", () => { if (document.getElementById("view-attack").classList.contains("active") && network) network.redraw(); });
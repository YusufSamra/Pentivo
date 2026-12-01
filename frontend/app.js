const API_BASE = "http://127.0.0.1:8000";

let state = { sessionId: null, ranked: [], selectedHost: null, readonly: false };
let network = null, gNodes = null, gEdges = null;

function setStatus(msg) { document.getElementById("status").textContent = msg; }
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

// ---------- Recon (Phase A) ----------
async function runRecon() {
    const target = document.getElementById("target-input").value.trim();
    if (!target) { setStatus("اكتب IP الهدف الأول."); return; }
    setStatus("بشغّل recon على " + target + "... ممكن ياخد كذا دقيقة (الـ AI بيقيّم كل ثغرة).");
    try {
        const res = await fetch(`${API_BASE}/recon`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ target_range: target }),
        });
        if (!res.ok) throw new Error("HTTP " + res.status);
        const data = await res.json();
        if (data.status === "failed") { setStatus("فشل الـ recon: " + (data.error || "unknown")); return; }
        state.sessionId = data.session_id;
        state.ranked = data.ranked || [];
        state.readonly = false;
        state.selectedHost = null;
        document.getElementById("session-label").textContent =
            "Session #" + data.session_id + " · " + state.ranked.length + " findings · recon فقط (مفيش تنفيذ)";
        buildTree();
        initGraph();
        clearDecision();
        setStatus("الـ recon خلص: " + state.ranked.length + " ثغرة مرتبة. اختار جهاز من الشجرة.");
    } catch (e) {
        setStatus("خطأ في الـ recon: " + e.message + " (الـ backend شغّال؟)");
    }
}

// ---------- Load latest (read-only) ----------
async function loadLatestSession() {
    setStatus("بجيب آخر session...");
    try {
        const res = await fetch(`${API_BASE}/sessions`);
        const data = await res.json();
        const sessions = data.sessions || [];
        if (!sessions.length) { setStatus("مفيش sessions. شغّل recon الأول."); return; }
        const sid = sessions[0].id;
        const fres = await fetch(`${API_BASE}/sessions/${sid}/findings`);
        const fdata = await fres.json();
        const findings = (fdata.findings || []).map(f => ({ ...f, ready_to_execute: !!f.ready_to_execute, exploit_info: null }));
        state.sessionId = sid; state.ranked = findings; state.readonly = true; state.selectedHost = null;
        document.getElementById("session-label").textContent =
            "Session #" + sid + " · " + findings.length + " findings · (قراءة فقط)";
        buildTree(); initGraph(); clearDecision();
        setStatus("اتحمّل " + findings.length + " finding (قراءة فقط — شغّل recon جديد عشان تنفّذ).");
    } catch (e) {
        setStatus("خطأ: " + e.message + " (الـ backend شغّال؟)");
    }
}

// ---------- Tree ----------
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
    if (!hostKeys.length) { pane.innerHTML = '<p class="muted">مفيش نتائج.</p>'; return; }
    let html = "";
    hostKeys.forEach(h => {
        const svcs = hosts[h];
        let vulnCount = 0;
        Object.values(svcs).forEach(s => vulnCount += s.vulns.length);
        html += `<div class="host-node" id="tree-host-${cssId(h)}" onclick="selectHost('${h}')">
            <span class="host-ip">🖥️ ${h}</span><span class="muted"> · ${vulnCount} ثغرة</span></div>`;
        Object.values(svcs).forEach(s => {
            html += `<div class="service-line">${s.port}/${s.protocol} · ${esc(s.service)} ${esc(s.product)} ${esc(s.version)}</div>`;
            s.vulns.sort((a, b) => (b.priority_score || 0) - (a.priority_score || 0));
            s.vulns.forEach(v => {
                const ready = v.ready_to_execute ? '<span class="badge ready">● Ready</span>' : '<span class="badge notready">—</span>';
                html += `<div class="vuln-line">
                    <span class="cve">${v.cve_id || ""}</span>
                    <span class="badge ${sevClass(v.ai_severity || v.severity)}">${v.ai_severity || v.severity || "?"}</span>
                    <span class="badge ease">${v.exploitability_estimate || "?"}</span>
                    ${ready}
                    <span class="prio">${v.priority_score != null ? v.priority_score : "?"}</span></div>`;
            });
        });
    });
    pane.innerHTML = html;
}

// ---------- Decision pane (Phase B) ----------
function clearDecision() {
    document.getElementById("decision").innerHTML = '<p class="muted">اختار جهاز من الشجرة عشان تشوف توصية الـ AI وتبدأ.</p>';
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
    if (!vulns.length) { pane.innerHTML = '<p class="muted">مفيش ثغرات للجهاز ده.</p>'; return; }
    const reco = vulns.find(v => v.ready_to_execute && v.exploit_info);
    let html = `<div class="sel-host">القرار — ${host}</div>`;
    if (reco) {
        html += `<div class="reco">
            <div class="reco-label">🧠 الـ AI بيرشّح تبدأ بـ</div>
            <div class="reco-cve">${reco.cve_id} · ${esc(reco.product)}</div>
            <div class="reco-mod">${esc(reco.exploit_info.module)}</div>
            <div class="reco-reason">${esc(reco.reasoning)}</div>
            <button class="exploit-btn" onclick="exploitVuln(${reco._idx})">⚡ Exploit دي</button></div>`;
    } else if (state.readonly) {
        html += `<p class="muted">الـ session ده قراءة فقط. شغّل <b>Run Recon</b> من جديد عشان تنفّذ.</p>`;
    } else {
        html += `<p class="muted">مفيش ثغرة قابلة للتنفيذ (مفيش module مربوط) للجهاز ده.</p>`;
    }
    html += `<div class="choices-label">كل ثغرات الجهاز (اختار بنفسك):</div>`;
    vulns.forEach(v => {
        const canExploit = v.ready_to_execute && v.exploit_info && !state.readonly;
        const btn = canExploit ? `<button class="exploit-btn sm" onclick="exploitVuln(${v._idx})">Exploit</button>` : `<span class="badge notready">مش قابلة</span>`;
        html += `<div class="choice-row">
            <div><span class="cve">${v.cve_id || ""}</span>
            <span class="badge ${sevClass(v.ai_severity || v.severity)}">${v.ai_severity || v.severity || "?"}</span>
            <span class="prio">P:${v.priority_score != null ? v.priority_score : "?"}</span></div>
            ${btn}</div>`;
    });
    html += `<div id="result-log"></div>`;
    pane.innerHTML = html;
}

// ---------- Exploit ----------
async function exploitVuln(idx) {
    const item = state.ranked[idx];
    if (!item) return;
    if (!item.exploit_info) { setStatus("الثغرة دي ملهاش module."); return; }
    document.querySelectorAll(".exploit-btn").forEach(b => b.disabled = true);
    appendLog(`<div class="log-item running">⏳ بنفّذ ${item.cve_id} على ${item.host}...</div>`);
    setStatus("بنفّذ " + item.cve_id + " على " + item.host + "...");
    try {
        const res = await fetch(`${API_BASE}/exploit`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                session_id: state.sessionId, target: item.host, exploit_info: item.exploit_info,
                cve_id: item.cve_id, ranked: state.ranked, current_index: idx,
            }),
        });
        if (!res.ok) throw new Error("HTTP " + res.status);
        const data = await res.json();
        renderResult(item, data);
        updateGraphAfterExploit(item, data);
        setStatus("خلص تنفيذ " + item.cve_id + ".");
    } catch (e) {
        appendLog(`<div class="log-item fail">❌ خطأ: ${e.message}</div>`);
        setStatus("خطأ في التنفيذ: " + e.message);
    } finally {
        document.querySelectorAll(".exploit-btn").forEach(b => b.disabled = false);
    }
}

function appendLog(html) { const log = document.getElementById("result-log"); if (log) log.insertAdjacentHTML("beforeend", html); }

function renderResult(item, data) {
    const a = data.analysis || {}, na = data.next_action || {};
    let cls = "fail", title = "❌ " + (a.status || "failed");
    if (a.status === "success") { cls = a.is_root ? "root" : "shell"; title = a.is_root ? "✅ ROOT!" : "✅ Shell (مش root)"; }
    else if (a.status === "completed_no_session") { cls = "aux"; title = "✔ اتنفّذ (auxiliary — مفيش session)"; }
    let body = "";
    if (a.current_user) body += `<div>User: <b>${esc(a.current_user)}</b></div>`;
    if (a.hostname) body += `<div>Host: ${esc(a.hostname)}</div>`;
    if (a.os_info) body += `<div class="mono">${esc(a.os_info)}</div>`;
    if (a.reason) body += `<div class="muted">${esc(a.reason)}</div>`;
    let next = "";
    if (na.action === "execute_next" && na.next_item) next = `<div class="next">➡️ الخطوة الجاية: ${esc(na.next_item.cve_id)} على ${esc(na.next_item.host)}</div>`;
    else if (na.action === "privilege_escalation") next = `<div class="next">⬆️ وصلت shell بس مش root — محتاج privilege escalation.</div>`;
    else if (na.action === "stop") next = `<div class="next">🏁 ${esc(na.reason)}</div>`;
    appendLog(`<div class="log-item ${cls}"><div class="log-title">${title} — ${item.cve_id}</div>${body}${next}</div>`);
}

// ---------- Live attack graph ----------
function initGraph() {
    const hosts = [...new Set(state.ranked.map(it => it.host || "unknown"))];
    const nodes = [{ id: "attacker", label: "Pentivo\n(Attacker)", color: "#00C896", shape: "box", font: { color: "#052e24" } }];
    const edges = [];
    hosts.forEach(h => {
        nodes.push({ id: "host-" + h, label: h, color: { background: "#1F2937", border: "#374151" }, font: { color: "#fff" }, shape: "box" });
        edges.push({ from: "attacker", to: "host-" + h, color: "#374151" });
    });
    gNodes = new vis.DataSet(nodes);
    gEdges = new vis.DataSet(edges);
    const options = {
        physics: { stabilization: true, barnesHut: { gravitationalConstant: -8000, springLength: 140 } },
        nodes: { borderWidth: 2 }, edges: { smooth: true, arrows: "to" }, interaction: { hover: true },
    };
    network = new vis.Network(document.getElementById("graph"), { nodes: gNodes, edges: gEdges }, options);
    network.on("click", params => {
        if (params.nodes.length && params.nodes[0].startsWith("host-")) selectHost(params.nodes[0].slice(5));
    });
}

function highlightGraphHost(host) {
    if (!gNodes) return;
    gNodes.forEach(n => {
        if (!n.id.startsWith("host-")) return;
        gNodes.update({ id: n.id, borderWidth: n.id === "host-" + host ? 4 : 2 });
    });
}

function updateGraphAfterExploit(item, data) {
    if (!gNodes) return;
    const a = data.analysis || {};
    const hostId = "host-" + item.host;
    const vulnId = "vuln-" + item.host + "-" + item.cve_id;
    if (a.status === "success") {
        const color = a.is_root ? "#FCBF49" : "#F77F00";
        gNodes.update({ id: hostId, color: { background: "#3b1f1f", border: color }, borderWidth: 4, label: item.host + (a.is_root ? "\n[ROOT]" : "\n[shell]") });
        if (!gNodes.get(vulnId)) {
            gNodes.add({ id: vulnId, label: item.cve_id, shape: "dot", size: 16, color: color, font: { color: "#fff", size: 11 } });
            gEdges.add({ from: hostId, to: vulnId, color: color });
        }
    } else if (a.status === "completed_no_session") {
        if (!gNodes.get(vulnId)) {
            gNodes.add({ id: vulnId, label: item.cve_id + "\n(aux)", shape: "dot", size: 12, color: "#2A9D8F", font: { color: "#fff", size: 10 } });
            gEdges.add({ from: hostId, to: vulnId, color: "#2A9D8F", dashes: true });
        }
    } else {
        if (!gNodes.get(vulnId)) {
            gNodes.add({ id: vulnId, label: item.cve_id + "\n✗", shape: "dot", size: 10, color: "#6b7280", font: { color: "#fff", size: 10 } });
            gEdges.add({ from: hostId, to: vulnId, color: "#6b7280", dashes: true });
        }
    }
}
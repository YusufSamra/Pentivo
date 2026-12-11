const API_BASE = "http://127.0.0.1:8000";

let state = { sessionId: null, ranked: [], selectedHost: null, readonly: false };
const BRUTE_SERVICES = ["ssh", "ftp", "mysql", "postgresql", "postgres", "telnet", "smb", "microsoft-ds"];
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

async function runRecon() {
    const target = document.getElementById("target-input").value.trim();
    if (!target) { setStatus("Enter a target IP first."); return; }
    setStatus("Running recon on " + target + "... this can take a few minutes (the AI assesses each vulnerability).");
    try {
        const res = await fetch(`${API_BASE}/recon`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ target_range: target }),
        });
        if (!res.ok) throw new Error("HTTP " + res.status);
        const data = await res.json();
        if (data.status === "failed") { setStatus("Recon failed: " + (data.error || "unknown")); return; }
        state.sessionId = data.session_id;
        state.ranked = data.ranked || [];
        state.readonly = false;
        state.selectedHost = null;
        document.getElementById("session-label").textContent =
            "Session #" + data.session_id + " · " + state.ranked.length + " findings · recon only (no execution)";
        buildTree(); renderSummary();
        initGraph();
        clearDecision();
        setStatus("Recon complete: " + state.ranked.length + " findings ranked. Select a host from the tree.");
    } catch (e) {
        setStatus("Recon error: " + e.message + " (is the backend running?)");
    }
}

async function loadLatestSession() {
    setStatus("Loading latest session...");
    try {
        const res = await fetch(`${API_BASE}/sessions`);
        const data = await res.json();
        const sessions = data.sessions || [];
        if (!sessions.length) { setStatus("No sessions yet. Run recon first."); return; }
        const sid = sessions[0].id;
        const fres = await fetch(`${API_BASE}/sessions/${sid}/findings`);
        const fdata = await fres.json();
        const findings = (fdata.findings || []).map(f => ({ ...f, ready_to_execute: !!f.ready_to_execute, exploit_info: null }));
        state.sessionId = sid; state.ranked = findings; state.readonly = true; state.selectedHost = null;
        document.getElementById("session-label").textContent =
            "Session #" + sid + " · " + findings.length + " findings · (read-only)";
        buildTree(); renderSummary(); initGraph(); clearDecision();
        setStatus("Loaded " + findings.length + " findings (read-only — run a new recon to exploit).");
    } catch (e) {
        setStatus("Error: " + e.message + " (is the backend running?)");
    }
}

function renderSummary() {
    const el = document.getElementById("summary");
    if (!el) return;
    const r = state.ranked;
    if (!r.length) { el.innerHTML = ""; return; }
    const hosts = new Set(r.map(x => x.host || "unknown")).size;
    const ready = r.filter(x => x.ready_to_execute).length;
    const critical = r.filter(x => (x.ai_severity || x.severity || "").toLowerCase() === "critical").length;
    el.innerHTML = `
        <div class="metric"><div class="m-num">${hosts}</div><div class="m-lbl">Hosts</div></div>
        <div class="metric"><div class="m-num">${r.length}</div><div class="m-lbl">Findings</div></div>
        <div class="metric"><div class="m-num" style="color:#E63946">${critical}</div><div class="m-lbl">Critical</div></div>
        <div class="metric"><div class="m-num" style="color:#00C896">${ready}</div><div class="m-lbl">Ready</div></div>`;
}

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
    if (!hostKeys.length) { pane.innerHTML = '<p class="muted">No results.</p>'; return; }
    let html = "";
    hostKeys.forEach(h => {
        const svcs = hosts[h];
        let vulnCount = 0;
        Object.values(svcs).forEach(s => vulnCount += s.vulns.length);
        html += `<div class="host-node" id="tree-host-${cssId(h)}" onclick="selectHost('${h}')">
            <span class="host-ip">🖥️ ${h}</span><span class="muted"> · ${vulnCount} vulns</span></div>`;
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
    document.getElementById("decision").innerHTML = '<p class="muted">Select a host from the tree to see the AI\'s recommendation and begin.</p>';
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

    let html = `<div class="sel-host">Decision — ${host}</div>`;
    html += `<div id="reco-box" class="reco"><div class="reco-label">🧠 AI is choosing the best vulnerability...</div></div>`;

    html += `<div class="choices-label">All vulnerabilities on this host (pick yourself):</div>`;
    vulns.forEach(v => {
        const canExploit = v.ready_to_execute && v.exploit_info && !state.readonly;
        const btn = canExploit ? `<button class="exploit-btn sm" onclick="exploitVuln(${v._idx})">Exploit</button>` : `<span class="badge notready">no module</span>`;
        html += `<div class="choice-row">
            <div><span class="cve">${v.cve_id || ""}</span>
            <span class="badge ${sevClass(v.ai_severity || v.severity)}">${v.ai_severity || v.severity || "?"}</span>
            <span class="prio">P:${v.priority_score != null ? v.priority_score : "?"}</span></div>
            ${btn}</div>`;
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
        html += `<div class="choices-label">Credential attacks (brute force):</div>`;
        bruteSvcs.forEach(s => {
            html += `<div class="choice-row">
                <div><span class="cve">${esc(s.service)}</span> <span class="muted">:${s.port}</span></div>
                <button class="exploit-btn sm" style="background:#8854d0" onclick="bruteForce('${esc(s.service)}', ${s.port}, '${host}')">Brute force</button>
            </div>`;
        });
    }

    html += `<div id="result-log"></div>`;
    pane.innerHTML = html;

    if (ready.length && !state.readonly) {
        getAIRecommendation(host, ready);
    } else {
        document.getElementById("reco-box").innerHTML =
            state.readonly
              ? '<span class="muted">Read-only — run a new recon to exploit.</span>'
              : '<span class="muted">No exploitable vulnerability for this host.</span>';
    }
}

async function getAIRecommendation(host, candidates) {
    const box = document.getElementById("reco-box");
    let chosen = candidates[0];
    let reason = "Highest priority";
    try {
        const res = await fetch(`${API_BASE}/recommend`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ candidates: candidates }),
        });
        const data = await res.json();
        const match = candidates.find(c => c.cve_id === data.chosen_cve);
        if (match) { chosen = match; reason = data.reason || reason; }
    } catch (e) {
    }
    box.innerHTML = `
        <div class="reco-label">🧠 AI chose to start with</div>
        <div class="reco-cve">${chosen.cve_id} · ${esc(chosen.product)}</div>
        <div class="reco-mod">${esc(chosen.exploit_info.module)}</div>
        <div class="reco-reason">${esc(reason)}</div>
        ${chosen.confidence != null ? '<div class="reco-reason">AI confidence: ' + Math.round(chosen.confidence * 100) + '%</div>' : ''}
        <button class="exploit-btn" onclick="exploitVuln(${chosen._idx})">⚡ Exploit this</button>`;
}

async function exploitVuln(idx) {
    const item = state.ranked[idx];
    if (!item) return;
    if (!item.exploit_info) { setStatus("This vulnerability has no module."); return; }
    document.querySelectorAll(".exploit-btn").forEach(b => b.disabled = true);
    appendLog(`<div class="log-item running">⏳ Exploiting ${item.cve_id} on ${item.host}...</div>`);
    setStatus("Exploiting " + item.cve_id + " on " + item.host + "...");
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
                const er = data.execution_result || {};
        if (er.session_created && er.session_id != null) {
            appendLog(`<div class="post-ex-bar">
                <button class="exploit-btn sm" onclick="postExploit('${er.session_id}', '${item.host}')">🔎 Gather intel (post-exploit)</button>
            </div>`);
        }
        setStatus("Finished exploiting " + item.cve_id + ".");
    } catch (e) {
        appendLog(`<div class="log-item fail">❌ Error: ${e.message}</div>`);
        setStatus("Execution error: " + e.message);
    } finally {
        document.querySelectorAll(".exploit-btn").forEach(b => b.disabled = false);
    }
}

async function bruteForce(service, port, host) {
    appendLog(`<div class="log-item running">⏳ Brute forcing ${esc(service)} on ${host}:${port}...</div>`);
    setStatus("Brute forcing " + service + " on " + host + "...");
    document.querySelectorAll(".exploit-btn").forEach(b => b.disabled = true);
    try {
        const res = await fetch(`${API_BASE}/bruteforce`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ target: host, service: service, port: port }),
        });
        if (!res.ok) throw new Error("HTTP " + res.status);
        const data = await res.json();
        if (data.success && (data.credentials || []).length) {
            const creds = data.credentials.map(c => esc(c)).join(", ");
            appendLog(`<div class="log-item root"><div class="log-title">🔑 Credentials found — ${esc(service)}</div><div class="mono">${creds}</div></div>`);
            setStatus("Found credentials on " + service + ".");
        } else {
            appendLog(`<div class="log-item fail"><div class="log-title">🔒 No credentials found — ${esc(service)}</div></div>`);
            setStatus("No credentials found on " + service + ".");
        }
    } catch (e) {
        appendLog(`<div class="log-item fail">❌ Error: ${e.message}</div>`);
        setStatus("Brute force error: " + e.message);
    } finally {
        document.querySelectorAll(".exploit-btn").forEach(b => b.disabled = false);
    }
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
            gNodes.add({ id: vulnId, label: item.cve_id + (item.mitre ? "\n" + item.mitre.id : ""), shape: "dot", size: 16, color: color, font: { color: "#fff", size: 11 } });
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

function exportSession() {
    if (!state.sessionId) { setStatus("No session — run recon first."); return; }
    window.open(`${API_BASE}/sessions/${state.sessionId}/export`, "_blank");
}

async function killSwitch() {
    if (!confirm("Stop all active sessions?")) return;
    setStatus("Stopping all sessions...");
    try {
        const res = await fetch(`${API_BASE}/kill`, { method: "POST" });
        const data = await res.json();
        setStatus("Stopped " + (data.killed_sessions || []).length + " session(s).");
    } catch (e) {
        setStatus("Kill error: " + e.message);
    }
}


async function postExploit(sessionId, host) {
    appendLog(`<div class="log-item running">🔎 Gathering intel on ${host} (session ${sessionId})...</div>`);
    setStatus("Running post-exploitation on " + host + "...");
    try {
        const res = await fetch(`${API_BASE}/postexploit`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ session_id: sessionId, target: host }),
        });
        if (!res.ok) throw new Error("HTTP " + res.status);
        const data = await res.json();
        renderPostExploit(host, data);
        setStatus("Post-exploitation on " + host + " done.");
    } catch (e) {
        appendLog(`<div class="log-item fail">❌ Post-exploit error: ${e.message}</div>`);
        setStatus("Post-exploit error: " + e.message);
    }
}

function renderPostExploit(host, data) {
    if (!data.success) {
        appendLog(`<div class="log-item fail">❌ Post-exploit failed: ${esc(data.error || "unknown")}</div>`);
        return;
    }
    const intel = data.intel || {};
    const hints = data.privesc_hints || [];
    let body = "";
    if (intel.id) body += `<div class="mono">${esc(intel.id)}</div>`;
    if (intel.uname) body += `<div class="mono">${esc(intel.uname)}</div>`;
    if (intel.sudo) body += `<div><b>sudo -l:</b><div class="mono">${esc(intel.sudo)}</div></div>`;
    if (intel.suid) body += `<div><b>SUID files:</b><div class="mono">${esc(intel.suid)}</div></div>`;
    if (intel.passwd) body += `<div><b>/etc/passwd:</b><div class="mono">${esc(intel.passwd)}</div></div>`;
    const hintsHtml = hints.map(h => `<li>${esc(h)}</li>`).join("");
    const cls = data.is_root ? "root" : "shell";
    appendLog(`<div class="log-item ${cls}">
        <div class="log-title">🔎 Post-exploitation — ${esc(host)}${data.is_root ? " [ROOT]" : ""}</div>
        ${body}
        <div class="privesc-box"><b>⬆️ Privilege-escalation paths:</b><ul>${hintsHtml}</ul></div>
    </div>`);
}
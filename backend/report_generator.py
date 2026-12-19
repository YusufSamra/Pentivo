from datetime import datetime, timezone
import html


def _e(v):
    return html.escape(str(v)) if v is not None else ""

from backend.database import (
    get_all_sessions, get_session_findings, get_session_executions
)

REMEDIATION_MAP = {
    "CVE-2011-2523": "Remove the backdoored vsftpd 2.3.4 and install a clean build (2.3.5+) from a trusted source; limit FTP exposure to trusted hosts.",
    "CVE-2015-3306": "Upgrade ProFTPD to 1.3.5a+ and disable mod_copy if it is not needed; restrict FTP access to trusted networks.",
    "CVE-2020-1938": "Upgrade Tomcat and set a secret on the AJP connector (secretRequired), or disable the AJP connector (port 8009) if it is unused.",
    "CVE-2007-2447": "Upgrade Samba to a patched release; the username map script option allows command injection and should not be used.",
    "CVE-2010-2075": "Reinstall UnrealIRCd from a verified, untampered source; the distributed archive contained a backdoor.",
    "CVE-2004-2687": "Disable distccd or restrict it to trusted hosts only; it allows unauthenticated command execution by design.",
    "CVE-2011-3556": "Restrict RMI registry access and run the JVM with a security manager; do not expose RMI to untrusted networks.",
    "CVE-2017-0144": "Apply Microsoft patch MS17-010, disable SMBv1, and restrict SMB (445) to trusted hosts.",
}

IMPACT_MAP = {
    "CRITICAL": "An attacker could fully compromise this host — typically remote code execution and complete control of the system and its data.",
    "HIGH": "An attacker could gain significant unauthorized access to the host or the data it holds.",
    "MEDIUM": "An attacker could obtain limited access or information that aids a broader attack.",
    "LOW": "Limited direct risk; may assist an attacker when combined with other weaknesses.",
}

# Informational mapping of finding types to local regulatory control domains.
# (framework, control, relevance EN, relevance AR)
COMPLIANCE_MAP = [
    ("NCA ECC (KSA)", "2-10 Vulnerability Management",
     "Unpatched services identified here fall under this control; remediate and reassess.",
     "الثغرات غير المصحّحة هنا تندرج تحت هذا الضابط؛ يجب معالجتها وإعادة التقييم."),
    ("NCA ECC (KSA)", "2-11 Penetration Testing",
     "This engagement supports the mandatory penetration-testing requirement.",
     "هذا الاختبار يدعم متطلب اختبار الاختراق الإلزامي."),
    ("EG-FinCSF (Egypt / CBE)", "CTO-9 Vulnerability and Patch Management",
     "Findings map to vulnerability and patch management obligations.",
     "النتائج ترتبط بالتزامات إدارة الثغرات والتصحيحات."),
    ("EG-FinCSF (Egypt / CBE)", "OVM-3 Cybersecurity Testing",
     "This engagement contributes to the cybersecurity-testing requirement.",
     "هذا الاختبار يساهم في متطلب اختبارات الأمن السيبراني."),
]


def _remediation(cve_id):
    return REMEDIATION_MAP.get(
        cve_id,
        "Apply the latest vendor patch for this component and restrict network exposure to trusted hosts."
    )


# Ready-to-run fix artifacts. Pentivo PREPARES these; a human reviews and runs them.
# Pentivo never applies them to the target itself (stays within the pentest scope).
REMEDIATION_SCRIPT_MAP = {
    "CVE-2011-2523": {
        "shell": "# vsftpd 2.3.4 shipped backdoored — reinstall a clean build from a trusted repo\nsudo apt-get purge -y vsftpd\nsudo apt-get update && sudo apt-get install -y vsftpd\nsudo systemctl restart vsftpd",
        "ansible": "- name: Remediate CVE-2011-2523 (vsftpd backdoor)\n  hosts: target\n  become: true\n  tasks:\n    - name: Reinstall clean vsftpd\n      ansible.builtin.apt: { name: vsftpd, state: latest, update_cache: true }\n    - name: Restart vsftpd\n      ansible.builtin.service: { name: vsftpd, state: restarted }",
    },
    "CVE-2007-2447": {
        "shell": "# Samba username-map-script injection — upgrade and remove the unsafe option\nsudo apt-get update && sudo apt-get install --only-upgrade -y samba\nsudo sed -i '/username map script/d' /etc/samba/smb.conf\nsudo systemctl restart smbd",
        "ansible": "- name: Remediate CVE-2007-2447 (Samba usermap)\n  hosts: target\n  become: true\n  tasks:\n    - name: Upgrade samba\n      ansible.builtin.apt: { name: samba, state: latest, update_cache: true }\n    - name: Remove unsafe username map script\n      ansible.builtin.lineinfile: { path: /etc/samba/smb.conf, regexp: 'username map script', state: absent }\n    - name: Restart smbd\n      ansible.builtin.service: { name: smbd, state: restarted }",
    },
    "CVE-2010-2075": {
        "shell": "# UnrealIRCd backdoored tarball — reinstall from a verified source and verify checksums\n# Remove the current build, download UnrealIRCd from the official site, verify the GPG signature, then reinstall.",
        "ansible": "- name: Remediate CVE-2010-2075 (UnrealIRCd backdoor)\n  hosts: target\n  tasks:\n    - name: Manual step\n      ansible.builtin.debug:\n        msg: 'Reinstall UnrealIRCd from the official source and verify its GPG signature/checksum before use.'",
    },
    "CVE-2004-2687": {
        "shell": "# distccd allows unauthenticated command execution by design — disable or restrict it\nsudo systemctl stop distcc 2>/dev/null || sudo service distcc stop\n# bind only to trusted hosts via --allow, or remove it:\nsudo apt-get purge -y distcc",
        "ansible": "- name: Remediate CVE-2004-2687 (distccd)\n  hosts: target\n  become: true\n  tasks:\n    - name: Remove distcc\n      ansible.builtin.apt: { name: distcc, state: absent }",
    },
    "CVE-2015-3306": {
        "shell": "# ProFTPD mod_copy — upgrade and disable mod_copy if unused\nsudo apt-get update && sudo apt-get install --only-upgrade -y proftpd-basic\n# comment the mod_copy line in /etc/proftpd/modules.conf, then:\nsudo systemctl restart proftpd",
        "ansible": "- name: Remediate CVE-2015-3306 (ProFTPD mod_copy)\n  hosts: target\n  become: true\n  tasks:\n    - name: Upgrade proftpd\n      ansible.builtin.apt: { name: proftpd-basic, state: latest, update_cache: true }",
    },
    "CVE-2020-1938": {
        "shell": "# Tomcat Ghostcat (AJP) — set a secret on the AJP connector or disable it if unused\n# In server.xml, on the AJP Connector add secretRequired=\"true\" secret=\"<strong-secret>\",\n# or remove/comment the AJP Connector (port 8009), then restart Tomcat.",
        "ansible": "- name: Remediate CVE-2020-1938 (Tomcat Ghostcat)\n  hosts: target\n  tasks:\n    - name: Manual step\n      ansible.builtin.debug:\n        msg: 'Secure or disable the AJP connector (port 8009) in server.xml, then restart Tomcat.'",
    },
    "CVE-2017-0144": {
        "shell": "# EternalBlue (SMBv1) — run in an elevated PowerShell on the Windows host:\nSet-SmbServerConfiguration -EnableSMB1Protocol $false -Force\nDisable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart\n# then install the MS17-010 / latest cumulative security update via Windows Update.",
        "ansible": "- name: Remediate CVE-2017-0144 (EternalBlue / SMBv1)\n  hosts: windows\n  tasks:\n    - name: Disable SMBv1\n      ansible.windows.win_shell: Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force\n    - name: Install security updates\n      ansible.windows.win_updates: { category_names: ['SecurityUpdates'] }",
    },
    "CVE-2008-4250": {
        "shell": "# MS08-067 — install the MS08-067 / latest cumulative update via Windows Update,\n# and restrict SMB (445) to trusted hosts via the Windows firewall.",
        "ansible": "- name: Remediate CVE-2008-4250 (MS08-067)\n  hosts: windows\n  tasks:\n    - name: Install security updates\n      ansible.windows.win_updates: { category_names: ['SecurityUpdates'] }",
    },
}


def _fix_script(cve_id, product=None, service=None):
    """Return {shell, ansible} fix artifacts for a finding — a human reviews and runs them."""
    entry = REMEDIATION_SCRIPT_MAP.get(cve_id)
    if entry:
        return entry
    base = (product or service or "").strip().split(" ")[0].lower() or "<package>"
    return {
        "shell": f"# Review before running. Update the affected component and restrict exposure.\nsudo apt-get update && sudo apt-get install --only-upgrade -y {base}\nsudo systemctl restart {base} 2>/dev/null || true\n# If this is an app/appliance, apply the vendor's patch for {cve_id} instead.",
        "ansible": f"- name: Remediate {cve_id}\n  hosts: target\n  become: true\n  tasks:\n    - name: Upgrade {base}\n      ansible.builtin.apt:\n        name: {base}\n        state: latest\n        update_cache: true",
    }


def _impact(severity):
    return IMPACT_MAP.get((severity or "").upper(), "Impact depends on the surrounding environment and exposure.")


def _description(f):
    if f.get("reasoning"):
        return _e(f.get("reasoning"))
    return (f"The service {_e(f.get('product'))} {_e(f.get('version'))} on "
            f"{_e(f.get('host'))}:{_e(f.get('port'))} is affected by {_e(f.get('cve_id'))}. "
            "This was identified from the detected service version during reconnaissance and "
            "cross-referenced against the NVD vulnerability database.")


def _severity_color(severity: str) -> str:
    colors = {"CRITICAL": "#E63946", "HIGH": "#F77F00", "MEDIUM": "#FCBF49", "LOW": "#90BE6D"}
    return colors.get((severity or "").upper(), "#999999")


def _get_session_info(session_id: int) -> dict:
    for s in get_all_sessions():
        if s["id"] == session_id:
            return s
    return {}


def _attack_narrative(executions):
    """Turn the ordered execution records into a readable attack-chain story."""
    steps = []
    for e in executions:
        host = e.get("host", "?")
        cve = str(e.get("cve_id", ""))
        mod = str(e.get("module", ""))
        ok = e.get("success")
        root = e.get("is_root")
        tag = cve + " " + mod
        if not ok:
            steps.append(f"Attempted {cve or mod} on {host} — failed.")
        elif "post-exploit" in tag:
            steps.append(f"Gathered intel on {host}" + (" (root access)." if root else "."))
        elif "credential-gathering" in tag or "(loot)" in tag:
            steps.append(f"Harvested credentials and loot from {host}.")
        elif "privesc" in tag:
            steps.append(f"Escalated privileges on {host}" + (" to ROOT." if root else "."))
        elif "reuse" in tag:
            steps.append(f"Reused captured credentials to reach {host}.")
        elif "pivot" in tag:
            steps.append(f"Pivoted through a compromised host into {host}.")
        elif "kerberoast" in tag:
            steps.append(f"Kerberoasted the domain via {host} — captured crackable hashes.")
        else:
            steps.append(f"Exploited {cve} on {host}" + (" and reached ROOT." if root else " and gained a shell."))
    return steps


def generate_html_report(session_id: int, lang: str = "bi") -> str:
    bilingual = (lang or "bi").lower() != "en"

    def ar(block_html: str) -> str:
        return block_html if bilingual else ""

    session = _get_session_info(session_id)
    findings = sorted(
        get_session_findings(session_id),
        key=lambda f: (f.get("priority_score") or 0),
        reverse=True,
    )
    executions = get_session_executions(session_id)

    target = session.get("target_range") or "N/A"
    total_findings = len(findings)
    critical_count = sum(1 for f in findings if (f.get("severity") or "").upper() == "CRITICAL")
    high_count = sum(1 for f in findings if (f.get("severity") or "").upper() == "HIGH")
    medium_count = sum(1 for f in findings if (f.get("severity") or "").upper() == "MEDIUM")
    low_count = sum(1 for f in findings if (f.get("severity") or "").upper() == "LOW")
    executable_count = sum(1 for f in findings if f.get("ready_to_execute"))
    successful_execs = sum(1 for e in executions if e.get("success"))
    root_achieved = sum(1 for e in executions if e.get("is_root"))

    if critical_count:
        posture = "Critical"
    elif high_count:
        posture = "High"
    elif total_findings:
        posture = "Moderate"
    else:
        posture = "Low"

    summary_en = (
        f"A penetration test was performed against {_e(target)}. Pentivo discovered "
        f"{total_findings} vulnerabilities ({critical_count} critical, {high_count} high), "
        f"of which {executable_count} were confirmed exploitable. With explicit human approval, "
        f"{successful_execs} exploit(s) succeeded, reaching root-level access on {root_achieved} "
        f"target(s). The overall risk posture is assessed as {posture}."
    )
    summary_ar = (
        f"تم إجراء اختبار اختراق على النطاق {_e(target)}. اكتشف Pentivo "
        f"{total_findings} ثغرة ({critical_count} حرجة و{high_count} عالية)، تأكّد أن "
        f"{executable_count} منها قابلة للاستغلال. وبموافقة بشرية صريحة، نجحت "
        f"{successful_execs} محاولة استغلال وتم الوصول إلى صلاحيات الجذر على {root_achieved} هدف. "
        f"التقييم العام لمستوى الخطورة: {posture}."
    )

    # --- Findings summary table ---
    summary_rows = ""
    for i, f in enumerate(findings, start=1):
        color = _severity_color(f.get("severity"))
        summary_rows += f"""
        <tr>
            <td>F{i:02d}</td>
            <td>{_e(f.get('product'))} {_e(f.get('version'))} — {_e(f.get('cve_id'))}</td>
            <td><span class="pill" style="background:{color};">{_e(f.get('severity'))}</span></td>
            <td>{_e(f.get('host'))}:{_e(f.get('port'))}</td>
            <td style="font-weight:bold;">{_e(f.get('priority_score'))}</td>
        </tr>"""
    if not summary_rows:
        summary_rows = '<tr><td colspan="5" style="text-align:center;color:#999;">No findings recorded</td></tr>'

    # --- Detailed findings (one card per weakness) ---
    detail_cards = ""
    for i, f in enumerate(findings, start=1):
        color = _severity_color(f.get("severity"))
        mitre = f.get("mitre")
        mitre_row = ""
        if isinstance(mitre, dict) and mitre.get("id"):
            mitre_row = f"<tr><td>MITRE ATT&CK</td><td>{_e(mitre.get('id'))} · {_e(mitre.get('name'))}</td></tr>"
        cve = f.get("cve_id") or ""
        ref = (f'<a href="https://nvd.nist.gov/vuln/detail/{_e(cve)}">{_e(cve)} — NVD</a>'
               if cve else "—")
        status = "Confirmed exploitable" if f.get("ready_to_execute") else "Not confirmed"
        fx = _fix_script(f.get("cve_id"), f.get("product"), f.get("service"))
        detail_cards += f"""
        <div class="finding">
            <div class="finding-head" style="border-left:5px solid {color};">
                <span class="fid">F{i:02d}</span>
                <span class="ftitle">{_e(f.get('product'))} {_e(f.get('version'))} — {_e(f.get('cve_id'))}</span>
                <span class="pill" style="background:{color};margin-left:auto;">{_e(f.get('severity'))}</span>
            </div>
            <table class="kv">
                <tr><td>Affected asset</td><td>{_e(f.get('host'))}:{_e(f.get('port'))} ({_e(f.get('product'))} {_e(f.get('version'))})</td></tr>
                <tr><td>CVSS</td><td>{_e(f.get('cvss_score'))}</td></tr>
                <tr><td>AI severity / priority</td><td>{_e(f.get('ai_severity'))} · {_e(f.get('priority_score'))}</td></tr>
                {mitre_row}
                <tr><td>Status</td><td>{status}</td></tr>
            </table>
            <div class="sec"><b>Description</b><p>{_description(f)}</p></div>
            <div class="sec"><b>Impact</b><p>{_impact(f.get('severity'))}</p></div>
            <div class="sec"><b>Remediation</b><p>{_e(_remediation(f.get('cve_id')))}</p></div>
            <div class="sec"><b>Fix script — review before running</b>
                <p style="font-size:12px;color:#5B6B82;margin:0 0 6px;">Pentivo prepares the fix; a human reviews and runs it. Pentivo never changes the target itself.</p>
                <pre style="background:#0d1117;color:#c9d1d9;padding:10px;border-radius:6px;overflow:auto;font-size:12px;line-height:1.5;margin:0 0 8px;"># shell
{_e(fx['shell'])}</pre>
                <pre style="background:#0d1117;color:#c9d1d9;padding:10px;border-radius:6px;overflow:auto;font-size:12px;line-height:1.5;margin:0;"># ansible
{_e(fx['ansible'])}</pre>
            </div>
            <div class="sec"><b>Reference</b><p>{ref}</p></div>
        </div>"""
    if not detail_cards:
        detail_cards = '<p style="color:#999;">No findings to detail.</p>'

    # --- Execution results ---
    exec_rows = ""
    for e in executions:
        status_text = "Success" if e.get("success") else "Failed"
        status_color = "#2A9D8F" if e.get("success") else "#E63946"
        access = ("<b style='color:#B8860B;'>ROOT</b>" if e.get("is_root")
                  else _e(e.get("current_user") or "—"))
        exec_rows += f"""
        <tr>
            <td>{_e(e.get('host'))}</td>
            <td>{_e(e.get('cve_id'))}</td>
            <td style="font-family:monospace;font-size:12px;">{_e(e.get('module'))}</td>
            <td><span style="color:{status_color};font-weight:bold;">{status_text}</span></td>
            <td>{access}</td>
            <td style="font-size:12px;color:#5B6B82;">{_e(e.get('executed_at'))}</td>
        </tr>"""
    if not exec_rows:
        exec_rows = ('<tr><td colspan="6" style="text-align:center;color:#999;">'
                     'No executions recorded</td></tr>')

    # --- Attack-path narrative (the story of how the compromise unfolded) ---
    narrative_steps = _attack_narrative(executions)
    if narrative_steps:
        narrative_html = "<ol class='roadmap'>" + "".join(f"<li>{_e(s)}</li>" for s in narrative_steps) + "</ol>"
    else:
        narrative_html = "<p style='color:#999;'>No actions were executed, so there is no attack path to narrate yet.</p>"

    # --- Remediation roadmap (ordered by priority) ---
    roadmap = ""
    for i, f in enumerate(findings, start=1):
        if i > 10:
            break
        roadmap += f"<li><b>F{i:02d} — {_e(f.get('cve_id'))}</b> on {_e(f.get('host'))}: {_e(_remediation(f.get('cve_id')))}</li>"
    if not roadmap:
        roadmap = "<li>No remediation items.</li>"

    # --- Local compliance mapping ---
    comp_rows = ""
    for fw, ctrl, rel_en, rel_ar in COMPLIANCE_MAP:
        rel = _e(rel_en)
        if bilingual:
            rel += f'<div class="ar" style="color:#5B6B82;font-size:12px;margin-top:3px;">{_e(rel_ar)}</div>'
        comp_rows += f"<tr><td>{_e(fw)}</td><td><b>{_e(ctrl)}</b></td><td>{rel}</td></tr>"

    # --- Risk overview bar chart (pure CSS) ---
    sev_counts = [("Critical", critical_count, "#E63946"), ("High", high_count, "#F77F00"),
                  ("Medium", medium_count, "#FCBF49"), ("Low", low_count, "#90BE6D")]
    chart_max = max(1, critical_count, high_count, medium_count, low_count)
    chart_rows = ""
    for name, n, col in sev_counts:
        w = int(round(n / chart_max * 100))
        chart_rows += (f'<div class="bar-row"><span class="bar-lbl">{name}</span>'
                       f'<div class="bar-track"><div class="bar-fill" style="width:{w}%;background:{col};"></div></div>'
                       f'<span class="bar-n">{n}</span></div>')

    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    html_out = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Pentivo Report — Session {session_id}</title>
    <style>
        body {{ font-family: 'Segoe UI', Tahoma, Arial, sans-serif; margin: 0; padding: 40px; background: #f4f6f9; color: #1f2937; }}
        .container {{ max-width: 1100px; margin: 0 auto; background: #fff; border-radius: 12px; box-shadow: 0 2px 12px rgba(0,0,0,0.08); overflow: hidden; }}
        .head {{ background: #121A2E; color: #fff; padding: 30px 40px; border-bottom: 4px solid #00C896; }}
        .head h1 {{ margin: 0; font-size: 25px; }}
        .head .ar {{ color: #00C896; font-size: 18px; margin-top: 4px; }}
        .conf {{ display: inline-block; margin-top: 14px; background: #E63946; color: #fff; font-size: 11px; font-weight: bold; letter-spacing: 1px; padding: 4px 12px; border-radius: 4px; }}
        .body {{ padding: 32px 40px 44px; }}
        .meta {{ color: #5B6B82; font-size: 13px; margin-bottom: 20px; }}
        .ar {{ direction: rtl; text-align: right; }}
        h2 {{ color: #121A2E; margin-top: 38px; display: flex; justify-content: space-between; align-items: baseline; border-bottom: 2px solid #eef1f5; padding-bottom: 8px; }}
        h2 .ar-h {{ color: #5B6B82; font-size: 15px; font-weight: normal; }}
        .exec {{ background: #E6F7F1; border-left: 4px solid #00C896; border-radius: 8px; padding: 18px 22px; margin: 16px 0; }}
        .exec.ar {{ border-left: none; border-right: 4px solid #00C896; }}
        .exec .lbl {{ font-size: 12px; letter-spacing: .5px; color: #0E8F6F; font-weight: bold; text-transform: uppercase; }}
        .exec p {{ margin: 8px 0 0; line-height: 1.8; }}
        .summary {{ display: flex; gap: 12px; flex-wrap: wrap; margin: 22px 0; }}
        .stat {{ flex: 1; min-width: 130px; background: #f7f9fb; border: 1px solid #eef1f5; padding: 16px; border-radius: 10px; text-align: center; }}
        .stat .num {{ font-size: 28px; font-weight: bold; color: #0E8F6F; }}
        .stat.crit .num {{ color: #E63946; }}
        .stat.root .num {{ color: #B8860B; }}
        .stat .label {{ font-size: 12px; color: #5B6B82; margin-top: 4px; }}
        .chart {{ margin: 12px 0; }}
        .bar-row {{ display: flex; align-items: center; gap: 12px; margin: 8px 0; }}
        .bar-lbl {{ width: 70px; font-size: 13px; color: #5B6B82; }}
        .bar-track {{ flex: 1; background: #eef1f5; border-radius: 6px; height: 20px; overflow: hidden; }}
        .bar-fill {{ height: 100%; border-radius: 6px; min-width: 2px; }}
        .bar-n {{ width: 28px; text-align: right; font-weight: bold; font-size: 13px; }}
        table {{ width: 100%; border-collapse: collapse; margin-top: 12px; font-size: 14px; }}
        th {{ background: #121A2E; color: #fff; padding: 10px; text-align: left; font-weight: 600; }}
        td {{ padding: 10px; border-bottom: 1px solid #eee; }}
        tr:hover td {{ background: #f9fbfd; }}
        .pill {{ display: inline-block; padding: 2px 10px; border-radius: 12px; font-size: 11px; font-weight: bold; color: #fff; }}
        .finding {{ border: 1px solid #eef1f5; border-radius: 10px; margin: 16px 0; overflow: hidden; }}
        .finding-head {{ display: flex; align-items: center; gap: 12px; background: #f7f9fb; padding: 12px 16px; }}
        .finding-head .fid {{ font-weight: bold; color: #5B6B82; }}
        .finding-head .ftitle {{ font-weight: bold; color: #121A2E; }}
        table.kv {{ margin: 0; }}
        table.kv td {{ padding: 7px 16px; border-bottom: 1px solid #f1f4f7; font-size: 13px; }}
        table.kv td:first-child {{ color: #5B6B82; width: 190px; }}
        .sec {{ padding: 10px 16px; }}
        .sec b {{ color: #0E8F6F; font-size: 13px; }}
        .sec p {{ margin: 4px 0 0; line-height: 1.7; font-size: 14px; }}
        .roadmap li {{ margin: 8px 0; line-height: 1.6; }}
        .note {{ margin-top: 28px; padding: 12px 16px; background: #fff7ed; border: 1px solid #fed7aa; border-radius: 8px; font-size: 13px; color: #9a3412; }}
        .footer {{ margin-top: 36px; color: #999; font-size: 12px; text-align: center; }}
        .print-btn {{ position: fixed; top: 16px; right: 16px; background: #00C896; color: #052e24; border: none; padding: 8px 14px; border-radius: 8px; font-weight: bold; cursor: pointer; font-size: 13px; z-index: 50; }}
        @media print {{ .print-btn {{ display: none; }} body {{ background: #fff; padding: 0; }} .container {{ box-shadow: none; max-width: 100%; }} }}
        a {{ color: #0E8F6F; }}
    </style>
</head>
<body>
    <div class="container">
        <div class="head">
            <h1>Pentivo — Penetration Test Report</h1>
            {ar('<div class="ar">بنتيفو — تقرير اختبار الاختراق</div>')}
            <div class="conf">CONFIDENTIAL</div>
        </div>
        <div class="body">
            <button class="print-btn" onclick="window.print()">🖨️ Print / Save as PDF</button>
            <div class="meta">
                Session #{session_id} &nbsp;·&nbsp; Target: {_e(target)} &nbsp;·&nbsp;
                Started: {_e(session.get('started_at') or 'N/A')} &nbsp;·&nbsp;
                Generated: {generated} &nbsp;·&nbsp; Overall risk: <b>{posture}</b>
            </div>

            <h2>Executive summary {ar('<span class="ar-h">الملخّص التنفيذي</span>')}</h2>
            <div class="exec"><div class="lbl">Summary</div><p>{summary_en}</p></div>
            {ar(f'<div class="exec ar"><div class="lbl">الملخّص</div><p>{summary_ar}</p></div>')}

            <div class="summary">
                <div class="stat"><div class="num">{total_findings}</div><div class="label">Total findings</div></div>
                <div class="stat crit"><div class="num">{critical_count}</div><div class="label">Critical</div></div>
                <div class="stat"><div class="num">{executable_count}</div><div class="label">Exploitable</div></div>
                <div class="stat"><div class="num">{successful_execs}</div><div class="label">Successful</div></div>
                <div class="stat root"><div class="num">{root_achieved}</div><div class="label">Root access</div></div>
            </div>

            <h2>Risk overview {ar('<span class="ar-h">نظرة عامة على المخاطر</span>')}</h2>
            <div class="chart">{chart_rows}</div>

            <h2>Scope and methodology {ar('<span class="ar-h">النطاق والمنهجية</span>')}</h2>
            <p style="line-height:1.8;">
                <b>Scope:</b> the authorized lab network <b>{_e(target)}</b>. Only in-scope hosts were tested.<br>
                <b>Approach:</b> grey-box, with a human approving every exploitation step (no automated attacks).<br>
                <b>Phases:</b> reconnaissance (Nmap) → vulnerability identification (NVD/CVE) → AI-assisted risk
                assessment (local LLM) → human-approved exploitation (Metasploit) → result analysis and
                post-exploitation.<br>
                <b>Frameworks:</b> MITRE ATT&amp;CK, CVSS, NVD. Findings are prioritised by realistic impact,
                not by CVSS score alone.
            </p>

            <h2>Findings summary {ar('<span class="ar-h">ملخّص النتائج</span>')}</h2>
            <table>
                <thead><tr><th>ID</th><th>Finding</th><th>Severity</th><th>Affected asset</th><th>Priority</th></tr></thead>
                <tbody>{summary_rows}</tbody>
            </table>

            <h2>Detailed findings {ar('<span class="ar-h">النتائج التفصيلية</span>')}</h2>
            {detail_cards}

            <h2>Execution results {ar('<span class="ar-h">نتائج التنفيذ</span>')}</h2>
            <table>
                <thead><tr><th>Host</th><th>CVE</th><th>Module</th><th>Status</th><th>Access</th><th>Time</th></tr></thead>
                <tbody>{exec_rows}</tbody>
            </table>

            <h2>Attack path narrative {ar('<span class="ar-h">سرد مسار الهجوم</span>')}</h2>
            {narrative_html}

            <h2>Remediation roadmap {ar('<span class="ar-h">خطة الإصلاح</span>')}</h2>
            <ol class="roadmap">{roadmap}</ol>

            <h2>Local compliance mapping {ar('<span class="ar-h">الربط بالأطر المحلية</span>')}</h2>
            <table>
                <thead><tr><th>Framework</th><th>Control</th><th>Relevance</th></tr></thead>
                <tbody>{comp_rows}</tbody>
            </table>
            <p style="font-size:12px;color:#5B6B82;margin-top:8px;">Informational mapping to help scope remediation against local frameworks; not a formal compliance audit.{ar(' — ربط إرشادي للمساعدة في تحديد نطاق المعالجة مقابل الأطر المحلية، وليس تدقيق امتثال رسمي.')}</p>

            <h2>Appendix — tools {ar('<span class="ar-h">ملحق — الأدوات</span>')}</h2>
            <p style="line-height:1.8;">Nmap (discovery and service enumeration), NVD API (CVE mapping),
            a local LLM via Ollama (risk assessment), and the Metasploit Framework (controlled, human-approved
            exploitation). All actions were logged for audit.</p>

            <div class="note">
                For authorized security testing only{ar(' &nbsp;·&nbsp; للاختبار الأمني المصرّح به فقط')}.
                This document is confidential and intended only for the recipient organisation.
            </div>
            <div class="footer">Generated by Pentivo — AI Autonomous Pentest Decision Lab</div>
        </div>
    </div>
</body>
</html>"""

    return html_out


def generate_pdf_report(session_id: int, lang: str = "bi") -> bytes:
    """Render the HTML report to a real PDF file (bytes).

    Uses WeasyPrint if it is installed. If it is not, we raise a clear
    RuntimeError instead of crashing, so the API can tell the user to either
    install it or use the in-browser Print button (which also saves a PDF).
    """
    html_out = generate_html_report(session_id, lang)
    try:
        from weasyprint import HTML  # optional dependency
    except Exception:
        raise RuntimeError(
            "PDF engine (WeasyPrint) is not installed on the server. "
            "Install it with 'pip install weasyprint', or open the report and "
            "use the Print / Save as PDF button."
        )
    return HTML(string=html_out).write_pdf()
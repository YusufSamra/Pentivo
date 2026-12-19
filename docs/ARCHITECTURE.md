# Pentivo — Architecture & Design

This document explains how Pentivo works end to end: the core design principle, the
request flow, the safety model, and what each component is responsible for.

---

## 1. Overview

Pentivo is an **AI-assisted, human-approved network penetration testing lab**. It runs
reconnaissance automatically, uses a **local** AI model to assess and prioritise what it
finds, and then lets a human approve each exploitation step. A separate, fixed executor is
the only component allowed to run anything against a target.

The goal is not to replace a penetration tester. It is to make the repetitive parts
(discovery, CVE mapping, prioritisation, reporting) fast and reproducible, while keeping a
human in control of every action that touches a target.

---

## 2. Core principle — The Mind & The Hand

Most "autonomous pentest" tools let an AI both *decide* and *attack*. Pentivo deliberately
splits those two responsibilities:

- **The Mind** — the AI assessment layer. It reads findings and reasons about severity,
  exploitability, and the best next step. It can run on a **local** model (served by Ollama,
  the default, privacy-preserving option) or on a **cloud** model (Azure OpenAI), switchable
  at runtime from the dashboard. Either way it can **only** produce decisions and
  recommendations — it never touches a target.
- **The Hand** — a fixed, auditable Python executor using the Metasploit RPC API. It is the
  **only** component that can run anything against a target, and only from a pre-approved
  module whitelist.
- **The Human** — recon is automatic and read-only; **every exploit requires explicit human
  approval** before the Hand acts.

This decision/execution separation is the project's central safety and auditability argument:
even if the AI is wrong or manipulated, it cannot act — it can only suggest.

---

## 3. Request flow (human-in-the-loop)

```mermaid
flowchart TD
    A[Enter target network] --> B[Recon: Nmap discovery + service enumeration]
    B --> C[CVE mapping: NVD lookup + cache]
    C --> D[The Mind: local LLM assessment<br/>severity · exploitability · reasoning · confidence]
    D --> E[Ranking: fixed formula<br/>danger 70% / ease 30% + real-module signal]
    E --> F[Network tree shown — STOP]
    F --> G{Human selects host<br/>and approves a vuln}
    G -->|approved| H[The Hand: Metasploit executor<br/>whitelist only, bind payload]
    H --> I[Result analysis: shell? root?]
    I --> J[Post-exploitation: loot + credential harvest]
    J --> P[Privilege escalation: local exploit suggester]
    J --> R[Credential reuse + pass-the-hash across hosts]
    R --> V[Pivoting: route through session, scan deeper subnet]
    V --> AD[AD attacks: Kerberoasting]
    P --> K[Decision loop recommends next step]
    AD --> K
    K --> G
    H --> L[Everything saved to DB + bilingual report]
```

Phase A (recon → ranking) is automatic and read-only. The system then **stops** and shows a
tree of devices → services → vulnerabilities. Phase B (exploitation) only happens on an
explicit, per-target human approval.

---

## 4. Physical architecture — three machines

```mermaid
flowchart LR
    subgraph M1[Backend + Agent host]
        BE[FastAPI backend :8000]
        KALI[Kali VM — Agent :8001<br/>Nmap + Metasploit]
    end
    subgraph M2[Lab host]
        T[Vulnerable targets<br/>on an isolated lab subnet]
    end
    subgraph M3[AI host]
        OL[Ollama — local LLM]
    end
    BE --> KALI
    KALI --> T
    BE --> OL
```

The three machines are connected over a private mesh network. Only hosts inside the
configured lab subnet are ever tested.

### Three pluggable layers

Pentivo is built so new capabilities (e.g. web pentesting) can be added later without a
rewrite:

1. **Finding source** — Nmap service enumeration mapped to CVEs through a local curated
   vulnerability DB, the CISA KEV catalogue, and (optionally) the live NVD API, plus an
   optional service/port-based detector for patch and configuration issues a version
   lookup cannot see *(swappable)*.
2. **Decision engine** — fixed; consumes a normalized "finding" regardless of its source,
   and is independent of which AI model (local or cloud) produced the assessment.
3. **Execution dispatcher** — Metasploit today: a curated, pre-approved module map first,
   with an optional, rank- and risk-gated catalogue fallback for CVEs not in the map
   *(swappable)*.

---

## 5. Safety model

| Control | What it does |
|---------|--------------|
| Network allowlist | The agent refuses any target outside the configured lab subnet, on every endpoint. |
| Read-only recon | Scanning and assessment never change a target. |
| Human approval gate | No exploit runs without an explicit human decision (Phase B). |
| Module whitelist | The executor only runs modules from a pre-approved map — a second, independent check. |
| cve_id-only execution | The agent receives only a `cve_id` and looks the module up itself, so a client cannot swap the approved action for another (protects against "loopjacking"). |
| Bind payloads only | Reverse shells cannot traverse the NAT topology; only bind payloads are used, keeping behaviour predictable. |
| Catalogue fallback is gated | When the curated map has no module, the optional Metasploit-catalogue fallback still refuses manual-rank and known-dangerous modules (e.g. BlueKeep, SMBGhost, MS12-020), and is off by default. |
| Feature flags default off | Riskier or noisier capabilities (service-based detection, catalogue fallback) are disabled unless explicitly enabled in `.env`. |
| TLS in transit | Backend and agent can run over HTTPS using self-signed certificates generated by `gen_cert.py`. |
| Agent authentication | The agent executes everything and listens on the network, so it refuses any request without the shared `AGENT_KEY` — reaching its port is not enough to run anything. The check runs on every route (except `/health`), so a new endpoint is protected automatically. |
| Pivot stays internal | A pivot subnet may differ from the direct allowlist, but it must still be a private/internal range — a pivot can never be pointed at the public internet. |
| Kill switch | Stops all active sessions and jobs instantly. |
| Audit logging | Every action is logged centrally. |

---

## 6. Components

| File | Responsibility |
|------|----------------|
| `backend/main.py` | FastAPI backend; orchestrates recon, exploitation, reporting. |
| `backend/orchestrator.py` | Recon pipeline (enumerate → CVE → AI → rank → save). |
| `pentest_engine/cve_lookup.py` | Maps services to CVEs via the local vuln DB + CISA KEV, with optional NVD enrichment and a cache. |
| `backend/report_generator.py` | Bilingual (EN/AR) HTML report, attack-path narrative, and one-click PDF export. |
| `backend/scheduler.py` | Background scheduler for recurring, unattended recon scans. |
| `backend/database.py` | SQLite storage (sessions, findings, executions). |
| `ai_service/decision_engine.py` | The Mind — AI assessment and `choose_action`; switchable between a local (Ollama) and a cloud (Azure OpenAI) model. |
| `pentest_engine/agent_main.py` | FastAPI agent inside Kali (allowlist-enforced). |
| `pentest_engine/nmap_scanner.py` | Host discovery + two-stage service enumeration. |
| `pentest_engine/ranking_engine.py` | Fixed ranking formula + Metasploit module map. |
| `pentest_engine/executor.py` | The Hand — runs an approved exploit via Metasploit RPC. |
| `pentest_engine/result_analyzer.py` | Inspects the resulting session (user / root / OS). |
| `pentest_engine/bruteforce.py` | Credential attacks against common services. |
| `pentest_engine/postexploit.py` | Post-exploitation intel, loot collection, and credential harvesting. |
| `pentest_engine/privesc.py` | Privilege-escalation suggester (local exploit suggester) and runner. |
| `pentest_engine/cred_reuse.py` | Credential reuse and pass-the-hash across other hosts. |
| `pentest_engine/pivot.py` | Pivoting — routes through a session to scan a deeper subnet. |
| `pentest_engine/ad_attacks.py` | Active Directory attacks (Kerberoasting). |
| `pentest_engine/msf_search.py` | Metasploit catalogue lookup — rank/risk-gated fallback when no curated module exists. |
| `pentest_engine/service_detection.py` | Flag-gated port/service-based CVE candidates. |
| `pentest_engine/decision_loop.py` | Recommends the next step after a result. |
| `pentest_engine/mitre_map.py` | Maps CVEs to MITRE ATT&CK techniques. |
| `gen_cert.py` | Generates self-signed TLS certificates for HTTPS. |
| `frontend/` | Two-pane dashboard: network tree, live attack graph, decision pane. |

---

## 7. Tech stack

`Python` · `FastAPI` · `Nmap` · `Metasploit (RPC)` · `Ollama (local LLM)` · `Azure OpenAI (cloud LLM)` ·
`LangChain` · `SQLite` · `vis-network` · `CISA KEV` · `WeasyPrint (PDF)` · `cryptography (TLS)`

---

## 8. Reporting & compliance

The report is a bilingual (English + Arabic executive summary) HTML document with a cover,
executive summary, scope and methodology, a findings summary, per-finding detail cards
(impact, remediation, references), execution results, a remediation roadmap, and an
informational mapping to local regulatory controls (NCA ECC in KSA, EG-FinCSF in Egypt).
A language switch (`?lang=en`) produces an English-only version, and the report includes an
attack-path narrative describing how a compromise unfolded. It can be downloaded as a PDF with
one click (or saved as a PDF from the browser's print dialog). Findings are prioritised by
realistic impact, not by CVSS score alone.

---

## 9. Roadmap

- [x] Network pentest core (recon → decide → approve → exploit → analyze)
- [x] Post-exploitation, loot collection & privilege-escalation detection
- [x] Credentialed exploitation (chain harvested credentials into authenticated exploits)
- [x] Credential reuse & pass-the-hash across hosts
- [x] Pivoting into deeper subnets
- [x] Active Directory attacks (Kerberoasting)
- [x] Service-based detection (for patch/config vulns NVD version-lookup cannot surface)
- [x] Metasploit catalogue fallback (rank/risk-gated) beyond the curated map
- [x] Choice of local (Ollama) or cloud (Azure OpenAI) AI engine
- [x] Bilingual reporting with attack-path narrative, local compliance mapping & PDF export
- [x] Scheduled, unattended recon scans
- [x] TLS (HTTPS) for backend and agent
- [ ] Web pentest extension
- [ ] RAG: learning from public write-ups to inform decisions
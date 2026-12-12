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

- **The Mind** — a local LLM (served by Ollama). It reads findings and reasons about
  severity, exploitability, and the best next step. It can **only** produce decisions and
  recommendations. It never touches a target.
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
    I --> J[Post-exploitation: intel + privilege-escalation hints]
    J --> K[Decision loop recommends next step]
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

1. **Finding source** — Nmap + NVD today *(swappable)*.
2. **Decision engine** — fixed; consumes a normalized "finding" regardless of its source.
3. **Execution dispatcher** — Metasploit today *(swappable)*.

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
| Kill switch | Stops all active sessions and jobs instantly. |
| Audit logging | Every action is logged centrally. |

---

## 6. Components

| File | Responsibility |
|------|----------------|
| `backend/main.py` | FastAPI backend; orchestrates recon, exploitation, reporting. |
| `backend/orchestrator.py` | Recon pipeline (enumerate → CVE → AI → rank → save). |
| `backend/cve_lookup.py` | NVD CVE lookups with a local cache. |
| `backend/report_generator.py` | Bilingual (EN/AR) HTML report + local compliance mapping. |
| `backend/database.py` | SQLite storage (sessions, findings, executions). |
| `ai_service/decision_engine.py` | The Mind — local LLM assessment and `choose_action`. |
| `pentest_engine/agent_main.py` | FastAPI agent inside Kali (allowlist-enforced). |
| `pentest_engine/nmap_scanner.py` | Host discovery + two-stage service enumeration. |
| `pentest_engine/ranking_engine.py` | Fixed ranking formula + Metasploit module map. |
| `pentest_engine/executor.py` | The Hand — runs an approved exploit via Metasploit RPC. |
| `pentest_engine/result_analyzer.py` | Inspects the resulting session (user / root / OS). |
| `pentest_engine/bruteforce.py` | Credential attacks against common services. |
| `pentest_engine/postexploit.py` | Post-exploitation intel + privilege-escalation hints. |
| `pentest_engine/decision_loop.py` | Recommends the next step after a result. |
| `pentest_engine/mitre_map.py` | Maps CVEs to MITRE ATT&CK techniques. |
| `frontend/` | Two-pane dashboard: network tree, live attack graph, decision pane. |

---

## 7. Tech stack

`Python` · `FastAPI` · `Nmap` · `Metasploit (RPC)` · `Ollama (local LLM)` · `LangChain` ·
`SQLite` · `vis-network`

---

## 8. Reporting & compliance

The report is a bilingual (English + Arabic executive summary) HTML document with a cover,
executive summary, scope and methodology, a findings summary, per-finding detail cards
(impact, remediation, references), execution results, a remediation roadmap, and an
informational mapping to local regulatory controls (NCA ECC in KSA, EG-FinCSF in Egypt).
A language switch (`?lang=en`) produces an English-only version. Findings are prioritised by
realistic impact, not by CVSS score alone.

---

## 9. Roadmap

- [x] Network pentest core (recon → decide → approve → exploit → analyze)
- [x] Post-exploitation & privilege-escalation detection
- [x] Bilingual reporting with local compliance mapping
- [ ] Credentialed exploitation (chain brute-forced credentials into authenticated exploits)
- [ ] Service-based detection (for patch/config vulns NVD version-lookup cannot surface)
- [ ] Web pentest extension
- [ ] RAG: learning from public write-ups to inform decisions
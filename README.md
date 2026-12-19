<div align="center">

# ◆ PENTIVO

<img src="https://readme-typing-svg.demolab.com?font=JetBrains+Mono&weight=600&size=22&pause=1200&color=00C896&center=true&vCenter=true&width=640&lines=The+Mind+thinks.+The+Hand+acts.;A+human+approves+every+move.;AI+Autonomous+Pentest+Decision+Lab" alt="Pentivo" />

<p>
<img src="https://img.shields.io/badge/Python-3.11+-3776AB?logo=python&logoColor=white" />
<img src="https://img.shields.io/badge/FastAPI-009688?logo=fastapi&logoColor=white" />
<img src="https://img.shields.io/badge/LangChain-1C3C3C?logo=langchain&logoColor=white" />
<img src="https://img.shields.io/badge/Metasploit-2B2E3B?logo=metasploit&logoColor=white" />
<img src="https://img.shields.io/badge/AI-Azure%20%7C%20Ollama-8B7CF6" />
<img src="https://img.shields.io/badge/status-active-00C896" />
</p>

**Finds the weaknesses. Reasons about which ones matter. Proves the risk — only with your approval.**

</div>

---

Pentivo is an automated penetration-testing platform built on one rule: **the AI only thinks, a fixed engine acts, and a human approves every exploit.** The AI can never run code itself — so the tool stays safe and auditable no matter how capable the model gets.

- 🧠 **The Mind** — an LLM (Azure or local Ollama) that rates and explains every finding. It never touches a target.
- ✋ **The Hand** — a fixed, reviewable executor (Metasploit). The only thing allowed to act, and only from an approved module list.
- 🧍 **You** — recon runs automatically, then stops. Nothing is exploited until you approve it.

## ✨ What it does

- **Exploitability-first ranking** — findings scored by real danger + ease, not raw CVSS.
- **Explained decisions** — each recommendation comes with the Mind's reason and a confidence score.
- **Full attack chain** — exploit → loot & credential harvest → privilege escalation → credential reuse & pass-the-hash → pivoting into deeper subnets → Active Directory (Kerberoasting). Each step still needs your approval.
- **Two detection sources** — a curated local vulnerability DB + CISA KEV, with optional live NVD enrichment and optional service/port-based detection.
- **Smart exploit selection** — a curated, pre-approved module map first, with an optional rank- and risk-gated fallback to the full Metasploit catalogue.
- **Live attack-path graph** — the compromise path drawn as hosts fall.
- **Scheduled scans** — run recon unattended on a schedule.
- **Full transparency log** — every action, including failures. Nothing hidden.
- **Bilingual reports** — EN + AR, with risk chart, impact, remediation, and an attack-path narrative. One-click PDF, plus JSON export.
- **Safety controls** — network allowlist, access key on every action, TLS option, and a kill switch.

## 🧠 How it works

```mermaid
flowchart LR
    A[Recon<br/>scan + enum] --> B[CVE lookup<br/>local DB + KEV]
    B --> C[The Mind<br/>AI assesses]
    C --> D[Ranking<br/>exploitability]
    D --> E{You<br/>approve?}
    E -->|yes| F[The Hand<br/>executor]
    F --> G[Post-exploit<br/>loot · privesc · pivot]
    G --> H[Report<br/>EN + AR + PDF]
    E -->|no| D
    classDef mind fill:#8B7CF6,stroke:#6D5DD3,color:#fff
    classDef hand fill:#00C896,stroke:#0E8F6F,color:#04231B
    class C mind
    class F hand
```

Recon and ranking are automatic and read-only. The system then **stops** and shows the network tree. Nothing is exploited until you pick a host and approve it. For the full design, see [`claude/pentivo-architecture.md`](claude/pentivo-architecture.md).

## 🏗️ Architecture

| Machine | Runs |
|---|---|
| **Backend** (Windows) | API · the Mind · ranking · scheduling · reporting · database · dashboard — port `8000` |
| **Agent** (Kali) | Nmap scanning · the Hand (Metasploit executor) — port `8001` |
| **AI** (optional) | Ollama, for running the Mind locally instead of Azure |

Three pluggable layers — **vulnerability source → decision engine → executor** — so new capabilities slot in without a rebuild.

## 📋 Prerequisites

- **Python 3.11+** on both the backend and the agent machine.
- **Nmap** and **Metasploit Framework** on the Kali agent (with the RPC service running).
- **An AI engine:** either an **Azure OpenAI** deployment, or **Ollama** installed locally with a model pulled (e.g. `ollama pull qwen2.5:7b-instruct`).
- A dedicated, **isolated lab subnet** with the targets you're allowed to test.

## ⚡ Quick start

**1. Get the code and dependencies (on each machine):**

```bash
git clone https://github.com/YusufSamra/Pentivo.git && cd Pentivo
python -m venv .venv && source .venv/bin/activate     # Windows: .venv\Scripts\activate
pip install -U -r requirements.txt
cp .env.example .env                                  # then fill in your values
```

**2. Configure `.env`** — each machine has its own. Set at least: `AI_MODE` (+ Azure or Ollama details), `ALLOWED_NETWORK_CIDR` (your lab subnet — the hard safety boundary), `MSF_RPC_PASSWORD`, `KALI_AGENT_URL`, and `PENTIVO_KEY` (the access key). Every option is documented inline in `.env.example`.

**3. Start the agent, then the backend:**

```bash
# Agent (Kali): Metasploit RPC + agent
./start_kali.sh
# Backend (Windows): the API
uvicorn backend.main:app --port 8000
```

**4. Open the dashboard** — load `frontend/dashboard.html`, set the backend URL + access key in **Settings**, and run a recon.

## ⚙️ Optional extras

- **PDF export** — the one-click PDF button needs `pip install weasyprint`. If you skip it, open the report and use **Print / Save as PDF** instead (same result, no install).
- **TLS / HTTPS** — `pip install cryptography`, then run `python gen_cert.py` to generate self-signed certificates. See [`SECURITY.md`](SECURITY.md).
- **Feature flags** — `SERVICE_BASED_DETECTION` and `MSF_CATALOG_FALLBACK` are both off by default; turn them on in `.env` when you want broader detection or catalogue-based exploits.

## 🛡️ Safety

The Mind only decides — a fixed executor is the only thing that acts, and it refuses any target outside `ALLOWED_NETWORK_CIDR`. Every exploit, brute-force, and kill action requires the access key. The executor receives only a `cve_id` and looks up the module itself, so an approved action can't be swapped for another. Riskier capabilities are gated behind flags and off by default.

**For authorized testing only** — on systems you own or have written permission to test. See [`SECURITY.md`](SECURITY.md) for the full hardening posture.
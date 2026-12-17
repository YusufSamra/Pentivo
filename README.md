<div align="center">

# Pentivo

### AI Autonomous Pentest Decision Lab

**The AI thinks. A fixed engine acts. A human approves every move.**

</div>

---

## What is Pentivo?

Pentivo is an automated penetration-testing platform that finds the weaknesses on a
network, **reasons about which ones actually matter**, and — only with a human's
approval — exploits them to prove the risk is real. It then writes a professional,
remediation-focused report.

Its defining idea is a strict separation between **thinking** and **doing**:

- **The Mind** — an LLM (local Ollama or Azure OpenAI) that *analyzes and decides
  only*. It rates each finding, explains its reasoning, and recommends what to attack
  first. It never touches a target.
- **The Hand** — a fixed, auditable Python executor that is the *only* component
  allowed to run anything, and only from a pre-approved list of modules.

Because the AI can never execute code itself, Pentivo stays safe and auditable even
as the intelligence gets more capable.

---

## Key features

- **Human-in-the-loop by design** — recon and assessment run automatically and then
  **stop**. Nothing is exploited until a human picks a target and approves it.
- **Smart prioritization** — findings are ranked by a blend of danger and real
  exploitability (not just raw CVSS), so what's actually reachable rises to the top.
- **AI-explained decisions** — for each recommendation the Mind gives a short reason
  and a confidence score; the real AI decision is visible, not a black box.
- **Live attack-path graph** — the compromise path is drawn in real time as hosts
  fall.
- **Full transparency log** — every action, including the ones that failed, is
  recorded. Nothing is hidden.
- **Ask Pentivo** — an advisory assistant that explains findings and summarizes the
  session in plain language (read-only — it never runs an exploit).
- **Professional reporting** — bilingual (English + Arabic) report with risk chart,
  per-finding impact and remediation, and mapping to local frameworks (NCA, EG-FinCSF).
  Exportable to PDF and JSON.
- **Retest / session diff** — compare two runs to prove what was fixed.
- **Safety controls** — network allowlist, access-key gating on every action, and a
  Kill Switch.

---

## How it works

```
   ┌──────────┐   ┌───────────┐   ┌──────────┐   ┌────────────┐   ┌──────────┐
   │  Recon   │──▶│ CVE lookup│──▶│ The Mind │──▶│  Ranking   │──▶│  Review  │
   │ scan+enum│   │ (local DB)│   │ (AI rate)│   │ (priority) │   │  (human) │
   └──────────┘   └───────────┘   └──────────┘   └────────────┘   └────┬─────┘
        automatic, read-only — stops here and waits for you             │ approve
                                                                        ▼
                                              ┌───────────┐      ┌──────────────┐
                                              │  Report   │◀─────│  The Hand    │
                                              │ (EN + AR) │      │ fixed executor│
                                              └───────────┘      └──────────────┘
```

1. You enter a target network. Pentivo discovers hosts, enumerates services, maps
   each service to its known vulnerabilities, has the Mind assess every finding, and
   ranks them — then **stops**.
2. You pick a host and approve a recommended exploit (or choose another).
3. The Hand runs that one module. Pentivo analyzes the result (shell? root?) and
   recommends the next step.
4. When you're done, Pentivo generates the report.

---

## Architecture

Three machines (on one local network for the lab):

| Role | Runs |
|---|---|
| **Backend** | FastAPI backend, the Mind (AI decision engine), ranking, reporting, database, dashboard |
| **Agent** (Kali) | Scanning (Nmap) and the Hand (Metasploit executor), reachable on port 8001 |
| **AI** (optional) | Ollama, if running the Mind locally instead of Azure |

The design is built around **three pluggable layers** so new capabilities slot in
without a rebuild:

1. **Vulnerability source** — Nmap + a local vulnerability knowledge base today; a
   web scanner later.
2. **Decision engine** — the Mind. Fixed interface; takes a normalized finding from
   any source.
3. **Execution dispatcher** — the Hand. Metasploit today; other executors later.

---

## Setup

**Prerequisites:** Python 3.11+, Nmap and Metasploit (on the Agent machine), and
either an Azure OpenAI deployment or a local Ollama model.

```bash
# on each machine
git clone https://github.com/YusufSamra/Pentivo.git
cd Pentivo
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -U -r requirements.txt

# configure
cp .env.example .env               # then fill in your values
```

Fill `.env` with your AI engine (Azure or Ollama), the Metasploit RPC password, the
lab network range, and an access key. See `.env.example` for every setting.

**Run:**

```bash
# Agent (Kali): start Metasploit RPC + the agent
./start_kali.sh

# Backend (Windows): start the API
start_windows.bat                  # or: uvicorn backend.main:app --port 8000
```

Open `frontend/dashboard.html`, set the backend URL and access key in **Settings**,
and run a recon.

---

## Safety model

- The AI only decides; a fixed, reviewable executor is the only thing that acts.
- The executor refuses any target outside the configured network allowlist.
- Every exploit, brute-force, and kill action requires the access key.
- Full action log (including failures) for accountability.

---

## Tech stack

FastAPI · LangChain (Ollama / Azure OpenAI) · Nmap · Metasploit (pymetasploit3) ·
SQLite · vanilla JS dashboard with vis-network.

---

## Disclaimer

Pentivo is for **authorized** security testing only — on systems you own or have
explicit written permission to test. You are responsible for how you use it.
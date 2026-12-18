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

## ✨ Highlights

- **Exploitability-first ranking** — findings scored by real danger + ease, not raw CVSS.
- **Explained decisions** — each recommendation comes with the Mind's reason and a confidence score.
- **Live attack-path graph** — the compromise path drawn as hosts fall.
- **Full transparency log** — every action, including failures. Nothing hidden.
- **Bilingual reports** — EN + AR, with risk chart, impact, and remediation. Export to PDF/JSON.
- **Safety controls** — network allowlist, access-key on every action, and a kill switch.

## 🧠 How it works

```mermaid
flowchart LR
    A[Recon<br/>scan + enum] --> B[CVE lookup<br/>local DB]
    B --> C[The Mind<br/>AI assesses]
    C --> D[Ranking<br/>exploitability]
    D --> E{You<br/>approve?}
    E -->|yes| F[The Hand<br/>executor]
    F --> G[Report<br/>EN + AR]
    E -->|no| D
    classDef mind fill:#8B7CF6,stroke:#6D5DD3,color:#fff
    classDef hand fill:#00C896,stroke:#0E8F6F,color:#04231B
    class C mind
    class F hand
```

## 🏗️ Architecture

| Machine | Runs |
|---|---|
| **Backend** | API · the Mind · ranking · reporting · database · dashboard |
| **Agent** (Kali) | Nmap scanning · the Hand (Metasploit executor) — port `8001` |
| **AI** (optional) | Ollama, for running the Mind locally instead of Azure |

Three pluggable layers — **vulnerability source → decision engine → executor** — so new capabilities slot in without a rebuild.

## ⚡ Quick start

```bash
git clone https://github.com/YusufSamra/Pentivo.git && cd Pentivo
python -m venv .venv && source .venv/bin/activate     # Windows: .venv\Scripts\activate
pip install -U -r requirements.txt
cp .env.example .env                                  # then fill in your values
```

```bash
# Agent (Kali): Metasploit RPC + agent
./start_kali.sh
# Backend (Windows): the API
uvicorn backend.main:app --port 8000
```

Open `frontend/dashboard.html`, set the backend URL + access key in **Settings**, and run a recon.

## 🛡️ Safety

The Mind only decides — a fixed executor is the only thing that acts, and it refuses any target outside the configured network. Every exploit, brute-force, and kill action requires the access key. For **authorized testing only** — on systems you own or have written permission to test.
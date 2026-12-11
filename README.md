# Pentivo 🛡️

**AI Autonomous Pentest Decision Lab** — an AI *decides*, a fixed engine *executes*, and a human *approves*.

> Pentivo separates the **brain** from the **hands**: a local AI model analyzes findings and
> recommends the next move, while a separate, locked-down executor is the only component allowed
> to touch a target — and nothing runs against a target without explicit human approval.

---

## 🧠 The Idea — The Mind & The Hand

Most "autonomous pentest" tools let an AI both *decide* **and** *attack*. Pentivo deliberately splits these:

- **The Mind** — a **local** LLM (served by Ollama) reads recon results and reasons about
  severity, exploitability, and the best next step. It can *only* produce decisions and recommendations.
- **The Hand** — a fixed, auditable Python executor (via the Metasploit RPC API) is the *only*
  component that can run anything against a target, and only from a pre-approved module whitelist.
- **The Human** — recon is automatic and read-only; **every exploit requires explicit approval.**

This decision/execution separation is the project's core safety and auditability argument.

```mermaid
flowchart LR
    A[Recon: Nmap] --> B[CVE lookup: NVD]
    B --> C[The Mind: local LLM<br/>severity · exploitability · reasoning]
    C --> D[Ranking formula<br/>danger 70% / ease 30%]
    D --> E{Human approval}
    E -->|approved| F[The Hand: Metasploit executor<br/>whitelist only]
    F --> G[Result analysis<br/>shell? root?]
    G --> H[Post-exploitation<br/>intel + privesc hints]
    H --> C
```

---

## ✨ Features

- 🔍 **Recon** — host discovery + service/version enumeration (Nmap, two-stage scan).
- 🧬 **CVE mapping** — live NVD lookups with local caching for offline reliability.
- 🧠 **AI decision engine** — a local LLM scores every finding and recommends what to hit first,
  with a confidence score and written reasoning.
- 📊 **Risk ranking** — a fixed, reproducible formula (danger 70% / ease 30%) blending CVSS,
  AI severity, and whether a real exploit module actually exists.
- 🗺️ **MITRE ATT&CK mapping** — findings tied to tactics and techniques.
- 🎯 **Human-in-the-loop execution** — pick a host, approve the AI's recommendation, then one
  exploit runs against one target.
- 🔑 **Credential attacks** — targeted brute-force against common services.
- 🔎 **Post-exploitation** — after a shell, gather intel (user, OS, sudo rights, SUID binaries)
  and flag likely privilege-escalation paths.
- 🧾 **Reporting** — HTML reports + JSON export, backed by a local SQLite store.
- 🖥️ **Live dashboard** — a two-pane UI: a network tree on the left, a live attack graph in the centre.
- 🛑 **Safety** — network allowlist, read-only recon, a human approval gate, a kill switch, and full audit logging.

---

## 🏗️ Architecture

Three cooperating machines, connected over a private mesh network:

| Machine | Role |
|---------|------|
| **Backend + Agent host** | FastAPI backend, plus a Kali VM running the executor/agent (Nmap + Metasploit) |
| **Lab host** | Isolated vulnerable targets on a private lab subnet |
| **AI host** | The local LLM, served by Ollama |

Pentivo is built in **three pluggable layers** so new capabilities (e.g. web pentesting) can be
added later without a rewrite:

1. **Finding source** — Nmap + NVD today *(swappable)*.
2. **Decision engine** — fixed; consumes a normalized finding regardless of source.
3. **Execution dispatcher** — Metasploit today *(swappable)*.

---

## 🧰 Tech Stack

`Python` · `FastAPI` · `Nmap` · `Metasploit (RPC)` · `Ollama (local LLM)` · `LangChain` · `SQLite` · `vis-network`

---

## 📁 Project Structure

```
Pentivo/
├── backend/
│   ├── main.py             # FastAPI backend (orchestrates everything)
│   ├── orchestrator.py     # recon & full pipelines
│   ├── cve_lookup.py       # NVD lookups + local cache
│   ├── report_generator.py # HTML report builder
│   ├── database.py         # SQLite storage
│   └── config.py           # central config from .env
├── pentest_engine/         # runs inside the Kali agent
│   ├── agent_main.py       # FastAPI agent (port 8001)
│   ├── nmap_scanner.py     # host discovery + enumeration
│   ├── ranking_engine.py   # fixed ranking + Metasploit module map
│   ├── executor.py         # the "Hand": runs exploits via MSF RPC
│   ├── result_analyzer.py  # inspects the resulting session
│   ├── bruteforce.py       # credential attacks
│   ├── postexploit.py      # post-exploitation intel + privesc hints
│   ├── mitre_map.py        # MITRE ATT&CK mapping
│   └── decision_loop.py    # recommends the next step
├── ai_service/
│   └── decision_engine.py  # the "Mind": local LLM assessment
├── frontend/               # two-pane dashboard (HTML/CSS/JS)
├── tests/                  # unit tests
├── start_kali.sh           # starts MSF RPC + the agent
├── start_windows.bat       # starts the backend
└── .env.example            # configuration template
```

---

## 🚀 Getting Started

> Pentivo is designed for an **isolated lab**. See *Safety & Responsible Use* below.

### 1. Clone & configure
```bash
git clone https://github.com/YusufSamra/Pentivo.git
cd Pentivo
cp .env.example .env     # then fill in your values
```

### 2. On the agent host (Kali)
```bash
pip install -r requirements.txt
./start_kali.sh          # starts the Metasploit RPC daemon + the agent (port 8001)
```

### 3. On the backend host
```bash
pip install -r requirements.txt
start_windows.bat        # starts the FastAPI backend (port 8000)
```

### 4. Open the dashboard
Open `frontend/dashboard.html` in your browser, enter your lab network (e.g. a `/24`), and
run recon. Pick a host, review the AI's recommendation, and approve an exploit to continue.

---

## 🔒 Safety & Responsible Use

Pentivo is built for **authorized testing in a controlled lab only**. Its safety model:

- **Network allowlist** — the agent refuses any target outside the configured lab subnet.
- **Read-only recon** — scanning and assessment never change the target.
- **Human approval gate** — no exploit runs without an explicit human decision.
- **Module whitelist** — the executor only runs modules from a pre-approved map.
- **Kill switch** — stop all active sessions and jobs instantly.
- **Audit logging** — every action is logged.

---

## 🗺️ Roadmap

- [x] Network pentest core (recon → decide → approve → exploit → analyze)
- [x] Post-exploitation & privilege-escalation detection
- [ ] Web pentest extension
- [ ] RAG: learning from public write-ups to inform decisions
- [ ] Localized reporting & compliance mapping

---

## ⚠️ Disclaimer

This tool is for **authorized, ethical security testing in controlled environments** only.
Running it against systems you do not own or have explicit written permission to test is illegal.
The author assumes no liability for misuse.

---

## 👤 Author

**Yusuf Samra** — graduation project.
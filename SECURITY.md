# Pentivo — Security & Data Handling

How Pentivo protects data, modeled on what commercial offensive-security platforms
(NodeZero, Pentera, Tenable) publish. Pentivo is a pentest tool, so it handles
sensitive data (targets, credentials, hashes) — this is how that data is kept safe.

## Encryption in transit (TLS)

All traffic between the dashboard, the backend, and the Kali agent should run over
**HTTPS/TLS 1.2+**, never plain HTTP, so credentials and findings can't be sniffed
on the wire.

Generate a certificate and run over TLS:

```bash
python gen_cert.py 192.168.243.10        # your backend's host/IP
uvicorn backend.main:app --host 0.0.0.0 --port 8000 \
    --ssl-keyfile certs/key.pem --ssl-certfile certs/cert.pem
```

Then set the backend URL in the dashboard Settings to `https://...`. For the Kali
agent, start it the same way (uvicorn with `--ssl-keyfile/--ssl-certfile`) and set
`KALI_AGENT_URL` to `https://...`.

- **Lab/dev:** the self-signed cert from `gen_cert.py` is fine.
- **Production:** replace it with a real CA certificate (Let's Encrypt or your
  internal CA). Self-signed certs should never be used for real client engagements.

## Encryption at rest

Findings and execution records live in a local SQLite database (`pentivo.db`).
For production:
- Put the database on an **encrypted volume** (BitLocker / LUKS / cloud disk
  encryption — AES-256), the simplest reliable option.
- Or use **SQLCipher** for database-level AES-256 encryption.
- Never commit `pentivo.db`, `.env`, `nvd_cache/`, or `logs/` to git (already
  covered by `.gitignore`).

## Credentials & loot

- Credentials found by brute force or looted from a shell are used in-session and
  are **not stored in plaintext** in the database (only the fact that an action ran
  and who the user was is recorded).
- Cracked hashes stay on your own machine for offline cracking — Pentivo never
  sends them anywhere.

## AI data handling (local vs cloud)

- **Local (Ollama)** keeps everything on your own machines — use it for sensitive
  or real client data.
- **Cloud (Azure)** is faster/stronger. Before any cloud call, the **sanitizer**
  (`ai_service/sanitizer.py`) masks IPs, hostnames, and secrets, then un-masks the
  reply — so raw target data doesn't leave your environment.
- For real client data on cloud, also rely on the provider's **Zero-Data-Retention
  / no-training** terms (Azure OpenAI supports this).
- Switch Local⇄Cloud live from the dashboard; nothing sensitive is sent in Local
  mode.

## Access control

- Every action that changes a target (exploit, brute force, privesc, pivot, kill)
  requires the **access key** (`PENTIVO_KEY`), sent as `X-Pentivo-Key`.
- The executor refuses any target outside the configured **network allowlist**
  (`ALLOWED_NETWORK_CIDR`) — a hard scope boundary.
- A **Kill Switch** stops activity immediately.
- **Next step for production:** real dashboard login with accounts + MFA (planned).

## Safety model

The AI only **decides and recommends** — a fixed, reviewable executor is the only
component that runs anything, only from an approved list, and only after a human
approves it. The AI never reaches the execution code.
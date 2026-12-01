#!/bin/bash
# Pentivo — Kali startup script
# Usage: bash start_kali.sh

cd ~/Pentivo
source .venv/bin/activate
git pull

if [ ! -f .env ]; then
    echo "[!] .env not found — create it (MSF_RPC_PASSWORD, MSF_RPC_PORT) and retry."
    exit 1
fi

echo "[*] Starting Metasploit RPC daemon..."
msfrpcd -P "$(grep MSF_RPC_PASSWORD .env | cut -d '=' -f2)" -a 127.0.0.1 -p 55553 &

echo "[*] Waiting for Metasploit RPC on port 55553..."
for i in $(seq 1 30); do
    if nc -z 127.0.0.1 55553; then
        echo "[+] Metasploit RPC is ready!"
        break
    fi
    sleep 1
done

echo "[*] Starting Pentivo Agent on port 8001..."
uvicorn pentest_engine.agent_main:app --host 0.0.0.0 --port 8001 --reload
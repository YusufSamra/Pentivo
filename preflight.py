#!/usr/bin/env python3
"""
Pentivo pre-flight check.
Run this BEFORE a test to confirm the pieces can talk to each other,
so you debug connectivity in 10 seconds instead of mid-test.

Usage:
    python preflight.py              # uses .env / defaults
    python preflight.py 192.168.243.5   # override the agent host quickly

Run it on the BACKEND machine (checks backend + agent reachability),
and/or on KALI (checks the agent + Metasploit RPC locally).
"""
import os
import sys

# --- load .env (simple, no dependency) so we match the backend's settings ---
def load_env(path=".env"):
    if not os.path.exists(path):
        return
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))

load_env()

BACKEND_URL   = os.getenv("BACKEND_URL", "http://127.0.0.1:8000").rstrip("/")
KALI_AGENT_URL = os.getenv("KALI_AGENT_URL", "http://localhost:8001").rstrip("/")
MSF_RPC_HOST  = os.getenv("MSF_RPC_HOST", "127.0.0.1")
MSF_RPC_PORT  = int(os.getenv("MSF_RPC_PORT", "55553"))
MSF_RPC_PASSWORD = os.getenv("MSF_RPC_PASSWORD")

# quick CLI override for the agent host (e.g. the Kali laptop's IP)
if len(sys.argv) > 1:
    KALI_AGENT_URL = f"http://{sys.argv[1]}:8001"

OK, BAD = "\033[92m\u2713\033[0m", "\033[91m\u2717\033[0m"

def check_http(name, url):
    try:
        import requests
        r = requests.get(url + "/health", timeout=5)
        if r.ok:
            print(f"  {OK} {name:<22} {url}  ({r.status_code})")
            return True
        print(f"  {BAD} {name:<22} {url}  -> HTTP {r.status_code}")
    except Exception as e:
        print(f"  {BAD} {name:<22} {url}  -> {type(e).__name__}: {e}")
    return False

def check_msf():
    if not MSF_RPC_PASSWORD:
        print(f"  {BAD} {'Metasploit RPC':<22} MSF_RPC_PASSWORD not set in .env")
        return False
    try:
        from pymetasploit3.msfrpc import MsfRpcClient
        client = MsfRpcClient(MSF_RPC_PASSWORD, server=MSF_RPC_HOST, port=MSF_RPC_PORT, ssl=True)
        n = len(client.modules.exploits)
        print(f"  {OK} {'Metasploit RPC':<22} {MSF_RPC_HOST}:{MSF_RPC_PORT}  ({n} exploits loaded)")
        return True
    except ImportError:
        print(f"  {BAD} {'Metasploit RPC':<22} pymetasploit3 not installed here (fine if this isn't the agent)")
    except Exception as e:
        print(f"  {BAD} {'Metasploit RPC':<22} {MSF_RPC_HOST}:{MSF_RPC_PORT}  -> {type(e).__name__}: {e}")
    return False

print("\nPentivo pre-flight\n" + "-" * 48)
results = [
    check_http("Backend API", BACKEND_URL),
    check_http("Kali agent", KALI_AGENT_URL),
    check_msf(),
]
print("-" * 48)
passed = sum(1 for r in results if r)
print(f"{passed}/3 checks passed.", "Ready to test." if passed == 3 else "Fix the \u2717 lines before testing.\n")
sys.exit(0 if passed == 3 else 1)
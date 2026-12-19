import os
from dotenv import load_dotenv

load_dotenv()

# --- Network ---
KALI_AGENT_URL = os.getenv("KALI_AGENT_URL", "http://localhost:8001")
PENTIVO_KEY = os.getenv("PENTIVO_KEY", "change-me")
# Shared secret between the backend and the Kali agent. The agent executes
# Metasploit, so it must never be reachable without this key. Defaults to
# PENTIVO_KEY so a single key works out of the box; set a separate AGENT_KEY
# in the agent's and backend's .env to split them.
AGENT_KEY = os.getenv("AGENT_KEY", "") or PENTIVO_KEY
ALLOWED_NETWORK_CIDR = os.getenv("ALLOWED_NETWORK_CIDR", "192.168.243.0/24")

# Which web origins may call the API from a browser. Default "*" keeps the
# dashboard working when opened directly as a file. To lock it down, set
# CORS_ALLOWED_ORIGINS to your dashboard's address, e.g.
# "http://localhost:8000,http://127.0.0.1:8000".
CORS_ALLOWED_ORIGINS = [
    o.strip() for o in os.getenv("CORS_ALLOWED_ORIGINS", "*").split(",") if o.strip()
] or ["*"]

# --- AI Service ---
# AI_MODE: "local" = Ollama, "azure" = Azure OpenAI
AI_MODE = os.getenv("AI_MODE", "local").lower()

OLLAMA_URL = os.getenv("OLLAMA_URL", "http://localhost:11434")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "qwen2.5:7b-instruct")


AZURE_ENDPOINT = os.getenv("AZURE_ENDPOINT", "")
AZURE_API_KEY = os.getenv("AZURE_API_KEY", "")
AZURE_DEPLOYMENT = os.getenv("AZURE_DEPLOYMENT", "")
AZURE_API_VERSION = os.getenv("AZURE_API_VERSION", "2024-10-21")

# --- NVD ---
NVD_API_KEY = os.getenv("NVD_API_KEY")

# --- Metasploit RPC ---
MSF_RPC_PASSWORD = os.getenv("MSF_RPC_PASSWORD")
MSF_RPC_PORT = int(os.getenv("MSF_RPC_PORT", "55553"))
MSF_RPC_HOST = os.getenv("MSF_RPC_HOST", "127.0.0.1")

# --- Timeouts (seconds) ---
PER_HOST_SCAN_TIMEOUT = int(os.getenv("PER_HOST_SCAN_TIMEOUT", "90"))
TIMEOUT_BUFFER = int(os.getenv("TIMEOUT_BUFFER", "60"))
EXECUTION_TIMEOUT = int(os.getenv("EXECUTION_TIMEOUT", "120"))


def backend_timeout_for(target_range: str) -> int:
    """حساب timeout ديناميكي حسب عدد الأجهزة بدل رقم ثابت."""
    host_count = len([t for t in target_range.split(",") if t.strip()])
    return (PER_HOST_SCAN_TIMEOUT * max(host_count, 1)) + TIMEOUT_BUFFER


SCAN_PORTS = os.getenv("SCAN_PORTS", "1-1000,1524,2049,2121,3632,5900,6000,6667,8009,8180,8787")
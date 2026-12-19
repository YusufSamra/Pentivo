"""Integration tests for the SAFETY BOUNDARY at the API layer.

Unit tests prove the allowlist *function* is correct. These tests prove the
*endpoints* actually call it — i.e. every endpoint that takes a target really
refuses an out-of-range one with HTTP 403, before touching Metasploit.

The last test (test_every_route_is_classified) is the important one for the
future: if someone adds a NEW endpoint and forgets to think about the guard,
this test fails until the new route is deliberately classified as either a
target endpoint (and added to the 403 checks) or an explicit non-target one.
That is what stops a forgotten guard from silently shipping.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest
from fastapi.testclient import TestClient

import pentest_engine.agent_main as agent
from pentest_engine.target_guard import is_target_allowed
from backend.config import AGENT_KEY

# raise_server_exceptions=False → a crash deep in the handler (e.g. no live
# Metasploit) becomes a 500 response instead of bubbling up, so we can tell a
# real 403 (guard rejected) apart from "the guard let it through and it failed later".
client = TestClient(agent.app, raise_server_exceptions=False)

# Every request to the agent must carry the shared key. These tests send it so
# they reach the allowlist guard; separate tests below prove the key is enforced.
AUTH = {"X-Pentivo-Key": AGENT_KEY}

# A genuinely public address (Google DNS): outside the lab allowlist AND not a
# private range, so it exercises both the allowlist guard and the pivot guard.
OUT_IP = "8.8.8.8"
OUT_CIDR = "8.8.8.0/24"
# A private subnet that is NOT the lab — a legitimate pivot destination.
PRIVATE_OTHER = "10.0.0.0/24"

# Sanity: our "outside" target really is outside the configured allowlist.
assert not is_target_allowed(OUT_IP), "test setup wrong: OUT_IP is inside the allowlist"

# Every endpoint that accepts an external target, with an OUT-OF-RANGE payload.
# Each MUST be refused with 403.
TARGET_ENDPOINTS = [
    ("/discover",          {"target_range": OUT_IP}),
    ("/enumerate",         {"host_range": OUT_IP}),
    ("/execute",           {"target": OUT_IP, "cve_id": "CVE-2011-2523"}),
    ("/exploit_with_creds",{"target": OUT_IP, "username": "admin"}),
    ("/bruteforce",        {"target": OUT_IP, "service": "ssh"}),
    ("/postexploit",       {"session_id": 1, "target": OUT_IP}),
    ("/loot",              {"session_id": 1, "target": OUT_IP}),
    ("/privesc_suggest",   {"session_id": 1, "target": OUT_IP}),
    ("/privesc_run",       {"session_id": 1, "module": "exploit/x", "target": OUT_IP}),
    ("/cred_reuse",        {"username": "admin", "hosts": [OUT_IP], "service": "ssh"}),
    ("/pivot",             {"session_id": 1, "subnet": OUT_CIDR}),
    ("/kerberoast",        {"dc_ip": OUT_IP, "domain": "lab.local", "username": "svc"}),
]

# Routes that legitimately take no external target (nothing to guard).
NON_TARGET_ENDPOINTS = {"/health", "/analyze_result", "/next_action", "/kill"}
# FastAPI's own auto-generated routes.
FRAMEWORK_ROUTES = {"/docs", "/docs/oauth2-redirect", "/openapi.json", "/redoc"}


@pytest.mark.parametrize("path,payload", TARGET_ENDPOINTS, ids=[e[0] for e in TARGET_ENDPOINTS])
def test_out_of_range_target_is_refused(path, payload):
    r = client.post(path, json=payload, headers=AUTH)
    assert r.status_code == 403, (
        f"{path} did NOT refuse an out-of-range target (got {r.status_code}). "
        f"This endpoint can reach targets outside the lab — the allowlist guard is missing."
    )


def test_guard_is_not_blanket_refusing():
    """An in-range target must NOT be 403 — proves the guard actually checks the
    value instead of refusing everything (which would make the tests meaningless)."""
    r = client.post("/bruteforce", json={"target": "192.168.243.50", "service": "ssh"}, headers=AUTH)
    assert r.status_code != 403, "in-range target was refused — the guard is over-blocking"


def test_pivot_allows_internal_subnet():
    """The pivot fix must still permit a legitimate internal (private) subnet."""
    r = client.post("/pivot", json={"session_id": 1, "subnet": PRIVATE_OTHER}, headers=AUTH)
    assert r.status_code != 403, "pivot refused a private subnet — the fix over-blocks"


def test_agent_rejects_request_without_key():
    """The executor must refuse any request that lacks the shared key — even an
    in-range target — so merely reaching port 8001 is not enough to run anything."""
    r = client.post("/execute", json={"target": "192.168.243.50", "cve_id": "CVE-2011-2523"})
    assert r.status_code == 401, f"agent accepted an unauthenticated request (got {r.status_code})"


def test_agent_rejects_wrong_key():
    r = client.post(
        "/bruteforce",
        json={"target": "192.168.243.50", "service": "ssh"},
        headers={"X-Pentivo-Key": "wrong-key"},
    )
    assert r.status_code == 401, "agent accepted a wrong key"


def test_health_is_open_without_key():
    """Liveness check stays reachable without the key."""
    assert client.get("/health").status_code == 200


def test_every_route_is_classified():
    """Future-proofing: every POST/GET route must be deliberately classified as a
    guarded target endpoint, a non-target endpoint, or a framework route. A new
    unclassified route fails here, forcing a decision about the guard."""
    tested = {p for p, _ in TARGET_ENDPOINTS}
    known = tested | NON_TARGET_ENDPOINTS | FRAMEWORK_ROUTES
    app_paths = {
        r.path for r in agent.app.routes
        if getattr(r, "methods", None) and r.methods & {"GET", "POST", "PUT", "DELETE"}
    }
    unclassified = app_paths - known
    assert not unclassified, (
        f"Unclassified route(s): {sorted(unclassified)}. "
        f"Add each to TARGET_ENDPOINTS (if it reaches a target — and it will then be "
        f"checked for the 403 guard) or to NON_TARGET_ENDPOINTS (if it takes no external target)."
    )
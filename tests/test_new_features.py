"""Offline unit tests for the features added this session (no MSF / network needed)."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from pentest_engine.vuln_db import lookup_local
from pentest_engine import service_detection as sd
from pentest_engine import msf_search


# ---------- local vulnerability DB ----------
def test_vuln_db_known_service():
    r = lookup_local("vsftpd 2.3.4", None, "ftp")
    assert any(c["cve_id"] == "CVE-2011-2523" for c in r)


def test_vuln_db_edge_device():
    r = lookup_local("FortiOS", None, "https")
    assert any(c["cve_id"] == "CVE-2024-21762" for c in r)


def test_vuln_db_unknown_is_empty():
    assert lookup_local("totally-unknown-xyz", None, "weird") == []


# ---------- service/port-based detection (flag-gated) ----------
def test_service_detection_flag_off():
    sd.SERVICE_BASED_DETECTION = False
    assert sd.detect_by_service("microsoft-ds", 445) == []


def test_service_detection_smb_when_on():
    sd.SERVICE_BASED_DETECTION = True
    try:
        cves = [c["cve_id"] for c in sd.detect_by_service("microsoft-ds", 445)]
        assert "CVE-2017-0144" in cves
    finally:
        sd.SERVICE_BASED_DETECTION = False


def test_service_detection_by_port_only():
    sd.SERVICE_BASED_DETECTION = True
    try:
        cves = [c["cve_id"] for c in sd.detect_by_service(None, 3389)]
        assert "CVE-2019-0708" in cves
    finally:
        sd.SERVICE_BASED_DETECTION = False


def test_service_detection_no_false_positive():
    sd.SERVICE_BASED_DETECTION = True
    try:
        assert sd.detect_by_service("http", 80) == []
    finally:
        sd.SERVICE_BASED_DETECTION = False


# ---------- Metasploit catalog lookup (rank + risk gating) ----------
class _FakeModules:
    def __init__(self, hits):
        self._hits = hits

    def search(self, term):
        return self._hits


class _FakeClient:
    def __init__(self, hits):
        self.modules = _FakeModules(hits)


def test_msf_search_picks_best_rank_and_excludes_dangerous():
    hits = [
        {"type": "exploit", "fullname": "exploit/windows/rdp/cve_2019_0708_bluekeep_rce", "rank": "manual"},
        {"type": "exploit", "fullname": "exploit/multi/http/struts2_content_type_ognl", "rank": "excellent"},
        {"type": "exploit", "fullname": "exploit/linux/misc/something_low", "rank": "low"},
    ]
    best = msf_search.best_module_for_cve(_FakeClient(hits), "CVE-2017-5638")
    assert best is not None
    assert best["module"] == "exploit/multi/http/struts2_content_type_ognl"


def test_msf_search_none_when_only_dangerous():
    hits = [{"type": "exploit", "fullname": "exploit/windows/smb/cve_2020_0796_smbghost", "rank": "good"}]
    assert msf_search.best_module_for_cve(_FakeClient(hits), "CVE-2020-0796") is None


def test_msf_search_rank_score_order():
    assert msf_search._rank_score("excellent") > msf_search._rank_score("good")
    assert msf_search._rank_score(600) >= msf_search._rank_score(400)


# ---------- report: attack narrative + fix scripts ----------
def test_attack_narrative_root():
    from backend.report_generator import _attack_narrative
    steps = _attack_narrative([
        {"host": "10.0.0.1", "cve_id": "CVE-2011-2523", "module": "exploit/x", "success": True, "is_root": True},
    ])
    assert steps and "ROOT" in steps[0]


def test_fix_script_known_and_default():
    from backend.report_generator import _fix_script
    assert "vsftpd" in _fix_script("CVE-2011-2523")["shell"]
    default = _fix_script("CVE-9999-0000", "nginx 1.2", "http")
    assert "nginx" in default["shell"]
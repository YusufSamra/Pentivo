from pentest_engine.mitre_map import mitre_for_cve, MITRE_MAP, MITRE_STEPS


def test_known_cve_returns_technique():
    t = mitre_for_cve("CVE-2011-2523")
    assert t is not None
    assert t["id"] == "T1190"
    assert t["name"] and t["tactic"]


def test_unknown_cve_returns_none():
    assert mitre_for_cve("CVE-0000-0000") is None


def test_eternalblue_is_lateral_movement():
    t = mitre_for_cve("CVE-2017-0144")
    assert t["tactic"] == "Lateral Movement"


def test_every_map_entry_well_formed():
    for cve, t in MITRE_MAP.items():
        assert t["id"].startswith("T")
        assert t["name"] and t["tactic"]


def test_general_steps_present():
    assert "scan" in MITRE_STEPS
    assert "enumerate" in MITRE_STEPS
    assert MITRE_STEPS["privilege_escalation"]["id"] == "T1068"
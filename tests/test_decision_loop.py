from pentest_engine.decision_loop import decide_next_action


def _ranked():
    return [
        {"cve_id": "CVE-A", "host": "10.0.0.1", "ready_to_execute": True},
        {"cve_id": "CVE-B", "host": "10.0.0.1", "ready_to_execute": True},
    ]


def test_root_moves_to_next_target():
    result = decide_next_action({"status": "success", "is_root": True}, _ranked(), 0)
    assert result["action"] == "execute_next"
    assert result["next_item"]["cve_id"] == "CVE-B"


def test_shell_not_root_asks_privesc():
    result = decide_next_action({"status": "success", "is_root": False}, _ranked(), 0)
    assert result["action"] == "privilege_escalation"


def test_failed_tries_next():
    result = decide_next_action({"status": "failed"}, _ranked(), 0)
    assert result["action"] == "execute_next"
    assert result["next_item"]["cve_id"] == "CVE-B"


def test_no_more_items_stops():
    result = decide_next_action({"status": "success", "is_root": True}, _ranked(), 1)
    assert result["action"] == "stop"


def test_unknown_status_stops():
    result = decide_next_action({"status": "weird"}, _ranked(), 0)
    assert result["action"] == "stop"
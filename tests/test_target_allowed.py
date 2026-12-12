from pentest_engine.postexploit import _find_privesc_hints


def test_root_is_detected_and_stops_early():
    hints = _find_privesc_hints({"id": "uid=0(root) gid=0(root) groups=0(root)"})
    assert len(hints) == 1
    assert "root" in hints[0].lower()


def test_nopasswd_sudo_flagged():
    hints = _find_privesc_hints({
        "id": "uid=1000(bob)",
        "sudo": "(ALL : ALL) NOPASSWD: /usr/bin/vim",
    })
    assert any("NOPASSWD" in h for h in hints)


def test_sudo_rights_flagged():
    hints = _find_privesc_hints({
        "id": "uid=1000(bob)",
        "sudo": "User bob may run the following commands on host:",
    })
    assert any("sudo rights" in h for h in hints)


def test_interesting_suid_flagged():
    hints = _find_privesc_hints({
        "id": "uid=1000(bob)",
        "suid": "/usr/bin/nmap\n/usr/bin/find\n/bin/ping",
    })
    suid_hint = next((h for h in hints if "SUID" in h), None)
    assert suid_hint is not None
    assert "nmap" in suid_hint
    assert "find" in suid_hint


def test_no_path_found():
    hints = _find_privesc_hints({"id": "uid=1000(bob)"})
    assert len(hints) == 1
    assert "No obvious" in hints[0]
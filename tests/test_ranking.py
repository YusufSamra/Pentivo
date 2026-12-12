from pentest_engine.ranking_engine import rank_assessments


def _item(cve_id, sev="High", ease="Easy", cvss=9.0):
    return {
        "cve_id": cve_id,
        "ai_severity": sev,
        "exploitability_estimate": ease,
        "cvss_score": cvss,
    }


def test_unscored_when_missing_ai_label():
    result = rank_assessments([{"cve_id": "CVE-X", "cvss_score": 9.0}])  # من غير ai_severity
    assert len(result["unscored"]) == 1
    assert len(result["ranked"]) == 0


def test_mapped_exploit_is_ready():
    result = rank_assessments([_item("CVE-2011-2523")])  # vsftpd — exploit
    assert result["ranked"][0]["ready_to_execute"] is True


def test_auxiliary_is_not_ready():
    result = rank_assessments([_item("CVE-2020-1938")])  # ghostcat — auxiliary
    assert result["ranked"][0]["ready_to_execute"] is False


def test_unmapped_cve_is_not_ready():
    result = rank_assessments([_item("CVE-9999-0000")])  # مش في القائمة
    assert result["ranked"][0]["ready_to_execute"] is False


def test_ranking_is_deterministic():
    items = [_item("CVE-2011-2523"), _item("CVE-9999-0000")]
    first = rank_assessments(items)["ranked"]
    second = rank_assessments(items)["ranked"]
    assert [x["priority_score"] for x in first] == [x["priority_score"] for x in second]


def test_module_presence_raises_priority():
    # identical inputs, only difference is whether a real exploit module exists
    mapped = rank_assessments([_item("CVE-2011-2523")])["ranked"][0]
    unmapped = rank_assessments([_item("CVE-9999-0000")])["ranked"][0]
    assert mapped["priority_score"] > unmapped["priority_score"]
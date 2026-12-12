from pentest_engine.bruteforce import generate_candidates


def test_empty_or_none_returns_empty():
    assert generate_candidates([]) == []
    assert generate_candidates(None) == []


def test_blank_and_whitespace_ignored():
    assert generate_candidates(["   ", ""]) == []


def test_name_produces_case_variants():
    out = generate_candidates(["ahmed"])
    assert "ahmed" in out
    assert "Ahmed" in out
    assert "AHMED" in out


def test_name_plus_year_patterns():
    out = generate_candidates(["ahmed", "2024"])
    assert "ahmed2024" in out      # name + full year
    assert "Ahmed@2024" in out     # Name @ full year
    assert "ahmed@24" in out       # name @ short year


def test_common_suffixes_applied():
    out = generate_candidates(["admin"])
    for suf in ["123", "@", "!", "2024"]:
        assert ("admin" + suf) in out


def test_two_names_combined():
    out = generate_candidates(["ahmed", "mohamed"])
    assert "ahmedmohamed" in out
    assert "AhmedMohamed" in out


def test_pure_number_passed_through():
    out = generate_candidates(["1998"])
    assert "1998" in out


def test_no_duplicates():
    out = generate_candidates(["ahmed", "ahmed"])
    assert len(out) == len(set(out))


def test_output_is_capped():
    big = [f"word{i}" for i in range(60)]
    assert len(generate_candidates(big)) <= 800
from webv.checks.dom_xss import candidates, payload


def test_candidates_cover_each_param_and_fragment():
    tests = candidates(["http://h/p?a=1&b=2"])
    wheres = [w for _, w, _ in tests]
    assert wheres == ["a", "b", "#fragment"]
    url_a, _, tok_a = tests[0]
    assert "b=2" in url_a and tok_a in url_a and "#" not in url_a
    assert tests[2][0].startswith("http://h/p?a=1&b=2#")
    assert len({t for *_, t in tests}) == 3  # unique token per test


def test_payload_contains_token():
    assert "alert('wvdabc')" in payload("wvdabc")

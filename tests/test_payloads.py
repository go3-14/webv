from webv.payloads import add_payload, builtin_payloads, load_payloads


def test_builtin_payloads_load_from_package_regardless_of_cwd(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    data = load_payloads(tmp_path / "missing.json")
    assert data["xss"] and data["sqli"]


def test_add_payload_writes_user_file_and_merges(tmp_path):
    user = tmp_path / "cfg" / "payloads.json"
    assert add_payload("xss", "<svg onload=alert(1)>", user_path=user)
    assert user.exists()
    merged = load_payloads(user)
    assert "<svg onload=alert(1)>" in merged["xss"]
    # built-ins still present and not duplicated
    for p in builtin_payloads()["xss"]:
        assert merged["xss"].count(p) == 1


def test_add_payload_rejects_unknown_type(tmp_path):
    assert not add_payload("nope", "x", user_path=tmp_path / "p.json")


def test_add_payload_never_overwrites_a_broken_user_file(tmp_path):
    user = tmp_path / "p.json"
    broken = '{"xss": ["<b>mine</b>",],}'  # a hand edit with a trailing comma
    user.write_text(broken)
    assert not add_payload("xss", "<i>new</i>", user_path=user)
    assert user.read_text() == broken

    user.write_text('{"xss": "not a list"}')
    assert not add_payload("xss", "<i>new</i>", user_path=user)


def test_malformed_user_file_falls_back_to_builtins(tmp_path):
    user = tmp_path / "p.json"
    user.write_text("{not json")
    assert load_payloads(user)["xss"] == builtin_payloads()["xss"]

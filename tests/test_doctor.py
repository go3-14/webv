import io

from webv.doctor import run_doctor


def _ok(h):
    h.send_response(200)
    h.end_headers()


def test_doctor_basic_setup_passes(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    out = io.StringIO()
    assert run_doctor(launch_browser=False, stream=out) == 0
    text = out.getvalue()
    assert "Python" in text and "httpx" in text and "nikto" in text and "0 problem(s)" in text


def test_doctor_flags_bad_config_and_auth(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "webv.toml").write_text('[scan]\nmode = "turbo"\n')
    (tmp_path / "auth.json").write_text('{"usrename": "typo"}')
    out = io.StringIO()
    assert run_doctor(launch_browser=False, stream=out) == 1
    text = out.getvalue()
    assert "FAIL webv.toml" in text and "FAIL auth file" in text and "usrename" in text


def test_doctor_checks_target_and_login(make_server, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)

    def login(h):
        h.send_response(401)
        h.end_headers()

    base = make_server({"/": _ok, "/login": login})
    (tmp_path / "auth.json").write_text(
        f'{{"login_url": "{base}/login", "username_field": "u", "password_field": "p", '
        f'"username": "a", "password": "b"}}')
    out = io.StringIO()
    assert run_doctor(base + "/", launch_browser=False, stream=out) == 1
    text = out.getvalue()
    assert "HTTP 200" in text and "FAIL login" in text


def test_doctor_unreachable_target(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    out = io.StringIO()
    assert run_doctor("http://127.0.0.1:9/", launch_browser=False, stream=out) == 1
    assert "not reachable" in out.getvalue()

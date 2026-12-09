import pytest

from webv.checks import check_names, select_checks


def _names(checks):
    return {c.name for c in checks}


def test_fast_mode_excludes_external_tools():
    names = _names(select_checks("fast"))
    assert "nikto" not in names and "nmap" not in names
    assert {"headers", "xss", "sqli"} <= names


def test_nmap_only_in_deep():
    assert "nmap" not in _names(select_checks("normal"))
    assert "nmap" in _names(select_checks("deep"))


def test_idor_is_opt_in():
    assert "idor" not in _names(select_checks("deep"))
    assert "idor" in _names(select_checks("deep", extra={"idor"}))


def test_only_and_skip():
    assert _names(select_checks("deep", only={"xss", "cors"})) == {"xss", "cors"}
    assert "xss" not in _names(select_checks("deep", skip={"xss"}))


def test_unknown_check_name_rejected():
    with pytest.raises(ValueError):
        select_checks("fast", only={"nope"})


def test_every_registered_check_has_unique_name():
    names = check_names()
    assert len(names) == len(set(names))

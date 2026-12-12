

def test_learn_try_points_at_the_lab(capsys):
    from webv.cli import main
    assert main(["learn", "xss", "--try"]) == 0
    out = capsys.readouterr().out
    assert "webv lab" in out and "/search?q=shoes" in out and "/safe/search" in out


def test_every_lab_challenge_has_a_learn_topic():
    from webv.knowledge_base import VULN_INFO
    from webv.lab import CHALLENGES
    from webv.learn import _TOPIC_ALIASES, lab_challenges_for
    for c in CHALLENGES:
        assert _TOPIC_ALIASES.get(c.topic) in VULN_INFO, c.topic
        assert c in lab_challenges_for(c.topic)


def test_learn_list_prints_every_lesson(capsys):
    from webv.cli import main
    from webv.learn import _TOPIC_ALIASES
    assert main(["learn", "list"]) == 0
    out = capsys.readouterr().out
    assert "Unknown topic" not in out
    for key in set(_TOPIC_ALIASES.values()):
        assert key in out
    assert "sqli" in out and "SQL Injection" in out

import json

import pytest

from attacktag.cli import demo_rules, main
from attacktag.model import load
from attacktag.rule import BadRule, Rule, parse, words

RULE = """
title: Password Store Copied With A Backup Tool
description: Spots someone copying the ntds.dit database to steal the passwords of a whole domain.
logsource: {category: process_creation, product: windows}
detection:
  selection:
    Image|endswith: '\\\\ntdsutil.exe'
    CommandLine|contains: [ntds, 'ac i']
  condition: selection
"""


@pytest.fixture(scope="module")
def model():
    return load()


def test_reads_a_rule_and_splits_words():
    r = parse(RULE)
    assert r.title.startswith("Password") and "ntdsutil.exe" in r.logic and r.tags == []
    assert {"script", "block", "text", "=scriptblocktext"} <= set(words("ScriptBlockText"))
    assert parse(RULE + "tags: [attack.credential_access, attack.T1003.003]").tags == ["t1003.003"]


@pytest.mark.parametrize("text", ["", "just words", "- a\n- b", "a: [1", "name: x"])
def test_refuses_what_is_not_a_rule(text):
    with pytest.raises(BadRule):
        parse(text)


def test_suggests_three_with_names_and_like_rules_that_carry_the_technique(model):
    a = model.suggest(parse(RULE))
    assert a.top[0].id == "t1003" and a.top[0].name == "OS Credential Dumping" and a.sure
    assert len(a.top) == 3
    for s in a.top:
        for _, r in s.rules:
            assert r["author"] and any(t.split(".")[0] == s.id for t in r["tags"])


def test_hard_case_no_title_or_description(model):
    # Only the detection part is left, with nothing in plain words about the attack.
    r = parse(RULE)
    s, _, kind = model.scores(Rule("untitled", "", r.logic, []))
    assert kind == "logic" and "t1003" in [t.id for t in model.suggest(Rule("untitled", "", r.logic, [])).top]


def test_says_unsure_on_words_that_say_nothing(model):
    assert not model.suggest(Rule("x", "zzzz qqqq", "", [])).sure
    assert not model.suggest(Rule("x", "Suspicious activity", "", [])).sure


def test_no_shipped_rule_is_newer_than_the_set_aside_ones(model):
    assert max(r["date"] for r in model.rules) <= min(r["date"] for r, _ in demo_rules())
    assert not {r["id"] for r in model.rules} & {r["id"] for r, _ in demo_rules()}


def test_cli(tmp_path, capsys):
    p = tmp_path / "a.yml"
    p.write_text(RULE)
    assert main(["suggest", str(p), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)[0]["suggestions"][0]["id"] == "T1003"
    assert main(["check", str(tmp_path)]) == 1 and "no technique" in capsys.readouterr().out
    p.write_text(RULE + "tags: [attack.t1003.003]")
    assert main(["check", str(tmp_path)]) == 0
    p.write_text(RULE + "tags: [attack.t1496]")
    assert main(["check", str(tmp_path)]) == 1 and "T1496, which is not among" in capsys.readouterr().out
    (tmp_path / "b.yml").write_text("a: [")
    assert main(["suggest", str(tmp_path / "b.yml")]) == 2
    assert main(["suggest", "--text", "Mimikatz dumped passwords from LSASS memory"]) == 0
    assert "T1003" in capsys.readouterr().out
    assert main(["check", str(tmp_path / "none")]) == 2

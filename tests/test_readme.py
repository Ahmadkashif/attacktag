import re
from pathlib import Path

ROOT = Path(__file__).parents[1]


def test_tables_match_the_scored_run():
    part, got = None, {}
    for s in (ROOT / "study/result.txt").read_text().splitlines():
        m = re.match(r"(.+?)\s+first\s+\d+\s+([\d.]+%)\s+top three\s+\d+\s+([\d.]+%)", s)
        if m:
            got[part, m[1]] = m.groups()[1:]
        elif s:
            part = s
    readme = (ROOT / "README.md").read_text()
    page = (ROOT / "src/attacktag/page.py").read_text()
    for name, key in {"**attacktag**": ("whole rule", "attacktag"), "Linear SVM on the same words": ("whole rule", "linear SVM"), "Copy the 20 most similar rules": ("whole rule", "copy 20 most similar rules"),
                      "Copy the 10 most similar rules": ("whole rule", "copy 10 most similar rules"), "Always the commonest": ("whole rule", "always the commonest"), "Detection part only, attacktag": ("detection part only", "attacktag"),
                      "Detection part only, linear SVM": ("detection part only", "linear SVM"), "Title only, attacktag": ("title only", "attacktag")}.items():
        assert "| {} | {} | {} |".format(name, *got[key]) in readme
        if key[0] == "whole rule" and "10" not in name:
            assert "<td>{}</td><td>{}</td>".format(*got[key]) in page

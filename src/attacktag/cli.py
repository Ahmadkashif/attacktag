"""attacktag suggest RULE.yml | attacktag check FOLDER | attacktag demo"""
import argparse
import json
import sys
from importlib.resources import files
from pathlib import Path

from . import page
from .model import load
from .rule import BadRule, Rule, parse


def show(rule, a):
    out = [rule.title, "  " + (f"Fairly sure. About {a.chance:.0%} likely that the first is right." if a.sure else f"UNSURE. The first is only about {a.chance:.0%} likely to be right, so read all three.")]
    for i, s in enumerate(a.top, 1):
        out.append(f"  {i}. {s.id.upper()} {s.name}")
        out += [f"       like: {r['title']} (by {r['author']})" for _, r in s.rules[:2]]
    return "\n".join(out)


def as_json(name, rule, a):
    return {"file": name, "title": rule.title, "tags": rule.tags, "sure": a.sure, "chance": round(a.chance, 3),
            "suggestions": [{"id": s.id.upper(), "name": s.name, "score": round(s.score, 3), "like": [{"title": r["title"], "author": r["author"], "rule": r["path"], "tags": r["tags"]} for _, r in s.rules]} for s in a.top]}


def demo_rules():
    d = json.loads(files("attacktag").joinpath("data/demo.json").read_text(encoding="utf-8"))
    return [(r, Rule(r["title"], r["about"], r["logic"], r["tags"])) for r in d]


def main(argv=None):
    ap = argparse.ArgumentParser(prog="attacktag", description="Suggests the MITRE ATT&CK technique for a detection rule.")
    sub = ap.add_subparsers(dest="do", required=True)
    s = sub.add_parser("suggest", help="three techniques for a Sigma rule, or for a line of text")
    s.add_argument("rule", nargs="*", help="Sigma rule files")
    s.add_argument("--text", help="the name or message of an alarm, in place of a rule")
    s.add_argument("--json", action="store_true")
    c = sub.add_parser("check", help="list rules with no technique, or with one that looks out of place")
    c.add_argument("path", help="a folder of Sigma rules")
    d = sub.add_parser("demo", help="run on a few real rules and write demo/index.html")
    d.add_argument("--out", default="demo/index.html")
    a = ap.parse_args(argv)
    if a.do == "suggest" and not a.rule and not (a.text or "").strip():
        ap.error("give a rule file, or --text")
    model = load()
    if a.do == "demo":
        got = [(r, rule, model.suggest(rule)) for r, rule in demo_rules()]
        for r, rule, ans in got:
            print(show(rule, ans))
            print(f"  Its writer chose: {', '.join(t.upper() for t in rule.tags)}\n")
        out = Path(a.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(page.render(got), encoding="utf-8")
        print(f"Page: {out}")
        return 0
    if a.do == "check":
        paths = sorted(p for e in ("*.yml", "*.yaml") for p in Path(a.path).rglob(e))
        if not paths:
            print(f"attacktag: no .yml files in {a.path}", file=sys.stderr)
            return 2
    else:
        paths = [Path(p) for p in a.rule]
    rules, bad = [("text", Rule(a.text, a.text, "", []))] if a.do == "suggest" and a.text else [], 0
    for p in paths:
        try:
            rules.append((str(p), parse(p.read_text(encoding="utf-8"))))
        except (BadRule, OSError, UnicodeDecodeError) as e:
            print(f"attacktag: {p}: {e}", file=sys.stderr)
            bad = 2
    if a.do == "suggest":
        got = [(n, r, model.suggest(r)) for n, r in rules]
        print(json.dumps([as_json(*g) for g in got], indent=1, ensure_ascii=False) if a.json else "\n\n".join(show(r, x) for _, r, x in got))
        return bad
    odd = 0
    for name, r in rules:
        x = model.suggest(r)
        has = {t.split(".")[0] for t in r.tags}
        first = f"{x.top[0].id.upper()} {x.top[0].name}" + ("" if x.sure else " (unsure)")
        if not has:
            print(f"{name}: no technique. Suggested: {first}")
        elif x.sure and not has & {t.id for t in x.top}:
            print(f"{name}: has {', '.join(t.upper() for t in r.tags)}, which is not among the top three. First: {first}")
        else:
            continue
        odd += 1
    print(f"{len(rules)} rules read, {odd} to look at.")
    return bad or int(odd > 0)


if __name__ == "__main__":
    sys.exit(main())

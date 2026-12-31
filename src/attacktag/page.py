"""One self-contained web page: each rule, three suggestions with the rules that support them, and what the writer chose."""
from html import escape

from .rule import Rule

RULES = "https://github.com/SigmaHQ/sigma/blob/552f3fee420ef232a8e5790c4fae591847e32347/"
CSS = """
*{box-sizing:border-box}body{margin:0;background:#f7e6e1;color:#3d0d18;font:17px/1.5 'Trebuchet MS','Lucida Grande','Segoe UI',sans-serif}main{max-width:980px;margin:auto;padding:40px 22px 60px}
h1{font-size:44px;line-height:1.08;margin:0 0 12px;max-width:17em}h2{font-size:23px;line-height:1.25;margin:0 0 6px}p{margin:0 0 12px;max-width:68ch}a{color:inherit}
article{background:#fffaf8;border-radius:14px;padding:22px 24px;margin:0 0 18px}.say{font-weight:700}.say.un{font-weight:400;font-style:italic}
ol{list-style:none;margin:12px 0;padding:0}ol>li{display:grid;grid-template-columns:86px 1fr;gap:4px 14px;padding:11px 0;border-top:1px solid #e6c8c0}.id{font-weight:700;font-variant-numeric:tabular-nums}
.hit{background:#0c6b5e;color:#fff;border-radius:6px;padding:1px 9px;font-size:14px;margin-left:8px;white-space:nowrap}.like{font-size:15px;color:#74424c;overflow-wrap:anywhere}
.end{margin:0}table{border-collapse:collapse;width:100%;font-size:16px}td,th{padding:8px 6px;border-top:1px solid #e6c8c0;text-align:right}td:first-child,th:first-child{text-align:left}.me{font-weight:700}
footer{font-size:14px;color:#74424c}@media(max-width:600px){h1{font-size:33px}main{padding:24px 12px 40px}article{padding:16px 14px}ol>li{grid-template-columns:1fr}}
"""
REAL = """<article><h2>How often it is right</h2><p>I kept the 576 newest rules aside, froze the code, and scored it once. A suggestion counts as right if the rule's writer chose it.</p>
<table><tr><th>Method</th><th>First suggestion</th><th>In the top three</th></tr><tr class="me"><td>attacktag</td><td>49.3%</td><td>70.5%</td></tr><tr><td>Linear SVM, a standard trained model</td><td>47.9%</td><td>66.7%</td></tr>
<tr><td>Copy the 20 most similar rules</td><td>44.1%</td><td>64.4%</td></tr><tr><td>Always the commonest</td><td>13.7%</td><td>29.9%</td></tr></table>
<p class="end" style="margin-top:12px">When it said it was fairly sure, its first suggestion was right 68.6% of the time. Otherwise it was right 35.9% of the time.</p></article>"""


def block(info, rule: Rule, answer):
    chosen = {t.split(".")[0] for t in rule.tags}
    rows = []
    for s in answer.top:
        like = "".join(f'<div class="like">Like <a href="{escape(RULES + r["path"])}">{escape(r["title"])}</a>, by {escape(r["author"])}</div>' for _, r in s.rules[:2]) or '<div class="like">No known rule is close. This rests on MITRE\'s description.</div>'
        hit = '<span class="hit">writer\'s choice</span>' if s.id in chosen else ""
        rows.append(f'<li><span class="id">{s.id.upper()}</span><div><b>{escape(s.name)}</b>{hit}{like}</div></li>')
    say = f'<p class="say">Fairly sure: about {answer.chance:.0%} likely that the first is right.</p>' if answer.sure else f'<p class="say un">Unsure: the first is only about {answer.chance:.0%} likely to be right.</p>'
    missed = "" if chosen & {s.id for s in answer.top} else " None of the three matches."
    return f'<article><h2><a href="{escape(RULES + info["path"])}">{escape(rule.title)}</a></h2><p class="like">by {escape(info["author"])}</p>{say}<ol>{"".join(rows)}</ol><p class="end">The writer chose {", ".join(t.upper() for t in rule.tags)}.{missed}</p></article>'


def render(got):
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>attacktag</title><style>{CSS}</style></head><body><main>
<h1>Which attack is this alarm about?</h1><p>Security teams label each alarm rule with a technique from MITRE ATT&amp;CK, a public list of attackers' tricks. attacktag suggests three, and shows the existing rules that point to each.</p>
<p>These five are real rules, newer than any it learnt from. They were picked by a random draw before scoring, so its misses are here too.</p>
{"".join(block(*g) for g in got)}{REAL}
<footer><p>Rules from <a href="https://github.com/SigmaHQ/sigma">SigmaHQ</a> under the <a href="https://github.com/SigmaHQ/Detection-Rule-License">Detection Rule License 1.1</a>, with their authors named. © 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation. ATT&amp;CK is a registered trademark of The MITRE Corporation. This tool is not made or endorsed by either.</p></footer></main></body></html>"""

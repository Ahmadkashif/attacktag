# attacktag

Security alarms are easier to act on when you know which attacker's trick they point to, but someone has to label every alarm rule by hand. attacktag reads a Sigma detection rule, suggests three MITRE ATT&CK techniques, shows the existing rules that point to each, and says when it is unsure.

![The demo page, on five real rules](demo/screenshot.png)

## Quick start

```
uv run attacktag demo                              # five real rules, works offline, writes demo/index.html
uv run attacktag suggest rule.yml                  # three techniques for a rule (add --json for scripts)
uv run attacktag suggest --text "Mimikatz dumped passwords from LSASS memory"
uv run attacktag check rules/                      # lists rules with no technique, or with one that looks out of place
```

`check` exits with 1 when there is something to look at, so it can run in a build.

## How it works

1. It splits the title, description and detection part into words. Rare words count more.
2. It compares the rule with 2,301 older Sigma rules. Rules that look alike vote for their techniques, with weights learnt by a small ridge fit.
3. It adds how well the words match MITRE's own description of each technique.
4. A small second fit turns the scores into a chance that the first suggestion is right. Below 50% it says "unsure". With fewer than three known words it is never sure.

It needs no network and no maths library to run.

## Measured results

The 576 newest rules (31 August 2023 to 1 July 2026) were set aside. The code was frozen, then scored once. A suggestion is right if it is a main technique the rule's writer chose. Sub-techniques count as their main technique.

| Whole rule | First suggestion | In the top three |
|---|---|---|
| **attacktag** | 49.3% | 70.5% |
| Linear SVM on the same words | 47.9% | 66.7% |
| Copy the 20 most similar rules | 44.1% | 64.4% |
| Copy the 10 most similar rules | 42.7% | 60.6% |
| Always the commonest | 13.7% | 29.9% |

Against the SVM, the lead in the top three is 3.8 points (95% range 1.2 to 6.6). The lead on the first suggestion is 1.4 points, which could be chance (range -1.6 to 4.3).

| With less to go on | First suggestion | In the top three |
|---|---|---|
| Detection part only, attacktag | 35.9% | 53.8% |
| Detection part only, linear SVM | 37.3% | 53.0% |
| Title only, attacktag | 43.1% | 59.9% |

When it said it was fairly sure (236 of 576 rules), its first suggestion was right 68.6% of the time. When it said it was unsure, 35.9%.

Before the plan was written, a first look at this data had already reported totals for three simple methods on the same newest rules. See [study/PLAN.md](study/PLAN.md).

## Limits

- About three rules in ten get no right answer in the top three. A person should make the choice.
- "Right" means "what the writer chose". A rule can fit several techniques, so some misses may be fair suggestions.
- With only the detection part it does no better than the SVM, and it is too confident: it claimed 46.3% on average and was right on 35.9%.
- It got worse on newer rules. On the older rules used to choose the method it had 59.9% first and 74.4% in the top three.
- It knows 154 main techniques and never suggests a sub-technique. For 8 of the 576 rules it could not have been right.
- `--text` was tested on rule titles, not on real alarm messages.
- It reads Sigma rules only. The rules it learnt from are mostly about Windows.

## Data sources

Sigma rules by the [SigmaHQ](https://github.com/SigmaHQ/sigma) community, under the Detection Rule License 1.1. Technique names and descriptions from [MITRE ATT&CK](https://attack.mitre.org). Both are in this repo in processed form. See [DATA_LICENSES.md](DATA_LICENSES.md).

© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation. This project is not made or endorsed by MITRE or SigmaHQ.

MIT licence for the code. The data keeps its own licences.

# Data and licences

## Sigma rules

- Source: https://github.com/SigmaHQ/sigma/releases, file `sigma_all_rules.zip`, release dated 2026-07-09, commit 552f3fee420ef232a8e5790c4fae591847e32347
- Licence: Detection Rule License 1.1, https://github.com/SigmaHQ/Detection-Rule-License. It allows people "to deal in the Rules without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Rules". It asks that authors stay named, with a link and the licence. Full text: [licenses/SIGMA-DRL-1.1.md](licenses/SIGMA-DRL-1.1.md)
- Fetched on 31 December 2026, by one download.
- In this repo: **yes, changed**. `src/attacktag/data/rules.json.gz` has the title, description, author, date, path, technique tags and detection words of the 2,301 oldest tagged rules. `demo.json` has five newer ones. Each rule keeps its author, and its path leads to the original in the repository above.

## MITRE ATT&CK

- Source: https://github.com/mitre/cti, file `enterprise-attack/enterprise-attack.json`
- Terms: https://attack.mitre.org/resources/legal-and-branding/terms-of-use/. "The MITRE Corporation (MITRE) hereby grants you a non-exclusive, royalty-free license to use ATT&CK® for research, development, and commercial purposes", if the copyright line and the licence are kept in any copy. Full text: [licenses/MITRE-ATTACK.txt](licenses/MITRE-ATTACK.txt)
- Fetched on 31 December 2026, by one download.
- In this repo: **yes, in part**. `src/attacktag/data/techniques.json.gz` has the names and descriptions of 154 techniques and their sub-techniques, without the citations.

© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.

## Repeat the fit and the score

Put the zip at `data/sigma/all.zip` and the JSON file at `data/attack.json`. With numpy, scipy and scikit-learn installed, run:

```
PYTHONPATH=src python3 scripts/fit.py
PYTHONPATH=src:scripts python3 study/score.py
```

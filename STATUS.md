# Status: done

- Test output: `12 passed`, with the time in the last line of `uv run pytest -q`
- Demo: `uv run attacktag demo`

| Criterion | Evidence |
|---|---|
| 1. Three techniques with support | `test_suggests_three_with_names_and_like_rules_that_carry_the_technique` |
| 2. Says when unsure | `test_says_unsure_on_words_that_say_nothing`; `study/result.txt`: 68.6% right when sure, 35.9% when not |
| 3. Less to go on | `test_hard_case_no_title_or_description`, `test_cli`; scores in `study/result.txt` |
| 4. `check` | `test_cli` |
| 5. Scored once | `study/PLAN.md`, `study/frozen.sha256`, `study/result.txt` |
| 6. Order in time | `test_no_shipped_rule_is_newer_than_the_set_aside_ones` |
| 7. Offline demo | `demo/index.html`, viewed at 1100 and 500 pixels wide |

## Known gaps

- Three rules in ten get no right answer in the top three.
- With only the detection part it is no better than a linear SVM, and too confident.
- Totals for three simple methods on the newest rules were known before the plan was written.
- How often `check` is wrong was not measured.
- `--text` was not tested on real alarm messages.

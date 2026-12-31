# attacktag

**User:** a person who writes or looks after detection rules and has to label them.

## Criteria

1. For a Sigma rule it gives three techniques with names, and for each the closest known rules with that technique, with their authors.
2. It says when it is unsure, and it is right clearly more often when it says it is sure.
3. It works on a rule with no title or description, and on a line of text.
4. `check` finds rules with no technique, or with one far from the suggestions, and its exit code fits a build.
5. It is scored once on the newest fifth of the rules, against a trained model and simple methods.
6. No rule it learnt from is newer than the rules it is scored on.
7. The demo runs offline in under a minute on real rules picked at random.

## Out of scope

Sub-techniques, other rule formats, reading live alarms, and writing the label into the rule.

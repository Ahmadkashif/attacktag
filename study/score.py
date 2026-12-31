"""Score on the newest 20% of rules, which were set aside. Needs numpy, scipy and scikit-learn.

    PYTHONPATH=src:scripts python3 study/score.py
"""
import sys
from collections import Counter

import numpy as np
from scipy import sparse
from sklearn.multiclass import OneVsRestClassifier
from sklearn.svm import LinearSVC

from attacktag.model import load
from attacktag.rule import Rule
from common import parts, techniques, truth
from fit import Fit

first, choose, new = parts()
if "--dry" in sys.argv:                 # a trial on older rules, to check that this file runs
    new = choose
old = first + choose
used = set().union(*map(truth, old))
fit, model = Fit(old, techniques(used)), load()
ids = fit.ids
assert ids == model.ids and [r["id"] for r in old] == [r["id"] for r in model.rules]
as_rule = {"full": lambda r: Rule(r["title"], r["about"], r["logic"], []), "logic": lambda r: Rule(r["title"], "", r["logic"], []), "text": lambda r: Rule(r["title"], r["title"], "", [])}


def spaces(rs):
    from collections import Counter as C

    from attacktag.rule import words
    from fit import matrix
    return matrix(fit.sa, [C(words(r["about"])) for r in rs]), matrix(fit.sb, [C(words(r["logic"])) for r in rs])


def tops(S):
    return [[ids[j] for j in o] for o in (-S).argsort(1, kind="stable")[:, :3]]


def copy(S, k):
    out = np.zeros((len(S), len(ids)))
    for i, s in enumerate(S):
        o = (-s).argsort(kind="stable")[:k]
        out[i] = s[o] @ fit.Y[o]
    return out


def svm(X, Z):
    return OneVsRestClassifier(LinearSVC(C=1)).fit(X, fit.Y.astype(int)).decision_function(Z)


def line(name, T):
    a = [t[0] in truth(r) for t, r in zip(T, new)]
    b = [bool(set(t) & truth(r)) for t, r in zip(T, new)]
    print(f"{name:34s} first {sum(a):3d} {np.mean(a):6.1%}   top three {sum(b):3d} {np.mean(b):6.1%}")
    return np.array(a), np.array(b)


print(len(old), "older rules up to", old[-1]["date"], "|", len(new), "set-aside rules from", new[0]["date"], "to", new[-1]["date"])
print("set-aside rules whose techniques are all missing from the older rules:", sum(not truth(r) & used for r in new))
A, B = spaces(new)
got = {}
print("\nwhole rule")
answers = {k: [model.suggest(f(r)) for r in new] for k, f in as_rule.items()}
got["full"] = line("attacktag", [[s.id for s in a.top] for a in answers["full"]])
rival = line("linear SVM", tops(svm(sparse.hstack([fit.A, fit.B]).tocsr(), sparse.hstack([A, B]).tocsr())))
line("linear SVM, title and description", tops(svm(fit.A, A)))
line("copy 10 most similar rules", tops(copy((A @ fit.A.T).toarray(), 10)))
line("copy 20 most similar rules", tops(copy((A @ fit.A.T).toarray(), 20)))
top = [t for t, _ in Counter(t for r in old for t in truth(r)).most_common(3)]
line("always the commonest", [top] * len(new))
print("\ndetection part only")
got["logic"] = line("attacktag", [[s.id for s in a.top] for a in answers["logic"]])
line("linear SVM", tops(svm(fit.B, B)))
line("copy 10 most similar rules", tops(copy((B @ fit.B.T).toarray(), 10)))
print("\ntitle only")
got["text"] = line("attacktag", [[s.id for s in a.top] for a in answers["text"]])
print("\nsure or unsure")
for kind, a in answers.items():
    s, one = np.array([x.sure for x in a]), got[kind][0]
    p = np.array([x.chance for x in a])
    print(f"{kind:6s} sure on {s.sum()} ({s.mean():.1%}), first right on {one[s].sum()} of them ({one[s].mean():.1%}). Unsure: {one[~s].sum()} of {(~s).sum()} ({one[~s].mean():.1%}). Said on average {p.mean():.1%}, was right {one.mean():.1%}")
rng = np.random.default_rng(0)
i = rng.integers(0, len(new), (5000, len(new)))
for n, k in (("first", 0), ("top three", 1)):
    d = got["full"][k].astype(int) - rival[k].astype(int)
    lo, hi = np.percentile(d[i].mean(1), [2.5, 97.5])
    print(f"attacktag less linear SVM, {n}: {d.mean():+.1%} (95% range {lo:+.1%} to {hi:+.1%})")

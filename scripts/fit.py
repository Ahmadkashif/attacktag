"""Learn the weights from rules, and write the package data. Needs numpy and scipy.

    PYTHONPATH=src python3 scripts/fit.py
"""
import gzip
import json
from array import array
from collections import Counter
from pathlib import Path

import numpy as np
from scipy import sparse

from attacktag.model import LOGIC, MITRE, Space, load
from attacktag.rule import words
from common import parts, techniques, truth

RIDGE = 0.1


def matrix(space, texts):
    at = {w: i for i, w in enumerate(space.idf)}
    row, col, val = [], [], []
    for i, t in enumerate(texts):
        for w, x in space.vector(t).items():
            row.append(i), col.append(at[w]), val.append(x)
    return sparse.csr_matrix((val, (row, col)), (len(texts), len(at)))


class Fit:
    def __init__(self, train, tech):
        self.train, self.tech, self.ids = train, tech, list(tech)
        c = lambda key, rs: [Counter(words(r[key])) for r in rs]
        self.c = c
        self.sa, self.sb = Space(c("about", train)), Space(c("logic", train))
        self.A, self.B = matrix(self.sa, c("about", train)), matrix(self.sb, c("logic", train))
        tt = [Counter(words(t["text"])) for t in tech.values()]
        self.sm = Space(tt)
        self.M = matrix(self.sm, tt)
        self.Y = np.array([[t in truth(r) for t in self.ids] for r in train], float)
        a, b = (self.A @ self.A.T).toarray(), (self.B @ self.B.T).toarray()
        solve = lambda K: np.linalg.solve(K**2 + RIDGE * np.eye(len(K)), self.Y)
        self.w = {"full": solve((a + LOGIC * b) / (1 + LOGIC)), "logic": solve(b)}

    def scores(self, rs, kind):
        """Scores, and how alike the closest known rule is. "text" uses only the title."""
        if kind == "text":
            rs = [{**r, "about": r["title"], "logic": ""} for r in rs]
        b = (matrix(self.sb, self.c("logic", rs)) @ self.B.T).toarray()
        if kind != "logic":
            b = ((matrix(self.sa, self.c("about", rs)) @ self.A.T).toarray() + LOGIC * b) / (1 + LOGIC)
        text = [Counter(words((r["about"] + " " if kind != "logic" else " ") + r["logic"])) for r in rs]
        return b**2 @ self.w["logic" if kind == "logic" else "full"] + MITRE * (matrix(self.sm, text) @ self.M.T).toarray(), b.max(1)


def seen(S, closest):
    s = -np.sort(-S, axis=1)
    return np.c_[np.ones(len(S)), s[:, 0], s[:, 0] - s[:, 1], closest]


def curve(S, closest, right):
    """A small logistic fit: the chance that the first suggestion is right."""
    X, w = seen(S, closest), np.zeros(4)
    for _ in range(50):
        p = 1 / (1 + np.exp(-X @ w))
        w += np.linalg.solve((X * (p * (1 - p))[:, None]).T @ X + 1e-3 * np.eye(4), X.T @ (right - p) - 1e-3 * w)
    return [round(float(x), 4) for x in w]


def rate(S, ids, rs):
    o = (-S).argsort(1)[:, :5]
    h = np.array([[ids[j] in truth(r) for j in row] for r, row in zip(rs, o)])
    return h[:, 0], h[:, :3].any(1)


def main():
    first, choose, _ = parts()
    used = lambda rs: set().union(*map(truth, rs))
    trial = Fit(first, techniques(used(first)))
    curves = {}
    for kind in ("full", "logic", "text"):
        S, near = trial.scores(choose, kind)
        one, three = rate(S, trial.ids, choose)
        curves[kind] = curve(S, near, one.astype(float))
        p = 1 / (1 + np.exp(-seen(S, near) @ curves[kind]))
        print(f"{kind}: first {one.mean():.3f}, top three {three.mean():.3f}. Sure on {np.mean(p >= .5):.3f}, then first {one[p >= .5].mean():.3f}, otherwise {one[p < .5].mean():.3f}")
    old = first + choose
    fit = Fit(old, techniques(used(old)))
    out = Path("src/attacktag/data")
    zipped = lambda name, b: (out / name).write_bytes(gzip.compress(b, 9, mtime=0))
    steps = {}
    for kind, w in fit.w.items():
        steps[kind] = float(np.abs(w).max() / 32000)
        # Tiny weights are set to zero, which makes the file much smaller.
        zipped(f"{kind}.bin.gz", array("h", np.where(np.abs(w) < 0.004, 0, np.round(w / steps[kind])).astype(int).ravel().tolist()).tobytes())
    zipped("rules.json.gz", json.dumps({"rules": old, "steps": steps, "curves": curves}, ensure_ascii=False).encode())
    zipped("techniques.json.gz", json.dumps(fit.tech, ensure_ascii=False).encode())
    m = load(out)
    from attacktag.rule import Rule
    for kind in ("full", "logic", "text"):
        big, _ = fit.scores(old[-5:], kind)
        for r, row in zip(old[-5:], big):
            got = m.scores(Rule(r["title"], {"full": r["about"], "logic": "", "text": r["title"]}[kind], "" if kind == "text" else r["logic"], []))[0]
            assert np.abs(np.array(got) - row).max() < 0.05, np.abs(np.array(got) - row).max()
    print(len(old), "rules,", len(fit.ids), "techniques,", {f.name: f.stat().st_size for f in out.glob("*.gz")})


if __name__ == "__main__":
    main()

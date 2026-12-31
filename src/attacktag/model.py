"""Suggest techniques: rules that look alike vote, with weights learnt from older rules, and MITRE's own description of each technique adds to it."""
import gzip
import json
import math
from array import array
from collections import Counter, defaultdict
from dataclasses import dataclass
from functools import cached_property
from importlib.resources import files

LOGIC = 0.35            # weight of the detection part against title and description
MITRE = 0.6             # weight of MITRE's description
SURE = 0.5              # below this chance the tool says it is unsure
FEW = 3                 # with fewer known words than this it is never sure
THIN = 0.35             # the most it then claims; about how often unsure first suggestions were right


class Space:
    """Word weights: rare words count more, and each text has length one."""

    def __init__(self, texts):
        seen = Counter()
        for t in texts:
            seen.update(t.keys())
        n = len(texts)
        self.idf = {w: math.log((1 + n) / (1 + c)) + 1 for w, c in seen.items()}

    def vector(self, counts):
        v = {w: (1 + math.log(c)) * self.idf[w] for w, c in counts.items() if w in self.idf}
        size = math.sqrt(sum(x * x for x in v.values())) or 1.0
        return {w: x / size for w, x in v.items()}


class Index:
    def __init__(self, space, vectors):
        self.space, self.n, self.at = space, len(vectors), defaultdict(list)
        for i, v in enumerate(vectors):
            for w, x in v.items():
                self.at[w].append((i, x))

    def near(self, counts):
        out = [0.0] * self.n
        for w, x in self.space.vector(counts).items():
            for i, y in self.at.get(w, ()):
                out[i] += x * y
        return out


def build(texts):
    space = Space(texts)
    return Index(space, [space.vector(t) for t in texts])


@dataclass
class Suggestion:
    id: str
    name: str
    score: float
    rules: list         # the closest known rules with this technique: (likeness, rule)


@dataclass
class Answer:
    top: list
    chance: float       # estimated chance that the first suggestion is one a rule writer would choose

    @property
    def sure(self):
        return self.chance >= SURE


def chance(scores, closest, curve):
    """From the best score, its lead over the second, and how alike the closest known rule is."""
    a, b = sorted(scores, reverse=True)[:2]
    z = curve[0] + curve[1] * a + curve[2] * (a - b) + curve[3] * closest
    return 1 / (1 + math.exp(-z))


class Model:
    def __init__(self, rules, techniques, weights, curves):
        """weights: for "full" and "logic", one row for each rule and one column for each technique."""
        self.rules, self.techniques, self.weights, self.curves = rules, techniques, weights, curves
        self.ids = list(techniques)
        from .rule import words
        self.words = words

    @cached_property
    def about(self):
        return build([Counter(self.words(r["about"])) for r in self.rules])

    @cached_property
    def logic(self):
        return build([Counter(self.words(r["logic"])) for r in self.rules])

    @cached_property
    def mitre(self):
        return build([Counter(self.words(t["text"])) for t in self.techniques.values()])

    def scores(self, rule):
        """One score for each technique, how alike each known rule is, and what the rule had to go on."""
        kind = "text" if not rule.logic else "full" if rule.about and rule.about != "untitled" else "logic"
        b = self.logic.near(Counter(self.words(rule.logic)))
        if kind != "logic":
            a = self.about.near(Counter(self.words(rule.about)))
            like = [(x + LOGIC * y) / (1 + LOGIC) for x, y in zip(a, b)]
        else:
            like = b
        out, wide = [0.0] * len(self.ids), len(self.ids)
        w = self.weights["logic" if kind == "logic" else "full"]
        for i, x in enumerate(like):
            if x > 0.02:
                xx, row = x * x, i * wide
                for j in range(wide):
                    out[j] += xx * w[row + j]
        m = self.mitre.near(Counter(self.words(rule.about + " " + rule.logic)))
        return [s + MITRE * t for s, t in zip(out, m)], like, kind

    def suggest(self, rule, n=3):
        s, like, kind = self.scores(rule)
        order = sorted(range(len(s)), key=lambda j: -s[j])[:n]
        near = sorted(range(len(like)), key=lambda i: -like[i])
        top = []
        for j in order:
            t = self.ids[j]
            mine = [(like[i], self.rules[i]) for i in near if like[i] > 0.05 and any(x.split(".")[0] == t for x in self.rules[i]["tags"])][:3]
            top.append(Suggestion(t, self.techniques[t]["name"], s[j], mine))
        p = chance(s, max(like), self.curves[kind])
        known = {w for w in self.words(rule.about + " " + rule.logic) if w in self.about.space.idf or w in self.logic.space.idf}
        if sum(not w.startswith("=") for w in known) < FEW:
            p = min(p, THIN)
        return Answer(top, p)


def load(folder=None):
    folder = folder or files("attacktag").joinpath("data")
    read = lambda name: gzip.decompress(folder.joinpath(name).read_bytes())
    meta = json.loads(read("rules.json.gz"))
    weights = {}
    for kind in ("full", "logic"):
        a = array("h")
        a.frombytes(read(f"{kind}.bin.gz"))
        weights[kind] = [x * meta["steps"][kind] for x in a]
    return Model(meta["rules"], json.loads(read("techniques.json.gz")), weights, meta["curves"])

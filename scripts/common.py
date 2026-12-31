"""Read the downloaded files. Rules are put in order of date and cut into three parts."""
import json
import re
import zipfile

import yaml

from attacktag.rule import from_dict

ZIP, ATTACK = "data/sigma/all.zip", "data/attack.json"


def rules():
    out = []
    z = zipfile.ZipFile(ZIP)
    for n in z.namelist():
        if not n.endswith(".yml"):
            continue
        d = next(yaml.load_all(z.read(n), yaml.CSafeLoader))
        r = from_dict(d)
        if r.tags:
            out.append({"id": d["id"], "title": r.title, "author": str(d.get("author") or ""), "date": str(d["date"])[:10].replace("/", "-"), "path": n, "about": r.about, "logic": r.logic, "tags": r.tags})
    return sorted(out, key=lambda r: (r["date"], r["path"]))


def parts():
    """Oldest 64% to try methods with, next 16% to choose by, newest 20% set aside."""
    r = rules()
    a = int(len(r) * 0.8)
    b = int(a * 0.8)
    return r[:b], r[b:a], r[a:]


def truth(r):
    return {t.split(".")[0] for t in r["tags"]}


def techniques(used):
    out = {}
    for o in json.load(open(ATTACK))["objects"]:
        if o["type"] != "attack-pattern" or o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        t = next(x["external_id"] for x in o["external_references"] if x.get("source_name") == "mitre-attack").lower()
        main = t.split(".")[0]
        if main in used:
            e = out.setdefault(main, {"name": "", "text": ""})
            if t == main:
                e["name"] = o["name"]
            e["text"] += " " + (o["name"] + " ") * 3 + re.sub(r"\(Citation:[^)]*\)|\(https?:[^)]*\)", "", o["description"])
    return dict(sorted(out.items()))

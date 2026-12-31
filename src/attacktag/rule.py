"""Read a Sigma rule and split its text into words."""
import re
from dataclasses import dataclass

import yaml


class BadRule(ValueError):
    pass


@dataclass
class Rule:
    title: str
    about: str          # title and description
    logic: str          # log source and detection, as plain words
    tags: list          # technique ids it already has, such as t1059.001


def leaves(x):
    if isinstance(x, dict):
        for k, v in x.items():
            yield str(k)
            yield from leaves(v)
    elif isinstance(x, list):
        for v in x:
            yield from leaves(v)
    else:
        yield str(x)


def from_dict(d):
    tags = [t.lower().split(".", 1)[1] for t in d.get("tags") or [] if re.match(r"attack\.t\d", str(t).lower())]
    about = f"{d.get('title') or ''} {d.get('description') or ''}".strip()
    logic = " ".join([*leaves(d.get("logsource") or {}), *leaves(d.get("detection") or {})])
    return Rule(str(d.get("title") or "untitled"), about, logic, tags)


def parse(text):
    try:
        docs = [d for d in yaml.safe_load_all(text) if d]
    except yaml.YAMLError as e:
        raise BadRule("this is not valid YAML: " + str(e).split("\n")[0]) from None
    if not docs or not isinstance(docs[0], dict) or not ("detection" in docs[0] or "title" in docs[0]):
        raise BadRule("this does not look like a Sigma rule: it has no title and no detection part")
    return from_dict(docs[0])


def words(text):
    """Word parts (so ScriptBlockText gives script, block, text) and whole names (such as rundll32.exe)."""
    parts = re.findall(r"[a-z][a-z0-9_]+|\d{3,}", re.sub(r"([a-z])([A-Z])", r"\1 \2", text).lower())
    return parts + ["=" + w for w in re.findall(r"[a-z0-9_]{3,}(?:[.\-][a-z0-9_]+)*", text.lower())]

"""The data folder as stored records, read as HOSTILE data (design 1.8): `plans/<id>@<version>.json`, `labels/<id>@<version>.json`,
`records/ANL-NNNN.json`, `decisions/DEC-NNNN.json`. Every file is named by the library's own ID, which is matched against a strict
pattern before it is read; no text of a record is ever used as a path. A file the library cannot trust (not JSON, the wrong schema, a
name that does not match its ID, over 1 MiB) is left out with a note and the answer is served incomplete. Nothing is written here.
"""

import re

from . import canon, safefile, text
from .model import (DECISION, DECISION_ID, FILES_CAP, KEYS, LABEL, LABEL_ID, LABEL_PREFIXES, PLAN, PLAN_ID, RECORD, RECORD_ID,
                    COMPUTED, SCHEMA_OF, SECTIONS, STORED_BYTES)

FOLDERS = (("plans", "plan"), ("labels", "label"), ("records", "record"), ("decisions", "decision"))
NAME = {"plan": re.compile(rf"({PLAN_ID})@([0-9]{{1,6}})\.json"), "label": re.compile(rf"({LABEL_ID})@([0-9]{{1,6}})\.json"),
        "record": re.compile(rf"({RECORD_ID})\.json"), "decision": re.compile(rf"({DECISION_ID})\.json")}
SCHEMAS = {"plan": PLAN, "label": LABEL, "record": RECORD, "decision": DECISION}
ORDER = {"plan": 0, "label": 1, "record": 2, "decision": 3}


class DataFolderError(Exception):
    pass


def content_hash(kind, fields):
    """Family ruling 1: the SHA-256 of the canonical JSON of every key the schema defines except `content_hash`."""
    return canon.sha256({k: fields[k] for k in KEYS[kind] if k != "content_hash" and k in fields})


def bind_hash(kind, fields):
    """What a decision binds to: every key the schema defines, `content_hash` included."""
    return canon.sha256({k: fields[k] for k in KEYS[kind] if k in fields})


class Entry:
    def __init__(self, kind, ident, version, fields, rel, private=False):
        self.kind, self.id, self.version, self.fields, self.rel, self.private = kind, ident, version, fields, rel, private
        self.text = None
        self.key = f"{ident}@{version}" if version is not None else ident
        self.sha = content_hash(kind, fields) if kind != "decision" else None
        self.bind = bind_hash(kind, fields)

    @property
    def rid(self):
        return self.key


class Store:
    def __init__(self):
        self.entries = {"plan": {}, "label": {}, "record": {}, "decision": {}}
        self.notes = []

    def all(self, kind):
        return self.entries[kind]

    def find(self, ident):
        """A plan or label by `<id>@<version>` or `<id>` (the highest version), a record by its ID; None where unknown."""
        for kind in ("plan", "label", "record"):
            table = self.entries[kind]
            if ident in table:
                return table[ident]
            if kind != "record" and "@" not in ident:
                versions = [e.version for e in table.values() if e.id == ident]
                if versions:
                    return table[f"{ident}@{max(versions)}"]
        return self.entries["decision"].get(ident)

    def versions(self, kind, ident):
        return sorted(e.version for e in self.entries[kind].values() if e.id == ident)

    def ordered(self):
        pool = [e for kind in ("plan", "label", "record") for e in self.entries[kind].values()]
        return sorted(pool, key=lambda e: (ORDER[e.kind], e.id, e.version or 0))

    def ids(self):
        return sorted({e.id for kind in ("plan", "label", "record") for e in self.entries[kind].values()})

    def view(self):
        """The files of the folder as {path inside it: text}, for the checker's hook."""
        return {e.rel: e.text for kind in self.entries for e in self.entries[kind].values() if not e.private and e.text is not None}

    def highest(self, prefix):
        """The highest number among the IDs `ANL-` or `DEC-` of the folder (a gap is kept, never reused)."""
        table = self.entries["record" if prefix == "ANL" else "decision"]
        return max((int(i.split("-")[1]) for i in table), default=0)


def too_deep(value, limit=30):
    """Whether a parsed value nests deeper than limit (looked at without recursion)."""
    stack = [(value, 0)]
    while stack:
        inner, depth = stack.pop()
        if isinstance(inner, (dict, list)):
            if depth >= limit:
                return True
            stack.extend((v, depth + 1) for v in (inner.values() if isinstance(inner, dict) else inner))
    return False


def _str(value):
    return value if isinstance(value, str) else None


def _int(value):
    return value if type(value) is int else None


def _strings(value):
    return [v for v in value if isinstance(v, str)] if isinstance(value, list) else []


def _tables(value, shape):
    return [{k: fn(v.get(k)) for k, fn in shape.items()} for v in value if isinstance(v, dict)] if isinstance(value, list) else []


def _table(value, shape):
    return {k: fn(value.get(k)) for k, fn in shape.items()} if isinstance(value, dict) else None


def _bool(value):
    return value if type(value) is bool else None


STEP = {"text": _str, "stop_condition": _str, "record": _str, "action_effect": _str, "takes_apart": _bool}
CHECK = {"reference": _str, "checked": _bool, "catalogue": lambda v: _table(v, {"library": _str, "version": _str, "content_sha256": _str}),
         "item_sha256": _str, "reason": _str}
COMMON = {"replaces": _str, "review_date": _str, "created": _str, "content_hash": _str, "id": _str, "schema": _str,
          "references": _strings, "defaults": _strings, "gap_notes": _strings, "reference_checks": lambda v: _tables(v, CHECK)}
SHAPES = {
    "plan": {**COMMON, "version": _int, "title": _str, "summary": _str,
             **{name: (lambda v: _tables(v, STEP)) for name in SECTIONS}},
    "label": {**COMMON, "version": _int, "definition": _str, "naming_rule": _str, "proposal": _str, "techniques": _strings},
    "record": {**COMMON, "plan_ref": _str, "by": _str, "by_model": _bool,
               "sample": lambda v: _table(v, {"sha256": _str, "size": _int, "file_kind": _str}),
               "findings": lambda v: _tables(v, {"section": _str, "text": _str}),
               "indicators": lambda v: _tables(v, {"type": _str, "value": _str, "found_in": _str, "confidence": _str}),
               "embedded": lambda v: _tables(v, {"sha256": _str, "size": _int}),
               "classification": lambda v: _table(v, {"labels": _strings, "techniques": _strings, "confidence": _str, "would_change": _str})},
    "decision": {"schema": _str, "id": _str, "target": _str, "target_sha256": _str, "decision": _str, "by": _str, "date": _str, "reason": _str},
}


def conform(kind, fields):
    """The fields of a stored file with every value of a wrong type read as empty (a person edited a file by hand): a text where
    a list was, a number where a table was. The keys the schema defines only; the hash was made of the stored form, not this."""
    return {k: fn(fields.get(k)) for k, fn in SHAPES[kind].items() if k in fields}


def _damaged(store, rel, why):
    store.notes.append(f"{text.shown(rel, 120)[0]}: {why}, so it is left out")


def _entry(store, kind, rel, name, private):
    found = NAME[kind].fullmatch(name)
    try:
        body = safefile.read_stored(rel[0], rel[1], STORED_BYTES)
        fields = canon.loads(body)
    except safefile.Unreadable as bad:
        return _damaged(store, rel[1], f"cannot be read ({bad})")
    except (ValueError, RecursionError):
        return _damaged(store, rel[1], "is not JSON")
    if not isinstance(fields, dict) or fields.get("schema") != SCHEMAS[kind]:
        return _damaged(store, rel[1], "is not a table of the schema its folder holds")
    if too_deep(fields):
        return _damaged(store, rel[1], "is nested too deeply")
    ident, version = found.group(1), int(found.group(2)) if kind in ("plan", "label") else None
    if fields.get("id") != ident or (version is not None and fields.get("version") != version):
        return _damaged(store, rel[1], "says an ID or version that is not its file name")
    try:
        entry = Entry(kind, ident, version, fields, rel[1], private)
    except (ValueError, RecursionError):
        return _damaged(store, rel[1], "holds a number that cannot be hashed")
    if kind != "decision" and fields.get("content_hash") != entry.sha:
        store.notes.append(f"{entry.key}: the content_hash does not recompute from the stored record")
    extra = [k for k in fields if k not in KEYS[kind]]
    if extra:
        computed = [k for k in extra if k in COMPUTED]
        store.notes.append(f"{entry.key}: holds {len(extra)} key{'s' if len(extra) > 1 else ''} the schema does not define"
                           + (", some of them computed ones that are never stored (ignored)" if computed else " (ignored)"))
    entry.text = body
    tidy = conform(kind, fields)
    if tidy != {k: fields[k] for k in tidy}:
        store.notes.append(f"{entry.key}: holds a value of a wrong type, read as empty")
        entry.fields = {**fields, **tidy}
    return entry


def read(folder, private=None):
    """The Store of the data folder; `private` is the overlay's folder of private plans, labels and records, or None."""
    if not safefile.is_folder(folder):
        raise DataFolderError("the data folder does not exist or is not a folder")
    store = Store()
    count = 0
    for sub, kind in FOLDERS:
        listed = safefile.names(folder, sub)
        if listed is None:
            continue
        for name in listed:
            count += 1
            if count > FILES_CAP:
                store.notes.append(f"cut: more than {FILES_CAP} files in the data folder: the rest are not read")
                break
            if not NAME[kind].fullmatch(name):
                if not name.startswith(".new-"):
                    store.notes.append(f"{text.shown(sub + '/' + name, 120)[0]}: is not a name of the library's own, so it is "
                                       "left out and never read")
                continue
            entry = _entry(store, kind, (folder, f"{sub}/{name}"), name, False)
            if entry is not None:
                store.entries[kind][entry.key] = entry
    if private is not None:
        for sub, kind in FOLDERS[:3]:
            listed = safefile.names(private, sub)
            for name in listed or []:
                if not NAME[kind].fullmatch(name):
                    continue
                entry = _entry(store, kind, (private, f"{sub}/{name}"), name, True)
                if entry is not None and entry.key not in store.entries[kind]:
                    entry.fields = {**entry.fields, "replaces": None}
                    entry.private = True
                    store.entries[kind][entry.key] = entry
    return store

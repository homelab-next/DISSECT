"""Writing, and only writing records of its own under `--data DIR` (design 1.8): each file is made once, atomically, and never
over another. Before anything is kept the folder as it would be after the write goes to the independent checker's hook
(`dissectlib.checkhook`): a hard problem the write would ADD refuses it, a problem the folder already had does not."""

from . import checkhook, safefile

FOLDER = {"plan": "plans", "label": "labels", "record": "records", "decision": "decisions"}


def rel(kind, fields):
    """The path inside the data folder of a record, from its own ID (checked against a strict pattern before it gets here)."""
    if kind in ("plan", "label"):
        return f"{FOLDER[kind]}/{fields['id']}@{fields['version']}.json"
    return f"{FOLDER[kind]}/{fields['id']}.json"


def guard(store, staged):
    """The problems the write would add, one line each ([] when none): the hook is called once with the folder as it would be."""
    after = {**store.view(), **{e.rel: e.text for e in staged}}
    problems = checkhook.check_before_write(after)
    if not problems:
        return []
    already = set(checkhook.check_before_write(store.view()))
    return [p for p in problems if p not in already]


def write_all(root, staged):
    for entry in staged:
        safefile.write_new(root, entry.rel, entry.text)

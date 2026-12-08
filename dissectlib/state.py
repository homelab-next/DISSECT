"""What is derived on every read, never stored (design, "Computed lifecycle state"): the state of each plan, label and record, the
standing of each decision, the flags and the trust word.

State, first that holds: another stored record names it in `replaces`, or a higher version of its ID is stored: `superseded`; the
winning decision is an accept: `accepted-stated`; a reject: `rejected-stated`; none: `draft`. The winner is the non-stale decision
with the later `date`, then the higher DEC number (family ruling 11). A decision is a claim written in a file: a typed name proves
nothing, so `approved` and `rejected` do not exist here. A model's record (`by_model` true) is `suggested`, whatever a decision on it
says (ruling 6 of the reconciliation): only `superseded` outranks it. A person takes a model's record by writing a NEW record that
`replaces` it, with `by_model` false.
"""

from . import text
from .model import DECISION_WORDS, SECTIONS


class Derived:
    def __init__(self):
        self.state, self.flags, self.standing = {}, {}, {}
        self.decisions_of, self.replaced_by, self.winner = {}, {}, {}
        self.notes = []

    def superseded(self, key):
        return key in self.replaced_by

    def stale_decisions(self, key):
        return [d for d in self.decisions_of.get(key, []) if self.standing[d] == "stale"]


def targets(store, entry):
    """The stored entries a record's `replaces` names: `<id>@<version>` (that one) or `<id>` (every stored version of it other
    than itself and later ones of its own ID); a record names a record by its ID."""
    given = entry.fields.get("replaces")
    if entry.private or not isinstance(given, str) or not given:
        return []
    table = store.entries[entry.kind]
    if entry.kind == "record":
        return [table[given]] if given in table and given != entry.key else []
    if "@" in given:
        return [table[given]] if given in table and given != entry.key else []
    found = []
    for other in table.values():
        if other.id == given and not (given == entry.id and other.version >= entry.version):
            found.append(other)
    return found


def _cycle(edges):
    """The keys on a cycle of the replaces graph (a record that replaces itself through others)."""
    on, seen = set(), set()

    def visit(node, path):
        if node in path:
            on.update(path[path.index(node):])
            return
        if node in seen:
            return
        seen.add(node)
        for nxt in edges.get(node, ()):
            visit(nxt, path + [node])
    for node in sorted(edges):
        visit(node, [])
    return on


def derive(store, as_of=None, accept_by=None):
    out = Derived()
    edges = {}
    for kind in ("plan", "label", "record"):
        for entry in store.entries[kind].values():
            public = [e.version for e in store.entries[kind].values() if e.id == entry.id and not e.private] if kind != "record" else []
            if public and not entry.private and entry.version < max(public):
                out.replaced_by.setdefault(entry.key, []).append(f"{entry.id}@{max(public)}")
            for target in targets(store, entry):
                out.replaced_by.setdefault(target.key, []).append(entry.key)
                edges.setdefault(entry.key, set()).add(target.key)
    cycle = _cycle(edges)
    if cycle:
        out.notes.append(f"a replaces cycle: {', '.join(sorted(cycle)[:6])}: all of them are read as superseded")
        for key in cycle:
            out.replaced_by.setdefault(key, []).append(key)
    candidates = {}
    for ident, decision in sorted(store.entries["decision"].items()):
        f = decision.fields
        key = f.get("target") if isinstance(f.get("target"), str) else None
        out.decisions_of.setdefault(key, []).append(ident)
        target = None
        for kind in ("plan", "label", "record"):
            target = target or store.entries[kind].get(key)
        word, date = f.get("decision") if isinstance(f.get("decision"), str) else None, f.get("date")
        if target is None:
            out.standing[ident] = "orphan"
        elif word not in DECISION_WORDS or not text.is_date(date):
            out.standing[ident] = "unrecognised"
        elif f.get("target_sha256") != target.bind:
            out.standing[ident] = "stale"
        elif out.superseded(key):
            out.standing[ident] = "superseded"
        elif accept_by is not None and word == "accept" and text.one_line(f.get("by"), 200)[0] not in accept_by:
            out.standing[ident] = "not-listed"
        else:
            candidates.setdefault(key, []).append((date, int(ident.split("-")[1]), ident))
    for key, rows in candidates.items():
        rows.sort()
        out.winner[key] = rows[-1][2]
        for _, _, ident in rows:
            out.standing[ident] = "counts" if ident == rows[-1][2] else "outweighed"
    for kind in ("plan", "label", "record"):
        for entry in store.entries[kind].values():
            key = entry.key
            if entry.private:
                out.state[key] = "draft"
            elif out.superseded(key):
                out.state[key] = "superseded"
            elif kind == "record" and entry.fields.get("by_model") is True:
                out.state[key] = "suggested"
            elif key in out.winner:
                word = store.entries["decision"][out.winner[key]].fields["decision"]
                out.state[key] = "accepted-stated" if word == "accept" else "rejected-stated"
            else:
                out.state[key] = "draft"
            due = entry.fields.get("review_date")
            out.flags[key] = ["review-due"] if as_of and text.is_date(due) and due < as_of else []
    return out


def trust(entry):
    """`skeleton` or `drafted`: nothing is above that here, whatever a data file says (design, "Computed trust status")."""
    f = entry.fields
    if entry.kind == "plan":
        content = f.get("title") or f.get("summary") or any(f.get(s) for s in SECTIONS)
    elif entry.kind == "label":
        content = f.get("definition") or f.get("naming_rule") or f.get("proposal") or f.get("techniques")
    else:
        content = f.get("sample") or f.get("findings") or f.get("indicators") or f.get("embedded") or f.get("classification")
    return "drafted" if content else "skeleton"

"""The library over a data folder: the store, what is derived from it, and each entry as it is shown. Nothing is written."""

import difflib

from . import answer as view, canon, context, state, store, text
from .model import FOLLOWS_GATED_NOTE, NOTE_CAP, gated_count, gated_note


class Refusal(Exception):
    """What a question is answered with when it cannot be answered: a code of the contract and what would be right."""

    def __init__(self, code, message, nearest=(), notes=()):
        super().__init__(message)
        self.code, self.nearest, self.notes = code, list(nearest), list(notes)


class Item:
    """An entry as it is shown: its words, its sections as lines, its safe form and the notes of its cuts."""

    def __init__(self, library, entry, extra_gaps=()):
        derived = library.derived
        shown = view.Shown()
        self.entry = entry
        if entry.kind == "decision":
            self.id, self.kind = entry.id, "decision"
            self.title = view.decision_title(entry, shown)
            self.status, self.state, self.standing = "drafted", None, derived.standing[entry.id]
            self.sections = view.decision_sections(entry, derived, shown)
            self.fields = {k: shown.value(v, f"{k} of {entry.id}") for k, v in sorted(entry.fields.items())}
            self.line = view.status_line(self.status, standing=self.standing)
            self.sha256 = canon.sha256({"id": entry.id, "kind": "decision", "fields": entry.fields, "standing": self.standing})
        else:
            self.id, self.kind = entry.key, entry.kind
            self.title = view.title(entry, shown)
            self.status, self.state, self.standing = state.trust(entry), derived.state[entry.key], None
            self.sections = view.sections(entry, derived, shown, extra_gaps)
            self.fields = view.safe_fields(entry, shown)
            self.line = view.status_line(self.status, state=self.state)
            self.sha256 = canon.sha256({"id": self.id, "kind": self.kind, "title": self.title, "sections": self.sections,
                                        "status": self.status, "state": self.state})
        self.texts = {name: "\n".join(lines) for name, lines in self.sections.items()}
        self.notes = shown.notes
        if entry.kind == "plan" and gated_count(entry.fields):
            self.notes = self.notes + [gated_note(gated_count(entry.fields))]
        if entry.kind == "record":
            ref = entry.fields.get("plan_ref")
            plan = library.store.entries["plan"].get(ref) if isinstance(ref, str) else None
            if plan is not None and gated_count(plan.fields):
                self.notes = self.notes + [FOLLOWS_GATED_NOTE]


class Library:
    def __init__(self, folder, private, as_of=None, overlay=None):
        self.overlay = overlay if overlay is not None else context.Overlay()
        self.store = store.read(folder, self.overlay.records)
        self.as_of = as_of
        self.derived = state.derive(self.store, as_of, self.overlay.accept_by)
        self.private = private or self.overlay.used
        self._items = {}

    def item(self, entry, extra_gaps=()):
        key = entry.key
        if key not in self._items:
            self._items[key] = Item(self, entry, extra_gaps)
        return self._items[key]

    def entries(self):
        return self.store.ordered()

    def folder_notes(self):
        notes = self.store.notes + self.derived.notes
        if len(notes) <= NOTE_CAP:
            return notes
        return notes[:NOTE_CAP] + [f"and {len(notes) - NOTE_CAP} more notes about the data folder"]

    def incomplete(self):
        return bool(self.store.notes or self.derived.notes)

    def nearest(self, given):
        pool = self.store.ids() + [e.key for e in self.store.entries["plan"].values()] + sorted(self.store.entries["decision"])
        return difflib.get_close_matches(given, pool, n=3, cutoff=0.5)

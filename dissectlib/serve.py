"""The answers (design 8): get, list, gaps and export over a data folder of stored records. The command line and the MCP server both
answer with these, so a question gets one answer wherever it is asked. Nothing is written, run or fetched; state, trust and
staleness are derived here on every call from the records present.
"""

import re

from . import __version__, answer as view, contract, snapshot, state, text
from .library import Library, Refusal
from .model import (SECTIONS, gate_of, read_effect, EXPORT_FOR, FINDINGS, LABEL_ID, PLAN_ID, NO_DATES, NOTES, ROWS_CAP, STATES, TOKEN, TRUST_WORDS)

__all__ = ["Library", "Refusal", "run", "find", "gap_lines", "check_date"]

QUERY_CAP = 200
QUERY_WORDS = 10
KIND_WORDS = ("plan", "label", "record", "decision")


def _token(value, name):
    if not isinstance(value, str) or not text.TOKEN.fullmatch(value):
        raise Refusal("bad-input", f"{name} must be a plain token: letters, digits, the at sign and . _ : - (at most 100); an ID that a text listing shows with a bracketed at sign is typed with the plain one")
    return value


def _limit(value):
    if value is None:
        return ROWS_CAP
    if type(value) is not int or not 1 <= value <= ROWS_CAP:
        raise Refusal("bad-input", f"limit must be a whole number from 1 to {ROWS_CAP}")
    return value


def _query(value):
    if not isinstance(value, str) or not value.strip() or len(value) > QUERY_CAP:
        raise Refusal("bad-input", f"query must be a text of 1 to {QUERY_CAP} characters")
    words = re.findall(r"[a-z0-9]+", text.fold(value))
    if not words:
        raise Refusal("bad-input", "query holds no letter or digit")
    return sorted(set(words))[:QUERY_WORDS]


def check_date(value, name="as-of"):
    """None, or a real calendar date YYYY-MM-DD; else a Refusal."""
    if value is not None and not text.is_date(value):
        raise Refusal("bad-input", f"{name} must be a real calendar date written YYYY-MM-DD")
    return value


def _notes(library, extra=()):
    return library.folder_notes() + library.overlay.notes + list(extra)


def _dates(library):
    return [] if library.as_of is not None else [NO_DATES]


def find(library, ident):
    """The entry an ID names (`<id>`, the highest version, or `<id>@<version>`), or a Refusal."""
    ident = _token(ident, "id")
    found = library.store.find(ident)
    if found is None:
        near = library.nearest(ident)
        word = "ID" if len(near) == 1 else "IDs"
        raise Refusal("unknown-id", f"unknown ID {text.safe_id(ident)}" + (f"; nearest valid {word}: {', '.join(near)}" if near else ""),
                      near)
    return found


def holder(entry):
    """How a gap names the plan, label or record it is about: a sentence holds no at-sign (ruling 7), so `fk.x version 2`."""
    return f"{entry.id} version {entry.version}" if entry.version is not None else entry.key


def _missing(store, entry, field, ref):
    """`<field> of <holder> names missing <kind> <ID>` (design 6) for a plan or label ID that is not stored; [] for a reference of
    another shape (a technique, a pointer into another library's catalogue) or one that is stored."""
    if not isinstance(ref, str):
        return []
    base = ref.split("@")[0]
    for kind, shape in (("plan", PLAN_ID), ("label", LABEL_ID)):
        if re.fullmatch(shape, base):
            if (ref in store.entries[kind] if "@" in ref else bool(store.versions(kind, base))):
                return []
            return [f"{field} of {holder(entry)} names missing {kind} {text.safe_name(ref)}"]
    return []


def gap_lines(store, derived, entry, as_of=None):
    """The gaps of an entry that depend on what else is stored (design 6): the others are stored on the entry itself."""
    f, out = entry.fields, []
    if entry.kind == "record":
        ref = f.get("plan_ref")
        plan = store.entries["plan"].get(ref) if isinstance(ref, str) else None
        if plan is None:
            out.append("record follows no stored plan")
        elif derived.superseded(plan.key):
            out.append("record follows superseded plan version")
        sample = f.get("sample") if isinstance(f.get("sample"), dict) else {}
        kind = sample.get("file_kind")
        out += _missing(store, entry, "file_kind", kind)
        cls = f.get("classification")
        for label in (cls.get("labels") if isinstance(cls, dict) and isinstance(cls.get("labels"), list) else []):
            if not (isinstance(label, str) and re.fullmatch(LABEL_ID, label) and store.versions("label", label)):
                out.append(f"label {text.safe_name(label)} used but not stored")
    if entry.kind == "plan":
        for name in SECTIONS:
            steps = f.get(name)
            for number, step in enumerate([x for x in steps if isinstance(x, dict)] if isinstance(steps, list) else [], 1):
                word, gate = read_effect(step.get("action_effect")), gate_of(step.get("action_effect"))
                if gate:
                    out.append(f"{holder(entry)} section {name} step {number}: not read-only ({word}), gate {gate}")
        for ref in f.get("references") if isinstance(f.get("references"), list) else []:
            out += _missing(store, entry, "references", ref)
    given = f.get("replaces")
    if isinstance(given, str) and given and not entry.private and not state.targets(store, entry):
        out.append(f"replaces of {holder(entry)} names missing {entry.kind} {text.safe_name(given)}")
    if "review-due" in derived.flags.get(entry.key, []):
        out.append(f"{holder(entry)} is due for review (review_date {f.get('review_date')})")
    return list(dict.fromkeys(out))


def _stale(snaps, entry):
    word, said = snaps.staleness(entry.fields)
    return word, said


def get(library, ident, section=None, snaps=None):
    """(the answer, whether it is served incomplete)."""
    snaps = snaps or snapshot.load([])
    found = find(library, ident)
    derived = library.derived
    extra_gaps = gap_lines(library.store, derived, found) if found.kind != "decision" else []
    item = library.item(found, extra_gaps)
    names = view.SECTION_NAMES[item.kind]
    if section is not None:
        if not isinstance(section, str) or section not in names:
            raise Refusal("unknown-section", f"unknown section for {text.safe_id(ident)}; the sections of a {item.kind} are: "
                          f"{', '.join(names)}", names)
        body = item.texts.get(section, "")
        missing = [] if section in item.texts else [section]
    else:
        body = "\n\n".join(f"{view.TITLES[name]}\n" + "\n".join(f"  {line}" for line in item.sections[name]) for name in item.sections)
        missing = []
    extra, stale, related, staleness = [], False, [], "not-applicable"
    if item.kind == "decision":
        for kind in ("plan", "label", "record"):
            target = library.store.entries[kind].get(found.fields.get("target")) if isinstance(found.fields.get("target"), str) else None
            if target is not None:
                related.append({"id": target.key, "kind": kind, "word": derived.state[target.key]})
        if found.fields.get("decision") in ("accept", "reject"):
            extra.append(NOTES["stated"])
        if item.standing == "stale":
            extra.append(NOTES["stale"])
            stale = True
    else:
        for d in derived.decisions_of.get(found.key, []):
            related.append({"id": d, "kind": "decision", "word": derived.standing[d]})
        for r in derived.replaced_by.get(found.key, []):
            related.append({"id": r, "kind": found.kind, "word": "superseded-by"})
        if derived.stale_decisions(found.key):
            extra.append(NOTES["stale"])
            stale = True
        if item.state in ("accepted-stated", "rejected-stated"):
            extra.append(NOTES["stated"])
        if item.state == "superseded":
            extra.append(f"superseded: {', '.join(derived.replaced_by[found.key])} supersedes this one; its decisions count for nothing")
        staleness, said = _stale(snaps, found)
        if said:
            extra.append(said)
        stale = stale or staleness == "stale"
        extra += _dates(library)
        if found.fields.get("by_model") is True:
            extra.append("suggested: this record was drafted by a model and counts for nothing until a person accepts it")
        if found.private:
            extra.append("private: this comes from the private folder and is always a draft")
    data = {"id": item.id, "kind": item.kind, "title": item.title, "section": section, "text": body, "missing": missing,
            "state": item.state, "standing": item.standing, "sections": list(item.sections), "related": related,
            "staleness": staleness, "sha256": item.sha256, "record": item.fields,
            "suggested": found.fields.get("by_model") is True,
            "flags": [] if item.kind == "decision" else derived.flags.get(found.key, [])}
    notes = _notes(library, snaps.notes + list(dict.fromkeys(extra)) + item.notes)
    return contract.answer("get", data, trust=contract.trust(item.status, None, item.line), notes=notes,
                           private=library.private or found.private), \
        stale or snaps.problem or library.incomplete() or library.overlay.problem


def list_(library, kind=None, state_word=None, query=None, limit=None, snaps=None):
    snaps = snaps or snapshot.load([])
    kind = None if kind is None else _token(kind, "kind")
    if kind is not None and text.fold(kind) not in KIND_WORDS:
        raise Refusal("bad-input", f"kind must be one of: {', '.join(KIND_WORDS)}", KIND_WORDS)
    if state_word is not None and (not isinstance(state_word, str) or state_word not in (*STATES, *TRUST_WORDS)):
        raise Refusal("bad-input", f"state must be one of: {', '.join((*STATES, *TRUST_WORDS))}", (*STATES, *TRUST_WORDS))
    words = None if query is None else _query(query)
    limit = _limit(limit)
    pool = [*library.entries(), *(library.store.entries["decision"][d] for d in sorted(library.store.entries["decision"]))]
    rows = []
    for entry in pool:
        item = library.item(entry, gap_lines(library.store, library.derived, entry) if entry.kind != "decision" else ())
        if kind is not None and text.fold(kind) != item.kind:
            continue
        if state_word is not None and state_word not in (item.state, item.status):
            continue
        matched = None
        if words is not None:
            hay = text.fold(" ".join([item.id, item.kind, item.title, *(line for lines in item.sections.values() for line in lines)]))
            matched = [w for w in words if w in hay]
            if len(matched) != len(words):
                continue
        rows.append((item, matched))
    shown = []
    for item, matched in rows[:limit]:
        row = {"id": item.id, "kind": item.kind, "title": item.title, "status": item.status, "state": item.state}
        if item.kind != "decision":
            row["version"] = item.entry.version
            row["flags"] = library.derived.flags.get(item.entry.key, [])
            row["suggested"] = item.entry.fields.get("by_model") is True
        else:
            row["standing"] = item.standing
        if matched is not None:
            row["matched"] = matched
        shown.append(row)
    more = len(rows) - len(shown)
    notes = _notes(library, snaps.notes + [n for item, _ in rows[:limit] for n in item.notes])
    stale, unknown = False, 0
    for item, _ in rows[:limit]:
        if item.kind == "decision":
            continue
        word, said = _stale(snaps, item.entry)
        if word == "stale":
            notes.append(f"{item.id}: {said}")
            stale = True
        unknown += word == "not-known"
    if unknown:
        notes.append(f"staleness not known for {unknown} checked {'record' if unknown == 1 else 'records'}: no catalogue snapshot "
                     "was supplied for the library, so none is shown as fresh")
    if any(row["state"] in ("accepted-stated", "rejected-stated") or row.get("standing") == "counts" for row in shown):
        notes.append(NOTES["stated"])
    notes += _dates(library)
    data = {"total": len(rows), "items": shown, "more": more}
    return contract.answer("list", data, notes=list(dict.fromkeys(notes)), cut=more > 0, private=library.private), \
        stale or snaps.problem or library.incomplete() or library.overlay.problem


def gaps(library, limit=None, snaps=None):
    """The entries that have a gap: what was missing or defaulted when it was written, and what they name that is not stored."""
    snaps = snaps or snapshot.load([])
    limit = _limit(limit)
    found, stale, notes = [], False, []
    for entry in library.entries():
        held = entry.fields.get("gap_notes")
        lines = list(dict.fromkeys([*(held if isinstance(held, list) else []), *gap_lines(library.store, library.derived, entry)]))
        word, said = _stale(snaps, entry)
        if word == "stale":
            lines.append(f"{entry.key}: {said}")
            stale = True
        if lines:
            shown = view.Shown()
            item = library.item(entry, gap_lines(library.store, library.derived, entry))
            found.append({"id": item.id, "kind": item.kind, "title": item.title, "state": item.state,
                          "gaps": [shown.line(g, "a gap") for g in lines],
                          "flags": library.derived.flags.get(entry.key, [])})
            notes += shown.notes + item.notes
    shown_rows = found[:limit]
    more = len(found) - len(shown_rows)
    data = {"total": len(found), "items": shown_rows, "more": more}
    if any(row["state"] in ("accepted-stated", "rejected-stated") for row in shown_rows):
        notes.append(NOTES["stated"])
    notes += _dates(library)
    return contract.answer("gaps", data, notes=_notes(library, snaps.notes + list(dict.fromkeys(notes))), cut=more > 0,
                           private=library.private), \
        stale or snaps.problem or library.incomplete() or library.overlay.problem


def export(library, target, snaps=None):
    """`dissect-findings/1` (design 1.5, 7): indicators (defanged), techniques and labels of every analysis record, each with the
    state and a label: `stated` for an accepted-stated record (a claim written in a file), else `suggested` (a model's) or `draft`.
    A rejected-stated or a superseded record is left out and counted. For DETECT these are leads for rule requests, never rules."""
    snaps = snaps or snapshot.load([])
    if target not in EXPORT_FOR:
        raise Refusal("bad-input", f"--for must be one of: {', '.join(EXPORT_FOR)}", EXPORT_FOR)
    records, indicators, techniques, labels, notes = [], [], [], [], []
    left = {"rejected-stated": 0, "superseded": 0}
    for entry in library.entries():
        if entry.kind != "record":
            continue
        st = library.derived.state[entry.key]
        if st in left:
            left[st] += 1
            continue
        item = library.item(entry, gap_lines(library.store, library.derived, entry))
        model = entry.fields.get("by_model") is True
        label = "suggested" if st == "suggested" else "stated" if st == "accepted-stated" else "draft"
        f = item.fields
        notes += item.notes           # what was cut or withheld in the printed texts is said (design: "What is withheld")
        records.append({"id": entry.key, "sample": f.get("sample"), "plan_ref": f.get("plan_ref"),
                        "indicators": f.get("indicators") or [], "classification": f.get("classification"), "state": st,
                        "label": label, "by_model": model})
        for ind in f.get("indicators") or []:
            indicators.append({**ind, "record_id": entry.key, "state": st, "label": label})
        cls = f.get("classification")
        if isinstance(cls, dict):
            for tech in cls.get("techniques") or []:
                techniques.append({"technique": tech, "record_id": entry.key, "confidence": cls.get("confidence"), "state": st,
                                   "label": label})
            for lab in cls.get("labels") or []:
                labels.append({"label_id": lab, "record_id": entry.key, "state": st, "label": label})
    document = {"schema": FINDINGS, "library": target, "version": __version__, "generated": library.as_of, "as_of": library.as_of,
                "use": "leads for rule requests, never rules" if target == "detect" else "findings to read",
                "records": records, "indicators": indicators, "techniques": techniques, "labels": labels, "more": 0}
    if any(r["label"] == "stated" for r in records):
        notes.append("stated: an accepted-stated record is a claim written in a file, not an authenticated record")
    if target == "detect":
        notes.append("for detect these are leads for rule requests, never rules")
    if any(r["label"] == "suggested" for r in records):
        notes.append("suggested: a record drafted by a model counts for nothing until a person accepts it")
    if left["rejected-stated"] or left["superseded"]:
        notes.append(f"left out: {left['rejected-stated']} rejected-stated and {left['superseded']} superseded records are not exported")
    shown = view.Shown()
    notes += shown.notes
    notes += _dates(library)
    document_notes = _notes(library, snaps.notes + list(dict.fromkeys(notes)))
    return contract.answer("export", document, notes=document_notes, private=library.private), \
        snaps.problem or library.incomplete() or library.overlay.problem


def run(lib, command, snaps=None, **arguments):
    """(the answer, the exit code) of a command over a library; a Refusal becomes a failure answer."""
    try:
        if command == "get":
            document, incomplete = get(lib, arguments.get("id"), arguments.get("section"), snaps)
        elif command == "list":
            document, incomplete = list_(lib, arguments.get("kind"), arguments.get("state"), arguments.get("query"),
                                         arguments.get("limit"), snaps)
        elif command == "gaps":
            document, incomplete = gaps(lib, arguments.get("limit"), snaps)
        elif command == "export":
            document, incomplete = export(lib, arguments.get("target"), snaps)
        else:
            raise ValueError(command)
    except Refusal as refusal:
        document, incomplete = contract.failure(command, refusal.code, str(refusal), nearest=refusal.nearest,
                                                notes=refusal.notes, private=lib.private), False
    return document, contract.exit_of(document, incomplete)

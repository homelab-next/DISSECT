"""One record as it may be shown: every text from a record is read as one printable line, with limits, and then screened (design,
"Text is hostile"). The sections of an item, its title and its safe form are made here; nothing else reads a record's text for
showing. An indicator's value is defanged by the type's rule once more here, so a hand-edited stored value never shows live.
"""

from . import defang, text
from .model import GATE_SENTENCE, LIST_CAP, SECTIONS, TEXT_CAP, gate_of

SECTION_NAMES = {
    "plan": ("summary", *SECTIONS, "references", "gaps"),
    "label": ("summary", "definition", "naming_rule", "techniques", "proposal", "references", "gaps"),
    "record": ("summary", "sample", "findings", "indicators", "embedded", "classification", "references", "gaps"),
    "decision": ("summary", "reason"),
}
TITLES = {"summary": "Summary", "references": "References", "gaps": "Gaps and defaults", "definition": "Definition",
          "naming_rule": "Naming rule", "techniques": "Techniques", "proposal": "Proposal", "sample": "Sample",
          "findings": "Findings", "indicators": "Indicators", "embedded": "Embedded items", "classification": "Classification",
          "reason": "Reason", **{s: s.capitalize() for s in SECTIONS}}
ALL_SECTIONS = tuple(sorted({s for names in SECTION_NAMES.values() for s in names}))


def _list(value):
    return value if isinstance(value, list) else []


class Shown:
    """Reads texts as lines and keeps the notes that say what was cut or withheld. A note is said once."""

    def __init__(self):
        self.notes = []

    def note(self, said):
        if said not in self.notes:
            self.notes.append(said)

    def line(self, value, label, cap=TEXT_CAP):
        line, cut, withheld = text.shown_class(value, cap)
        if cut:
            self.note(f"cut: {label} is longer than {cap} characters")
        if withheld:
            self.note(f"withheld: {label} ({withheld})")
        return line

    def lines(self, values, label, cap=TEXT_CAP):
        if not isinstance(values, list):
            return []
        if len(values) > LIST_CAP:
            self.note(f"cut: {label} has {len(values)} entries; {LIST_CAP} are shown")
        return [self.line(v, label, cap) for v in values[:LIST_CAP]]

    def value(self, value, label):
        """A field's value in a form that holds only lines, whole numbers, booleans and nothing (a float never is)."""
        if isinstance(value, str):
            return self.line(value, label)
        if isinstance(value, list):
            if len(value) > LIST_CAP * 3:
                self.note(f"cut: {label} has {len(value)} entries; {LIST_CAP * 3} are shown")
            return [self.value(inner, label) for inner in value[:LIST_CAP * 3]]
        if isinstance(value, dict):
            return {self.line(key, label, 100): self.value(inner, label) for key, inner in sorted(value.items())}
        return None if isinstance(value, float) else value

    def indicator_value(self, ind, label):
        """The value of an indicator as it may be shown: the type's rule again, then the screen (a hex digest is never screened)."""
        kind = ind.get("type") if isinstance(ind.get("type"), str) else "text"
        value = ind.get("value") if isinstance(ind.get("value"), str) else ""
        line = text.one_line(value, TEXT_CAP)[0]
        if kind == "file-hash" and defang.is_hex(line):
            return line
        return self.line(defang.apply(kind, line), label)


def title(entry, shown):
    f = entry.fields
    if entry.kind == "plan":
        return shown.line(f.get("title") or "", f"the title of {entry.key}") or "(no title)"
    if entry.kind == "label":
        said = shown.line(f.get("definition") or "", f"the definition of {entry.key}", 80)
        return f"{entry.id}: {said}" if said else entry.id
    sample = f.get("sample") if isinstance(f.get("sample"), dict) else {}
    kind, digest = sample.get("file_kind"), sample.get("sha256")
    if isinstance(kind, str) and isinstance(digest, str):
        return f"analysis of a {shown.line(kind, f'file kind of {entry.key}', 60)} sample {shown.line(digest[:12], 'sha256', 12)}"
    return "analysis record"


def decision_title(entry, shown):
    f = entry.fields
    return f"{shown.line(str(f.get('decision') or 'an unknown decision'), 'decision', 40)} of {shown.line(str(f.get('target')), 'target', 100)}"


def status_line(status, state=None, standing=None):
    return f"status: {status}; state: {state}" if state is not None else f"status: {status}; standing: {standing}"


def _step_lines(shown, ident, name, steps):
    out = []
    for number, step in enumerate(steps if isinstance(steps, list) else [], 1):
        step = step if isinstance(step, dict) else {}
        label = f"step {number} of {name} of {ident}"
        out.append(f"{number}. {shown.line(step.get('text') or '', label)}")
        if step.get("stop_condition"):
            out.append("   stop: " + shown.line(step["stop_condition"], label))
        if step.get("record"):
            out.append("   record: " + shown.line(step["record"], label))
        effect = step.get("action_effect")
        gate = gate_of(effect)
        if gate is None:
            out.append("   action_effect: read-only")
        else:
            out.append("   action_effect: " + shown.line(effect if isinstance(effect, str) else "destructive", label, 40))
            out.append(f"   gate: {gate}")
            out.append(f"   gated: {GATE_SENTENCE}")
    return out


def _reference_lines(shown, ident, checks):
    out = []
    for row in checks if isinstance(checks, list) else []:
        if not isinstance(row, dict):
            continue
        said = shown.line(row.get("reference") or "", f"reference of {ident}", 200)
        cat = row.get("catalogue")
        if row.get("checked") and isinstance(cat, dict):
            out.append(f"{said} checked against: {shown.line(cat.get('library') or '', f'catalogue of {ident}', 100)} "
                       f"{shown.line(cat.get('version') or '', f'catalogue of {ident}', 100)}; "
                       f"catalogue_sha256: {cat.get('content_sha256')}; item_sha256: {row.get('item_sha256')}")
        else:
            out.append(f"{said} not checked: {shown.line(row.get('reason') or '', f'references of {ident}')}")
    return out


def sections(entry, derived, shown, extra_gaps=()):
    """{section name: the lines of it} for the sections the entry has something under, in the order of SECTION_NAMES."""
    f, ident, kind = entry.fields, entry.key, entry.kind
    out = {}

    def say(name, key, value, cap=TEXT_CAP):
        out.setdefault(name, []).append(f"{key}: {shown.line(value, f'{key} of {ident}', cap)}")

    say("summary", "kind", kind)
    if entry.version is not None:
        say("summary", "version", str(entry.version))
    say("summary", "state", derived.state[entry.key])
    say("summary", "created", f.get("created") or "")
    for key in ("replaces", "review_date"):
        if f.get(key):
            say("summary", key, f[key])
    for flag in derived.flags.get(entry.key, []):
        say("summary", "flag", flag)
    if entry.private:
        say("summary", "private", "yes")
    if kind == "plan":
        if f.get("title"):
            say("summary", "title", f["title"])
        if f.get("summary"):
            say("summary", "description", f["summary"])
        for name in SECTIONS:
            if f.get(name):
                out[name] = _step_lines(shown, ident, name, f[name])
    elif kind == "label":
        for key in ("definition", "naming_rule", "proposal"):
            if f.get(key):
                out[key] = [shown.line(f[key], f"{key} of {ident}")]
        if f.get("techniques"):
            out["techniques"] = shown.lines(f["techniques"], f"techniques of {ident}", 100)
    else:
        say("summary", "by", f.get("by") or "")
        say("summary", "by_model", "true (suggested)" if f.get("by_model") else "false")
        say("summary", "plan_ref", f.get("plan_ref") or "")
        sample = f.get("sample") if isinstance(f.get("sample"), dict) else None
        if sample:
            out["sample"] = [f"sha256: {sample.get('sha256')}", f"size: {sample.get('size')}",
                             f"file_kind: {shown.line(sample.get('file_kind') or '', f'file_kind of {ident}', 100)}"]
        if f.get("findings"):
            out["findings"] = [f"{n}. [{shown.line(x.get('section') or '', f'finding {n}', 60)}] "
                               f"{shown.line(x.get('text') or '', f'finding {n} of {ident}')}"
                               for n, x in enumerate(f["findings"], 1) if isinstance(x, dict)]
        if f.get("indicators"):
            lines = []
            for n, x in enumerate((i for i in f["indicators"] if isinstance(i, dict)), 1):
                label = f"indicator {n} of {ident}"
                lines.append(f"indicator {n}: {shown.line(x.get('type') or 'text', label, 60)} {shown.indicator_value(x, label)}"
                             f" | found in: {shown.line(x.get('found_in') or '', label)} | confidence: "
                             f"{shown.line(x.get('confidence') or 'low', label, 20)}")
            out["indicators"] = lines
        if f.get("embedded"):
            out["embedded"] = [f"item {n}: sha256 {x.get('sha256')}, size {x.get('size')}"
                               for n, x in enumerate(f["embedded"], 1) if isinstance(x, dict)]
        cls = f.get("classification")
        if isinstance(cls, dict):
            lines = [f"labels: {', '.join(shown.lines(cls.get('labels'), f'labels of {ident}', 100))}",
                     f"techniques: {', '.join(shown.lines(cls.get('techniques'), f'techniques of {ident}', 100))}",
                     f"confidence: {shown.line(cls.get('confidence') or '', f'confidence of {ident}', 20)}",
                     f"would_change: {shown.line(cls.get('would_change') or '', f'would_change of {ident}')}"]
            out["classification"] = lines
    refs = _reference_lines(shown, ident, f.get("reference_checks"))
    if refs:
        out["references"] = refs
    for name, items in (("gap", [*_list(f.get("gap_notes")), *extra_gaps]), ("default", _list(f.get("defaults")))):
        for item in shown.lines(items, f"{name}s of {ident}"):
            out.setdefault("gaps", []).append(f"{name}: {item}")
    return {name: out[name] for name in SECTION_NAMES[kind] if name in out}


def decision_sections(entry, derived, shown):
    f = entry.fields
    out = {"summary": [f"{key}: {shown.line(str(f.get(key)), f'{key} of {entry.id}', 200)}"
                       for key in ("target", "decision", "by", "date")]}
    out["summary"].append(f"standing: {derived.standing[entry.id]}")
    if f.get("reason"):
        out["reason"] = [shown.line(f["reason"], f"reason of {entry.id}")]
    return out


def safe_fields(entry, shown):
    """The stored keys the schema defines as a form that holds only lines, numbers and booleans; an indicator's value is
    defanged by its type's rule again."""
    from .model import KEYS
    fields = {k: entry.fields[k] for k in KEYS[entry.kind] if k in entry.fields}
    held = fields.pop("indicators", None) if entry.kind == "record" else None
    out = {k: shown.value(v, f"{k} of {entry.key}") for k, v in sorted(fields.items())}
    if isinstance(held, list):
        out["indicators"] = []
        for n, ind in enumerate(held, 1):
            if not isinstance(ind, dict):
                continue
            label = f"indicator {n} of {entry.key}"
            out["indicators"].append({"type": shown.line(ind.get("type") or "text", label, 60), "value": shown.indicator_value(ind, label),
                                      "found_in": shown.line(ind.get("found_in") or "", label),
                                      "confidence": shown.line(ind.get("confidence") or "low", label, 20)})
    out["id"] = entry.id
    if entry.kind == "plan":
        for name in SECTIONS:
            if isinstance(out.get(name), list):
                out[name] = [_gated_step(raw, step) for raw, step in zip(fields.get(name) or [], out[name])]
    return out


def _gated_step(raw, shown_step):
    """A shown step; one that is not read-only carries its derived gate and the fixed sentence (never stored)."""
    gate = gate_of(raw.get("action_effect")) if isinstance(raw, dict) and isinstance(shown_step, dict) else None
    return shown_step if gate is None else {**shown_step, "gate": gate, "gated": GATE_SENTENCE}

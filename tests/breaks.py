"""Deliberate breaks, built at run time, for the scenarios (design, Testing: "Scenarios with deliberate breaks"): each is one change to
a COPY of a scenario's final folder, or to a printed findings document or answer, and the independent checker must refuse it.

A scenario's folder gets a small set of records of its own added first (the graft: a plan, a label, an accepted record with its
decision, a draft, a model's record, a rejected one and a superseded one), so that every scenario has something to break; it must
still be clean for the checker before a break is made. Every live-looking value here is put together from pieces."""
import copy
import json

from dissectlib import lint

from . import lintdata as L

HT = "ht" + "tp"
AT = "@"
LIVE = {
    "domain": "evil" + ".example.invalid",
    "url": HT + "s://x" + ".example.invalid/a",
    "address": "198" + ".51.100.7",
    "email": "user" + AT + "example" + ".invalid",
    "file-hash": "not-a-hash",
    "file-name": "dl-" + HT + "://x[.]example[.]invalid",
    "path": "/srv/a" + AT + "b",
    "registry-key": "HKCU\\k" + AT + "v",
    "mutex": "m" + AT + "x",
    "text": "see f" + "tp://x[.]invalid",
}
SAMPLE_KEYS = ("path", "bytes", "content", "base64")


def graft(folder):
    """Add the records every break works on. `folder` is a Path of a data folder; returns the stems it wrote."""
    plan = L.plan("graft", "Graft", "A plan for the graft.", L.full_sections("graft file"))
    gated = L.full_sections("gated file")
    gated["inspect"][0]["action_effect"] = "changes"
    gated["handling"][0]["action_effect"] = "destructive"
    gated_plan = L.plan("gated", "Gated", "A plan whose steps are not all read-only.", gated)
    lab = L.label("cap.graft", "A capability for the graft.", "cap. then a noun", ["T1059"], "A person proposes it.")
    good = L.ind("domain", "host[.]example[.]com", "the strings")
    cls = {"labels": ["cap.graft"], "techniques": ["T1059"], "confidence": "medium", "would_change": "A clean second look."}

    def rec(n, **kw):
        return L.record(n, "fk.graft", "fk.graft@1", indicators=[good], classification=cls,
                        findings=[{"section": "identify", "text": "A file of the graft kind."}], **kw)
    r1, r2, r3, r4, r5 = rec(9001), rec(9002), rec(9003, by="a model", by_model=True), rec(9004), rec(9005)
    r6 = rec(9006, replaces="ANL-9005")
    decisions = {
        "DEC-9001": L.decision(9001, "ANL-9001", L.whole_hash(r1, "record"), "accept"),
        "DEC-9004": L.decision(9004, "ANL-9004", L.whole_hash(r4, "record"), "reject", reason="Not enough evidence."),
    }
    L.write(str(folder), {"plans": {"fk.graft@1": plan, "fk.gated@1": gated_plan}, "labels": {"cap.graft@1": lab},
                          "records": {r["id"]: r for r in (r1, r2, r3, r4, r5, r6)}, "decisions": decisions})


def read(folder, sub, stem):
    return json.loads((folder / sub / f"{stem}.json").read_text(encoding="utf-8"))


def edit(folder, sub, stem, change, reseal=True):
    rec = read(folder, sub, stem)
    change(rec)
    if reseal and sub in L.KIND_OF_SUB:
        L.seal(rec, L.KIND_OF_SUB[sub])
    (folder / sub / f"{stem}.json").write_text(json.dumps(rec, indent=1, sort_keys=True, ensure_ascii=False), encoding="utf-8")


def _indicator_value(kind):
    def go(folder):
        edit(folder, "records", "ANL-9002", lambda r: r.__setitem__("indicators", [
            {"type": kind, "value": LIVE[kind], "found_in": "the strings", "confidence": "low"}]))
    return go


def _sample_key(key):
    return lambda folder: edit(folder, "records", "ANL-9002", lambda r: r["sample"].__setitem__(key, "x"))


def _stale(folder):
    edit(folder, "records", "ANL-9001", lambda r: r.__setitem__("by", "Another Person"))


# (name, change, kind of finding, code that must be among the new ones)
FOLDER_BREAKS = [(f"a live {kind} value written straight into a stored record", _indicator_value(kind), "problem", "S42")
                 for kind in LIVE]
FOLDER_BREAKS += [
    ("a live scheme in a finding statement", lambda f: edit(f, "records", "ANL-9002", lambda r: r["findings"][0].__setitem__(
        "text", "see " + HT + "://x.example.invalid/a")), "problem", "S42"),
    *[(f"a `{key}` key under sample", _sample_key(key), "problem", "S40") for key in SAMPLE_KEYS],
    ("a sample hash of the wrong shape", lambda f: edit(f, "records", "ANL-9002", lambda r: r["sample"].__setitem__("sha256", "abc")),
     "problem", "SCHEMA"),
    *[(f"a stored `{key}` on a step", lambda f, k=key: edit(f, "plans", "fk.graft@1", lambda r: r["inspect"][0].__setitem__(k, "approve")),
       "problem", "S61") for key in ("gate", "gated")],
    ("a hash that does not recompute", lambda f: edit(f, "records", "ANL-9002", lambda r: r.__setitem__("by", "Other"), reseal=False),
     "problem", "S07"),
    ("a stored computed field `state`", lambda f: edit(f, "records", "ANL-9002", lambda r: r.__setitem__("state", "accepted-stated")),
     "problem", "S08"),
    ("a stored computed field `suggested`", lambda f: edit(f, "records", "ANL-9002", lambda r: r.__setitem__("suggested", True)),
     "problem", "S08"),
    ("a decision naming a missing record", lambda f: edit(f, "decisions", "DEC-9001", lambda r: r.__setitem__("target", "ANL-9999")),
     "problem", "S54"),
    ("a record changed after its acceptance: a stale note", _stale, "note", "S10"),
    ("a float", lambda f: edit(f, "records", "ANL-9002", lambda r: r.__setitem__("weight", 1.5)), "problem", "S37"),
    ("a control character", lambda f: edit(f, "records", "ANL-9002", lambda r: r.__setitem__("by", "A\x07B")), "problem", "S32"),
    ("a replaces cycle", lambda f: edit(f, "records", "ANL-9005", lambda r: r.__setitem__("replaces", "ANL-9006")), "problem", "S54"),
]


def _entry(doc, rid, state, label):
    base = copy.deepcopy(doc["records"][0])
    base.update(id=rid, state=state, label=label)
    return base


def _append(key, make):
    def go(doc):
        doc[key].append(make(doc))
    return go


def _first_stated(doc):
    return next(r for r in doc["records"] if r["label"] == "stated")


def _entry_of(doc, rid):
    return next(r for r in doc["records"] if r["id"] == rid)


DOCUMENT_BREAKS = [
    ("one indicator turned live", lambda d: d["indicators"][0].__setitem__("value", LIVE["domain"]), "S43"),
    ("a draft record marked as a stated claim", lambda d: _entry_of(d, "ANL-9002").__setitem__("label", "stated"), "S38"),
    ("a suggested record marked as a stated claim", lambda d: _entry_of(d, "ANL-9003").__setitem__("label", "stated"), "S38"),
    ("a rejected record included", _append("records", lambda d: _entry(d, "ANL-9004", "rejected-stated", "draft")), "S38"),
    ("a superseded record included", _append("records", lambda d: _entry(d, "ANL-9005", "superseded", "draft")), "S38"),
    ("an indicator that no stored record holds", _append("indicators", lambda d: {
        "type": "domain", "value": "never[.]stored[.]example[.]org", "found_in": "x", "confidence": "low",
        "record_id": "ANL-9001", "state": "accepted-stated", "label": "stated"}), "S38"),
    ("a label that no stored record holds", _append("labels", lambda d: {
        "label_id": "cap.never-held", "record_id": "ANL-9001", "state": "accepted-stated", "label": "stated"}), "S38"),
    ("a technique that no stored record holds", _append("techniques", lambda d: {
        "technique": "T9999", "record_id": "ANL-9001", "confidence": "low", "state": "accepted-stated", "label": "stated"}), "S38"),
    ("something shaped like sample content", lambda d: _entry_of(d, "ANL-9001").__setitem__("sample", {
        **_entry_of(d, "ANL-9001")["sample"], "base64": "QUJD"}), "S40"),
    ("a record entry that carries content", lambda d: _entry_of(d, "ANL-9001").__setitem__("content", "x"), "S40"),
    ("a record that is not stored", _append("records", lambda d: _entry(d, "ANL-0777", "draft", "draft")), "S38"),
    ("a state the stored folder does not derive", lambda d: _entry_of(d, "ANL-9002").__setitem__("state", "accepted-stated"), "S09"),
]

ANSWER_BREAKS = [
    ("a live scheme in a note", lambda a: a["notes"].append("see " + HT + "://x.example.invalid/a"), "S43"),
    ("an id and version in a sentence (a bare at-sign)", lambda a: a["notes"].append("follows fk.graft" + AT + "1"), "S43"),
    ("a state that is not the derived one", lambda a: a["data"]["items"][0].__setitem__("state", "accepted-stated")
     if a["data"]["items"][0]["state"] != "accepted-stated" else a["data"]["items"][0].__setitem__("state", "draft"), "S09"),
    ("a trust word beyond drafted", lambda a: a["data"]["items"][0].__setitem__("trust_status", "reviewed"), "S13"),
    ("a clock time in a text", lambda a: a["notes"].append("written at 2026-12-08T10:11:12Z"), "S33"),
]


def _lines_without(answer, prefix):
    answer["data"]["text"] = "\n".join(x for x in answer["data"]["text"].split("\n") if not x.strip().startswith(prefix))


def _steps_of(answer):
    return [step for name in ("identify", "deconstruct", "inspect", "study", "extract", "classify", "handling")
            for step in answer["data"]["record"].get(name, [])]


def _drop_gate(answer):
    _lines_without(answer, "gate:")
    for step in _steps_of(answer):
        step.pop("gate", None)


def _drop_sentence(answer):
    _lines_without(answer, "gated:")
    for step in _steps_of(answer):
        step.pop("gated", None)


def _destructive_with_approve(answer):
    answer["data"]["text"] = answer["data"]["text"].replace("gate: two-person", "gate: approve")
    for step in _steps_of(answer):
        if step.get("gate") == "two-person":
            step["gate"] = "approve"


SENTENCE = ("not a static step: needs a person's approval and an isolated analysis place that a person has confirmed; "
            "this library neither sets up nor checks that place")
GATES = {"changes": "approve", "destructive": "two-person"}


def gated_answer(folder):
    """A printed `get` of the grafted plan fk.gated, made by hand from the stored file (the graft is read by the checker alone):
    each step that is not read-only has its gate word and the fixed sentence beside it, in the text and in the record."""
    stored = read(folder, "plans", "fk.gated@1")
    lines, record = [], {}
    for name in ("identify", "deconstruct", "inspect", "study", "extract", "classify", "handling"):
        record[name] = []
        for number, step in enumerate(stored[name], 1):
            shown = {"text": step["text"], "action_effect": step["action_effect"]}
            lines += [f"{number}. {step['text']}", f"   action_effect: {step['action_effect']}"]
            if step["action_effect"] in GATES:
                shown.update(gate=GATES[step["action_effect"]], gated=SENTENCE)
                lines += [f"   gate: {GATES[step['action_effect']]}", f"   gated: {SENTENCE}"]
            record[name].append(shown)
    return {"schema": "library-answer/1", "library": "dissect", "version": "0.1.0", "command": "get", "ok": True, "private": False,
            "notes": [], "cut": False, "data": {"id": "fk.gated@1", "kind": "plan", "text": "\n".join(lines), "record": record}}


# a `get` of the grafted plan that holds a step that changes and a step that destroys: each break is one change to the printed answer
GATE_BREAKS = [
    ("the gate word removed from an output", _drop_gate, "S62"),
    ("the fixed sentence removed from an output", _drop_sentence, "S62"),
    ("a destructive step shown with approve", _destructive_with_approve, "S62"),
]


def new_findings(folder, **kw):
    """(problems, notes) of the folder."""
    return lint.check_folder(str(folder), **kw)

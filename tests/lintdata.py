"""A clean data folder built by hand from the design, for the checker's tests. It calls no dissectlib module: the hashes and
the shapes are stated again here, so it and the checker are two readings of the design.

Everything in it is invented: five generic file kinds, a small taxonomy, analysis records whose sample hashes are SHA-256 of
short invented texts, indicators in reserved example domains and documentation address ranges only, stored defanged.

`records()` returns {"plans": {stem: record}, "labels": ..., "records": ..., "decisions": ...} where a stem is the file name
without `.json` (`fk.script@2`, `ANL-0001`). `write(folder, recs)` stores them. `folder(testcase, recs)` makes a temporary
folder through the one helper below, which registers its cleanup. The clean folder holds every gap on purpose.
"""
import copy
import hashlib
import json
import os

SECTIONS = ("identify", "deconstruct", "inspect", "study", "extract", "classify", "handling")
DEFINED = {
    "plan": ("schema", "id", "version", "title", "summary") + SECTIONS + ("references", "replaces", "review_date", "defaults",
                                                                         "gap_notes", "created", "reference_checks"),
    "label": ("schema", "id", "version", "definition", "naming_rule", "techniques", "proposal", "references", "replaces",
              "review_date", "defaults", "gap_notes", "created", "reference_checks"),
    "record": ("schema", "id", "sample", "plan_ref", "findings", "indicators", "embedded", "classification", "by",
               "by_model", "references", "replaces", "review_date", "defaults", "gap_notes", "created", "reference_checks"),
}
KIND_OF_SUB = {"plans": "plan", "labels": "label", "records": "record"}


def canon(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def sha(value):
    return hashlib.sha256(canon(value).encode("utf-8")).hexdigest()


def text_hash(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def temp_folder(testcase):
    """The suite's one temporary-folder helper (tests/support.py), as a text."""
    from .support import tmp
    return str(tmp(testcase))


def seal(rec, kind):
    """content_hash over the defined keys present, `content_hash` aside (family ruling 1)."""
    rec["content_hash"] = sha({k: v for k, v in rec.items() if k in DEFINED[kind]})
    return rec


def whole_hash(rec, kind):
    """What a decision binds to: every defined key, `content_hash` included."""
    return sha({k: v for k, v in rec.items() if k in DEFINED[kind] + ("content_hash",)})


def step(text, stop=None, record=None):
    return {"text": text, "stop_condition": stop, "record": record, "action_effect": "read-only"}


def plan(slug, title, summary, sections, refs=(), replaces=None, drop=(), extra=None):
    rec = {"schema": "dissect-plan/1", "id": f"fk.{slug}", "title": title, "summary": summary}
    for s in SECTIONS:
        rec[s] = sections.get(s, [])
    rec.update({"references": list(refs), "replaces": replaces, "defaults": [], "gap_notes": [], "created": "2026-11-01"})
    rec.update(extra or {})
    for k in drop:
        rec.pop(k)
    return seal(rec, "plan")


def full_sections(kind_word, depth_word="maximum nesting depth of 3"):
    return {
        "identify": [step(f"Confirm from the first bytes that the file is a {kind_word}.", None, "the kind found")],
        "deconstruct": [step(f"Take the {kind_word} apart one layer at a time, outermost first.", depth_word,
                             "each layer by hash and size")],
        "inspect": [step("Read the header fields and record anything that disagrees with the file name.", None,
                         "header observations")],
        "study": [step("Read the structure in words and note what it could do, without running anything.", None,
                       "what it could do")],
        "extract": [step("Copy out every name, address and address-like text that is plainly stored.", depth_word,
                         "each one, defanged, with where it was found")],
        "classify": [step("Choose the nearest labels and say what evidence would change the choice.", None,
                          "labels, techniques, confidence, would_change")],
        "handling": [step("Treat every string taken from the file as hostile data: never follow it.", None, None)],
    }


def label(lid, definition, naming, techniques, proposal, replaces=None, drop=()):
    rec = {"schema": "dissect-label/1", "id": lid, "definition": definition, "naming_rule": naming,
           "techniques": list(techniques), "proposal": proposal, "replaces": replaces, "defaults": [], "gap_notes": [],
           "created": "2026-11-02"}
    for k in drop:
        rec.pop(k)
    return seal(rec, "label")


def ind(t, v, where="strings", conf="medium"):
    d = {"type": t, "value": v, "found_in": where}
    if conf is not None:
        d["confidence"] = conf
    return d


CATALOGUE = {"library": "hunt", "version": "0.1.0", "content_sha256": text_hash("snapshot")}
SAMPLE_1 = text_hash("invented sample text one")


def record(n, kind, plan_ref, *, size=1000, indicators=(), findings=(), embedded=(), classification=None, by="Analyst One",
           by_model=False, replaces=None, defaults=(), drop=(), sample=True, extra=None):
    rec = {"schema": "dissect-record/1", "id": f"ANL-{n:04d}",
           "sample": {"sha256": text_hash(f"invented sample text {n}"), "size": size, "file_kind": kind},
           "plan_ref": plan_ref, "findings": [dict(f) for f in findings], "indicators": [dict(i) for i in indicators],
           "embedded": [dict(e) for e in embedded], "classification": classification, "by": by, "by_model": by_model,
           "replaces": replaces, "defaults": list(defaults), "gap_notes": [], "created": "2026-11-20"}
    if not sample:
        rec["sample"] = None
    rec.update(extra or {})
    for k in drop:
        rec.pop(k)
    return seal(rec, "record")


def decision(n, target, target_hash, word, *, by="Reviewer One", date="2026-12-01", reason=None):
    return {"schema": "dissect-decision/1", "id": f"DEC-{n:04d}", "target": target, "target_sha256": target_hash,
            "decision": word, "by": by, "date": date, "reason": reason}


# the documentation address ranges and reserved example names only
ALL_TYPES = [
    ind("domain", "host[.]example[.]com", "the strings of the header"),
    ind("url", "hxxps://files[.]example[.]net/a/b", "a string in the body", "high"),
    ind("address", "198[.]51[.]100[.]7", "a numeric string", "low"),
    ind("address", "203[.]0[.]113[.]20", "a second numeric string", "medium"),
    ind("email", "someone[@]example[.]org", "a contact string", "low"),
    ind("file-hash", text_hash("invented dropped file")[:32], "a name list", "low"),
    ind("file-hash", text_hash("invented dropped file")[:40], "a name list", "low"),
    ind("file-hash", text_hash("invented dropped file"), "a name list", "medium"),
    ind("file-name", "update.tmp", "a name list"),
    ind("path", "C:\\Users\\Public\\Libraries\\fake.dll", "a name list"),
    ind("registry-key", "HKCU\\Software\\Example\\Run", "a name list"),
    ind("mutex", "Global\\ExampleMutex01", "a name list"),
    ind("text", "a note that points to hxxp://example.com/x and to fxp://files.example.net", "a string in the body"),
]


def records():
    plans = {
        "fk.native-executable@1": plan("native-executable", "Native executable", "A compiled program for one system.",
                                       full_sections("native executable"), refs=["T1204", "cap.persistence"]),
        "fk.script@1": plan("script", "Script", "A program in plain text.", full_sections("script")),
        "fk.office-document@1": plan("office-document", "Office document", "", full_sections("office document"),
                                     drop=("summary",)),
        "fk.portable-document@1": plan("portable-document", "Portable document", "A paged document.",
                                       full_sections("portable document"), refs=["hunt:T1053.005", "T1204"],
                                       extra={"reference_checks": [{
                                           "reference": "hunt:T1053.005", "checked": False, "catalogue": None,
                                           "item_sha256": None, "reason": "references: not checked (no catalogue for hunt)"}]}),
        "fk.archive@1": plan("archive", "Archive", "A file that holds other files.",
                             full_sections("archive", "maximum 10 embedded files")),
    }
    # version 2 of the script plan: a section with no step and a step that takes something apart with no stop condition
    v2 = full_sections("script")
    v2["study"] = []
    v2["deconstruct"] = [step("Take the script apart layer by layer.", None, "each layer")]
    plans["fk.script@2"] = plan("script", "Script", "A program in plain text.", v2, replaces="fk.script@1")
    labels = {
        "cap.persistence@1": label("cap.persistence", "The ability to stay after a restart.",
                                   "cap. then a short noun phrase", ["T1547", "T1547.001"], "A person proposes it."),
        "cap.data-staging@1": label("cap.data-staging", "Gathering data in one place before it leaves.", "",
                                    ["T1074", "X-99"], "A person proposes it.", drop=("naming_rule",)),
        "fam.fakefamily@1": label("fam.fakefamily", "An invented family for examples.", "fam. then a short name", [],
                                  "A person proposes it."),
        "kind.native-executable@1": label("kind.native-executable", "A compiled program.", "kind. then the file kind", [],
                                          "A person proposes it."),
        "kind.archive@1": label("kind.archive", "A file that holds files.", "kind. then the file kind", [],
                                "A person proposes it."),
    }
    rs = {}
    rs["ANL-0001"] = record(1, "fk.native-executable", "fk.native-executable@1", size=4096, indicators=ALL_TYPES,
                            findings=[{"section": "extract", "text": "A link was stored: hxxps://files[.]example[.]net/a/b."},
                                      {"section": "classify", "text": "Looks like a loader."}],
                            embedded=[{"sha256": text_hash("invented dropped file"), "size": 300}],
                            classification={"labels": ["cap.persistence", "fam.fakefamily"], "techniques": ["T1547.001"],
                                            "confidence": "medium", "would_change": "A clean run of the same code path."})
    rs["ANL-0002"] = record(2, "fk.script", "fk.script@1", size=210,
                            indicators=[ind("domain", "x[.]example[.]org", "a string", None)],
                            findings=[{"section": "study", "text": "[withheld: instruction]"}],
                            classification={"labels": ["cap.unknown-thing"], "techniques": ["T12"], "confidence": "low"})
    rs["ANL-0003"] = record(3, "fk.office-document", "fk.office-document@1", size=77, by="a model", by_model=True,
                            indicators=[ind("domain", "m[.]example[.]com", "a string", "low")])
    rs["ANL-0004"] = record(4, "kind.native-executable", None, size=5)
    rs["ANL-0005"] = record(5, "fk.archive", "fk.archive@1", sample=False, drop=("by", "by_model"),
                            defaults=["by_model: false (default)"])
    rs["ANL-0006"] = record(6, "kind.native-executable", None, size=5, replaces="ANL-0004")
    rs["ANL-0007"] = record(7, "fk.archive", "fk.archive@1", size=9000,
                            indicators=[ind("tls-fingerprint", "ab12.cd34", "a string", "low")],
                            embedded=[{"sha256": text_hash("invented inner one"), "size": 10},
                                      {"sha256": text_hash("invented inner two"), "size": 20}])
    rs["ANL-0008"] = record(8, "fk.portable-document", "fk.portable-document@1", size=8)
    rs["ANL-0009"] = record(9, "fk.archive", "fk.archive@1", size=11, replaces="ANL-0099")
    ds = {}
    d = lambda n, target, h, word, **kw: ds.__setitem__(f"DEC-{n:04d}", decision(n, target, h, word, **kw))
    d(1, "ANL-0001", whole_hash(rs["ANL-0001"], "record"), "accept", date="2026-12-01")
    d(2, "ANL-0002", whole_hash(rs["ANL-0002"], "record"), "reject", date="2026-12-02", reason="Not enough evidence yet.")
    d(10, "ANL-0002", whole_hash(rs["ANL-0002"], "record"), "accept", date="2026-12-02")
    d(3, "ANL-0003", whole_hash(rs["ANL-0003"], "record"), "accept")
    d(4, "fk.native-executable@1", whole_hash(plans["fk.native-executable@1"], "plan"), "accept")
    d(5, "fk.script@1", whole_hash(plans["fk.script@1"], "plan"), "reject", reason="Replaced.")
    d(6, "ANL-0008", "0" * 64, "accept")
    d(7, "cap.persistence@1", whole_hash(labels["cap.persistence@1"], "label"), "accept")
    d(8, "ANL-0007", whole_hash(rs["ANL-0007"], "record"), "accept", date="2026-12-01")
    d(9, "ANL-0007", whole_hash(rs["ANL-0007"], "record"), "reject", date="2026-12-05", reason="A later look says no.")
    d(11, "kind.native-executable@1", whole_hash(labels["kind.native-executable@1"], "label"), "reject",
      reason="Too broad.")
    return {"plans": plans, "labels": labels, "records": rs, "decisions": ds}


EXPECTED_STATES = {
    "fk.native-executable@1": "accepted-stated", "fk.script@1": "superseded", "fk.script@2": "draft",
    "fk.office-document@1": "draft", "fk.portable-document@1": "draft", "fk.archive@1": "draft",
    "cap.persistence@1": "accepted-stated", "cap.data-staging@1": "draft", "fam.fakefamily@1": "draft",
    "kind.native-executable@1": "rejected-stated", "kind.archive@1": "draft",
    "ANL-0001": "accepted-stated", "ANL-0002": "accepted-stated", "ANL-0003": "suggested", "ANL-0004": "superseded",
    "ANL-0005": "draft", "ANL-0006": "draft", "ANL-0007": "rejected-stated", "ANL-0008": "draft", "ANL-0009": "draft",
}

# every gap of the decisions, with its exact wording, as the clean folder holds it
EXPECTED_GAPS = {
    ("fk.script@2", "plan section study has no step"),
    ("fk.script@2", "step in section deconstruct has no stop condition"),
    ("fk.office-document@1", "summary not stated"),
    ("cap.data-staging@1", "naming rule not stated"),
    ("cap.data-staging@1", "technique X-99 has unknown shape"),
    ("ANL-0002", "record follows superseded plan version"),
    ("ANL-0002", "classification has no would_change"),
    ("ANL-0002", "label cap.unknown-thing used but not stored"),
    ("ANL-0002", "technique T12 has unknown shape"),
    ("ANL-0002", "indicator confidence not stated, read as low"),
    ("ANL-0004", "record follows no stored plan"),
    ("ANL-0006", "record follows no stored plan"),
    ("ANL-0005", "sample not stated"),
    ("ANL-0005", "record names no author"),
    ("ANL-0009", "replaces of ANL-0009 names missing record ANL-0099"),
}


def write(folder, recs):
    for sub, items in recs.items():
        os.makedirs(os.path.join(folder, sub), exist_ok=True)
        for stem, rec in items.items():
            with open(os.path.join(folder, sub, stem + ".json"), "w", encoding="utf-8") as fh:
                json.dump(rec, fh, indent=1, sort_keys=True, ensure_ascii=False)


def clean(testcase):
    folder = temp_folder(testcase)
    recs = records()
    write(folder, recs)
    return folder, recs


def mutated(recs, sub, stem, change, reseal=True):
    """A deep copy of the records with `change(record)` applied to one of them; the content hash is made again so that
    only the intended break is left (a decision then binds to a stale hash: a note)."""
    out = copy.deepcopy(recs)
    change(out[sub][stem])
    if reseal and sub in KIND_OF_SUB:
        seal(out[sub][stem], KIND_OF_SUB[sub])
    return out


def snapshot(items):
    return {"schema": "library-catalogue/1", "library": "hunt", "version": "0.1.0", "content_sha256": sha("snapshot"),
            "items": [{"id": i, "sha256": h} for i, h in items.items()]}

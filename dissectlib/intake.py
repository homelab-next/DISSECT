"""Intake (design 2): `dissect add FILE...` reads TOML or JSON RECORD files as HOSTILE data and stores them as plans, labels and
analysis records. A record file is never a sample: nothing here takes a path to one. Only an unreadable file is turned away
(not text, not UTF-8, over the size cap, not TOML or JSON, not a table, a schema that is not ours); everything else is kept with a
stated default or a gap note. Every text is one printable line with a limit; every indicator value, every `where found` and every
text that holds a scheme or an at-sign is defanged by the one rule of `dissectlib.defang`; no float is stored.
"""

import datetime
import hashlib
import os
import re
import tomllib

from . import canon, contract, defang, safefile, snapshot, state, store as stores, text, write
from .model import (ACTION_EFFECTS, CONFIDENCE, DECISION, EMBEDDED_CAP, FINDINGS_CAP, GAP_NOTES_CAP, INDICATOR_TYPES, INDICATORS_CAP,
                    INTAKE_BYTES, INTAKE_FILES_CAP, KEYS, LABEL, LABEL_ID, LABEL_PREFIXES, NOTES, PLAN, PLAN_ID, RECORD,
                    RECORD_ID, REFS_CAP, SCHEMA_OF, SECTIONS, SIZE_MAX, STEPS_CAP, TAGS_CAP, TAKES_APART, TECHNIQUE, TEXT_CAP,
                    VERSION_MAX)

SHA = re.compile(r"[0-9a-fA-F]{64}")
TOKEN_REF = re.compile(r"[a-z][a-z0-9]{1,15}:\S.{0,198}")
PLAN_REF = re.compile(rf"({PLAN_ID})@([0-9]{{1,6}})")
DEPTH = 40


class Unreadable(Exception):
    pass


class Ctx:
    """What one file's reading collects: the answer's notes (cuts), the record's gap notes and defaults."""

    def __init__(self, date):
        self.notes, self.gaps, self.defaults, self.date = [], [], [], date
        self.floats = 0

    def gap(self, said):
        if said not in self.gaps:
            self.gaps.append(said)

    def default(self, said):
        if said not in self.defaults:
            self.defaults.append(said)

    def cut(self, said):
        if said not in self.notes:
            self.notes.append(said)

    def line(self, value, label, cap=TEXT_CAP):
        """One printable line, cut at its cap, schemes and at-signs written as the rule says; a value that is not a text is ''."""
        line, cut = text.one_line(value, cap)
        if cut:
            self.cut(f"cut: {label} is longer than {cap} characters")
        return defang.prose(line)

    def listed(self, value, label, cap, each=TEXT_CAP):
        """(the entries that are texts, one line each, up to cap; the rest cut and counted)."""
        if value is None:
            return []
        if not isinstance(value, list):
            self.gap(f"{label} is not a list, read as empty")
            return []
        if len(value) > cap:
            self.cut(f"cut: {len(value) - cap} {label} not stored")
        out = []
        for item in value[:cap]:
            if isinstance(item, str) and item.strip():
                out.append(self.line(item, label, each))
        return [x for x in out if x]


def scrub(value, ctx, depth=0):
    """The value as plain data: a float is nothing (never stored), a date or time is its text, a key is a text, deep is cut."""
    if depth > DEPTH:
        return None
    if isinstance(value, float):
        ctx.floats += 1
        return None
    if isinstance(value, (datetime.date, datetime.time)):
        return value.isoformat()
    if isinstance(value, dict):
        return {str(k): scrub(v, ctx, depth + 1) for k, v in value.items()}
    if isinstance(value, list):
        return [scrub(v, ctx, depth + 1) for v in value]
    return value


def parse(path):
    """(the table in a record file) or Unreadable: its message names the reason in fixed words and holds nothing of the file."""
    try:
        body = safefile.read_record_file(path, INTAKE_BYTES)
    except safefile.Unreadable as bad:
        raise Unreadable(str(bad)) from None
    stripped = body.lstrip("\ufeff \t\r\n")
    table = None
    if stripped.startswith(("{", "[")):
        try:
            table = canon.loads(stripped)
        except (ValueError, RecursionError):
            table = None                    # a TOML file may start with a table header: read it as TOML next
    if table is None:
        try:
            table = tomllib.loads(body.lstrip("\ufeff"))
        except (ValueError, RecursionError, tomllib.TOMLDecodeError):
            raise Unreadable("is not valid TOML or JSON") from None
    if not isinstance(table, dict):
        raise Unreadable("is not a table")
    return table


def kind_of(table):
    """plan, label or record, from its schema, else from its ID, else from its keys; None where it is none of them."""
    given = table.get("schema")
    if given is not None:
        for kind, schema in SCHEMA_OF.items():
            if given == schema:
                return kind
        raise Unreadable("does not say a schema this command adds (dissect-plan/1, dissect-label/1, dissect-record/1)")
    ident = table.get("id")
    if isinstance(ident, str):
        if re.fullmatch(PLAN_ID, ident.split("@")[0]):
            return "plan"
        if re.fullmatch(LABEL_ID, ident.split("@")[0]):
            return "label"
        if re.fullmatch(RECORD_ID, ident):
            return "record"
    for kind, keys in (("record", ("sample", "findings", "indicators", "classification")), ("plan", SECTIONS),
                       ("label", ("definition", "naming_rule", "proposal"))):
        if any(k in table for k in keys):
            return kind
    raise Unreadable("is not a plan, a label or a record")


def make_id(ctx, given, prefix_pattern, prefixes, title, table):
    """An ID of the form `<prefix>.<slug>`: the one given when it fits, else made from what the file says, else from a hash."""
    if isinstance(given, str) and re.fullmatch(prefix_pattern, given):
        return given
    pool = given if isinstance(given, str) else ""
    slug = re.sub(r"[^a-z0-9]+", "-", text.fold(pool or title)).strip("-")
    slug = re.sub(r"^[^a-z]+", "", slug)[:30].rstrip("-")
    if len(slug) < 2:
        slug = "unnamed-" + hashlib.sha256(canon.canonical(table)).hexdigest()[:12]
    made = f"{prefixes[0]}.{slug}"
    if not re.fullmatch(prefix_pattern, made):
        made = f"{prefixes[0]}.unnamed-" + hashlib.sha256(canon.canonical(table)).hexdigest()[:12]
    ctx.gap(f"id not of the form {prefixes[0]}.<slug>, read as {made}")
    return made


def read_version(ctx, table):
    given = table.get("version")
    if given is None:
        ctx.default("version: 1 (default)")
        return 1
    if type(given) is int and 1 <= given <= VERSION_MAX:
        return given
    ctx.gap("version is not a whole number from 1 to 999999, read as 1")
    return 1


def read_dates(ctx, table):
    created = table.get("created")
    if isinstance(created, str) and text.is_date(created):
        keep = created
    else:
        keep = ctx.date
        ctx.default(f"created: {ctx.date} (default, the date of the add)")
        if created is not None:
            ctx.gap("created is not a calendar date YYYY-MM-DD, read as the date of the add")
    review = table.get("review_date")
    if review is not None and not (isinstance(review, str) and text.is_date(review)):
        ctx.gap("review_date is not a calendar date YYYY-MM-DD, read as not stated")
        review = None
    return keep, review


def read_replaces(ctx, table, pattern):
    given = table.get("replaces")
    if given is None or given == "":
        return None
    if isinstance(given, str) and re.fullmatch(pattern, given):
        return given
    ctx.gap("replaces is not an ID of this kind, read as not stated")
    return None


def read_techniques(ctx, value, label):
    out = ctx.listed(value, label, TAGS_CAP, 100)
    for tag in out:
        if not re.fullmatch(TECHNIQUE, tag):
            ctx.gap(f"technique {text.safe_name(tag)} has unknown shape")
    return out


def reference_checks(ctx, refs, snaps):
    """One row `{reference, checked, catalogue, item_sha256, reason}` for each reference of the form `<token>:<id>` (design 2.6);
    an entry of another form is a tag (a taxonomy ID or a technique) and has no row."""
    rows = []
    for ref in refs:
        if not TOKEN_REF.fullmatch(ref):
            continue
        token, _ = snapshot.split_reference(ref)
        snap = snaps.get(token) if snaps is not None else None
        row = {"reference": ref, "checked": False, "catalogue": None, "item_sha256": None, "reason": None}
        if snap is None:
            row["reason"] = f"references: not checked (no catalogue for {token})"
            ctx.default(row["reason"])
        else:
            found = snapshot.matches(snap, ref)
            if len(found) == 1:
                row.update(checked=True, item_sha256=snap.ids[found[0]],
                           catalogue={"library": snap.library, "version": snap.version, "content_sha256": snap.content_sha256})
            elif found:
                row["reason"] = f"names {len(found)} items of the {token} catalogue: a person must choose"
                ctx.gap(f"{text.safe_name(ref)} {row['reason']}")
            else:
                row["reason"] = f"names no item of the {token} catalogue"
                ctx.gap(f"{text.safe_name(ref)} {row['reason']}")
        rows.append(row)
    return rows


def finish(ctx, kind, fields, snaps_rows):
    """The stored form: gap notes and defaults capped, the keys of the schema in a fixed set, the content hash."""
    if len(ctx.gaps) > GAP_NOTES_CAP:
        ctx.cut(f"cut: {len(ctx.gaps) - GAP_NOTES_CAP} gap notes not stored")
    fields["gap_notes"] = ctx.gaps[:GAP_NOTES_CAP]
    fields["defaults"] = ctx.defaults[:GAP_NOTES_CAP]
    fields["reference_checks"] = snaps_rows
    if ctx.floats:
        fields["gap_notes"] = (fields["gap_notes"] + ["a number with a fraction was read as nothing: no float is stored"])[:GAP_NOTES_CAP]
    fields = {k: fields[k] for k in KEYS[kind] if k != "content_hash" and k in fields}
    fields["content_hash"] = stores.content_hash(kind, fields)
    return fields


# ---------------------------------------------------------------------------------------------------- plans

def step(ctx, raw, section, number):
    if isinstance(raw, str):
        raw = {"text": raw}
    if not isinstance(raw, dict):
        ctx.gap(f"step {number} in section {section} is not a table or a text, read as empty")
        raw = {}
    label = f"step {number} of {section}"
    out = {"text": ctx.line(raw.get("text"), label)}
    for key in ("stop_condition", "record"):
        value = raw.get(key)
        out[key] = ctx.line(value, label) or None if isinstance(value, str) else None
    effect = raw.get("action_effect")
    if effect is None:
        ctx.gap(f"step {number} in section {section} has no action_effect: read as destructive")
        effect = "destructive"
    elif not isinstance(effect, str) or effect not in ACTION_EFFECTS:
        ctx.gap(f"step {number} in section {section} has an action_effect that is not a known word: read as destructive")
        effect = ctx.line(effect, label, 40) if isinstance(effect, str) and effect.strip() else "destructive"
    out["action_effect"] = effect
    apart = raw.get("takes_apart")
    out["takes_apart"] = apart if isinstance(apart, bool) else section in TAKES_APART
    return out


def norm_plan(table, ctx, snaps):
    title = ctx.line(table.get("title"), "title")
    f = {"schema": PLAN, "id": make_id(ctx, table.get("id"), PLAN_ID, ("fk",), title, table), "version": read_version(ctx, table),
         "title": title, "summary": ctx.line(table.get("summary"), "summary")}
    if not f["title"]:
        ctx.gap("title not stated")
    if not f["summary"]:
        ctx.gap("summary not stated")
    for name in SECTIONS:
        raw = table.get(name)
        if raw is not None and not isinstance(raw, list):
            ctx.gap(f"plan section {name} is not a list of steps, read as empty")
            raw = []
        raw = raw or []
        if len(raw) > STEPS_CAP:
            ctx.cut(f"cut: {len(raw) - STEPS_CAP} steps not stored")
        f[name] = [step(ctx, s, name, n) for n, s in enumerate(raw[:STEPS_CAP], 1)]
        if not f[name]:
            ctx.gap(f"plan section {name} has no step")
        elif any(s["takes_apart"] and not s["stop_condition"] for s in f[name]):
            ctx.gap(f"step in section {name} has no stop condition")
    f["references"] = ctx.listed(table.get("references"), "references", REFS_CAP, 200)
    f["replaces"] = read_replaces(ctx, table, rf"{PLAN_ID}(?:@[0-9]{{1,6}})?")
    f["created"], f["review_date"] = read_dates(ctx, table)
    return finish(ctx, "plan", f, reference_checks(ctx, f["references"], snaps))


# ---------------------------------------------------------------------------------------------------- labels

def norm_label(table, ctx, snaps):
    f = {"schema": LABEL, "id": make_id(ctx, table.get("id"), LABEL_ID, LABEL_PREFIXES, "", table),
         "version": read_version(ctx, table)}
    for key, said in (("definition", "definition not stated"), ("naming_rule", "naming rule not stated")):
        f[key] = ctx.line(table.get(key), key)
        if not f[key]:
            ctx.gap(said)
    f["techniques"] = read_techniques(ctx, table.get("techniques"), "techniques")
    f["proposal"] = ctx.line(table.get("proposal"), "proposal")
    if not f["proposal"]:
        ctx.gap("proposal not stated")
    f["references"] = ctx.listed(table.get("references"), "references", REFS_CAP, 200)
    f["replaces"] = read_replaces(ctx, table, rf"{LABEL_ID}(?:@[0-9]{{1,6}})?")
    f["created"], f["review_date"] = read_dates(ctx, table)
    return finish(ctx, "label", f, reference_checks(ctx, f["references"], snaps))


# ---------------------------------------------------------------------------------------------------- records

def whole(value, cap=SIZE_MAX):
    return type(value) is int and 0 <= value <= cap


def read_sample(ctx, raw):
    if not isinstance(raw, dict):
        if raw is not None:
            ctx.gap("sample is not a table, read as not stated")
        ctx.gap("sample not stated")
        return {"sha256": None, "size": None, "file_kind": None}
    out = {"sha256": None, "size": None, "file_kind": None}
    given = raw.get("sha256")
    if isinstance(given, str) and SHA.fullmatch(given.strip()):
        out["sha256"] = given.strip().lower()
    else:
        ctx.gap("sample sha256 is not a SHA-256, read as not stated")
    if whole(raw.get("size")):
        out["size"] = raw["size"]
    else:
        ctx.gap("sample size is not a whole number, read as not stated")
    kind = raw.get("file_kind")
    if isinstance(kind, str) and re.fullmatch(PLAN_ID, kind.strip()):
        out["file_kind"] = kind.strip()
    else:
        ctx.gap("sample file_kind is not a plan ID, read as not stated")
    return out


def read_plan_ref(ctx, given, store):
    if given is None or given == "":
        return None
    if isinstance(given, str) and PLAN_REF.fullmatch(given.strip()):
        return given.strip()
    if isinstance(given, str) and re.fullmatch(PLAN_ID, given.strip()):
        versions = store.versions("plan", given.strip()) if store is not None else []
        if versions:
            ctx.default(f"plan_ref: {given.strip()} version {max(versions)} (default, the highest stored version)")
            return f"{given.strip()}@{max(versions)}"
        ctx.gap("plan_ref names no version and no plan of that ID is stored, read as not stated")
        return None
    ctx.gap("plan_ref is not a plan ID and a version, read as not stated")
    return None


def indicator(ctx, raw, number):
    if not isinstance(raw, dict):
        ctx.gap(f"indicator {number} is not a table, left out")
        return None
    label = f"indicator {number}"
    kind = ctx.line(text.fold(raw.get("type")) if isinstance(raw.get("type"), str) else "text", label, 60) or "text"
    if kind not in INDICATOR_TYPES:
        ctx.gap(f"indicator type {text.safe_name(kind)} not in the known list, kept as stated")
    value = text.one_line(raw.get("value"), TEXT_CAP)
    if value[1]:
        ctx.cut(f"cut: {label} value is longer than {TEXT_CAP} characters")
    kept, shown_value, as_text = defang.indicator(kind, value[0])
    found_in = ctx.line(raw.get("found_in"), label)
    if as_text:
        ctx.gap(f"indicator {number} is a file-hash that is not hexadecimal digits only: kept as text")
    changed = shown_value != value[0] or found_in != text.one_line(raw.get("found_in"), TEXT_CAP)[0]
    if changed:
        ctx.gap(f"indicator {number} was defanged at intake")
    confidence = raw.get("confidence")
    if confidence is None:
        ctx.gap("indicator confidence not stated, read as low")
        ctx.default("indicator confidence: low (default)")
        confidence = "low"
    elif not (isinstance(confidence, str) and text.fold(confidence) in CONFIDENCE):
        ctx.gap("indicator confidence not in the known list, read as low")
        confidence = "low"
    else:
        confidence = text.fold(confidence)
    return {"type": kept, "value": shown_value, "found_in": found_in, "confidence": confidence}


def read_classification(ctx, raw):
    if raw is None:
        return None
    if not isinstance(raw, dict):
        ctx.gap("classification is not a table, read as not stated")
        return None
    out = {"labels": ctx.listed(raw.get("labels"), "labels", TAGS_CAP, 100),
           "techniques": read_techniques(ctx, raw.get("techniques"), "techniques")}
    confidence = raw.get("confidence")
    if isinstance(confidence, str) and text.fold(confidence) in CONFIDENCE:
        out["confidence"] = text.fold(confidence)
    else:
        out["confidence"] = "low"
        ctx.gap("classification confidence not stated or not in the known list, read as low")
    out["would_change"] = ctx.line(raw.get("would_change"), "would_change")
    if not out["would_change"]:
        ctx.gap("classification has no would_change")
    return out


def read_by_model(ctx, given):
    if given is None:
        ctx.default("by_model: false (default)")
        return False
    if type(given) is bool:
        return given
    ctx.gap("by_model is not true or false, read as true (the cautious reading)")
    return True


def norm_record(table, ctx, snaps, number, store=None):
    f = {"schema": RECORD, "id": number, "sample": read_sample(ctx, table.get("sample"))}
    f["plan_ref"] = read_plan_ref(ctx, table.get("plan_ref"), store)
    findings = table.get("findings")
    findings = findings if isinstance(findings, list) else ([] if findings is None else [])
    if len(findings) > FINDINGS_CAP:
        ctx.cut(f"cut: {len(findings) - FINDINGS_CAP} findings not stored")
    f["findings"] = []
    for n, raw in enumerate(findings[:FINDINGS_CAP], 1):
        raw = {"text": raw} if isinstance(raw, str) else raw
        if not isinstance(raw, dict):
            ctx.gap(f"finding {n} is not a table, left out")
            continue
        section = text.fold(raw.get("section")) if isinstance(raw.get("section"), str) else ""
        if section not in SECTIONS:
            ctx.gap(f"finding {n} section not in the known list, kept as other")
            section = "other"
        said = text.one_line(raw.get("text"), TEXT_CAP)
        if said[1]:
            ctx.cut(f"cut: finding {n} is longer than {TEXT_CAP} characters")
        kept = defang.prose(said[0])
        if kept != said[0]:
            ctx.gap(f"finding {n} was defanged at intake")
        f["findings"].append({"section": section, "text": kept})
    raw_inds = table.get("indicators")
    raw_inds = raw_inds if isinstance(raw_inds, list) else []
    if len(raw_inds) > INDICATORS_CAP:
        ctx.cut(f"cut: {len(raw_inds) - INDICATORS_CAP} indicators not stored")
    f["indicators"] = [i for i in (indicator(ctx, r, n) for n, r in enumerate(raw_inds[:INDICATORS_CAP], 1)) if i]
    raw_emb = table.get("embedded")
    raw_emb = raw_emb if isinstance(raw_emb, list) else []
    if len(raw_emb) > EMBEDDED_CAP:
        ctx.cut(f"cut: {len(raw_emb) - EMBEDDED_CAP} embedded items not stored")
    f["embedded"] = []
    for n, raw in enumerate(raw_emb[:EMBEDDED_CAP], 1):
        raw = raw if isinstance(raw, dict) else {}
        digest = raw.get("sha256")
        ok = isinstance(digest, str) and SHA.fullmatch(digest.strip())
        if not ok:
            ctx.gap(f"embedded item {n} has no SHA-256, read as not stated")
        if not whole(raw.get("size")):
            ctx.gap(f"embedded item {n} has no whole-number size, read as not stated")
        f["embedded"].append({"sha256": digest.strip().lower() if ok else None, "size": raw["size"] if whole(raw.get("size")) else None})
    f["classification"] = read_classification(ctx, table.get("classification"))
    f["by"] = ctx.line(table.get("by"), "by", TEXT_CAP)
    if not f["by"]:
        ctx.gap("record names no author")
    f["by_model"] = read_by_model(ctx, table.get("by_model"))
    f["references"] = ctx.listed(table.get("references"), "references", REFS_CAP, 200)
    f["replaces"] = read_replaces(ctx, table, RECORD_ID)
    f["created"], f["review_date"] = read_dates(ctx, table)
    return finish(ctx, "record", f, reference_checks(ctx, f["references"], snaps))


# ---------------------------------------------------------------------------------------------------- the command

def shown_name(path):
    return text.shown(os.path.basename(os.fspath(path).rstrip("/")) or "?", 100)[0]


def stage(kind, fields):
    entry = stores.Entry(kind, fields["id"], fields.get("version"), fields, write.rel(kind, fields))
    entry.text = canon.dumps(fields)
    return entry


def run_add(library, data, files, date, snaps):
    """(the answer, the exit code) of `dissect add`. Without `data` nothing is written: it says what it would do."""
    from .serve import Refusal, gap_lines
    if not text.is_date(date):
        raise Refusal("bad-input", "date must be a real calendar date written YYYY-MM-DD")
    notes, rows, staged = [], [], []
    live = library.store
    work = stores.Store()
    for kind in live.entries:
        work.entries[kind] = dict(live.entries[kind])
    files = list(files)
    if len(files) > INTAKE_FILES_CAP:
        notes.append(f"cut: {len(files) - INTAKE_FILES_CAP} files not processed")
        files = files[:INTAKE_FILES_CAP]
    ordered = sorted(enumerate(files), key=lambda p: (os.path.basename(os.fspath(p[1])), p[0]))
    stored = unreadable = refused = 0
    base_notes = len(state.derive(work).notes)
    for n, (_, path) in enumerate(ordered, 1):
        name = shown_name(path)
        row = {"n": n, "file": name, "result": None, "kind": None, "id": None, "version": None, "gaps": 0, "cuts": [], "reason": None}
        rows.append(row)
        try:
            table = parse(path)
            kind = kind_of(table)
        except Unreadable as bad:
            row.update(result="unreadable", reason=str(bad))
            notes.append(f"file {n} ({name}) {bad}")
            unreadable += 1
            continue
        ctx = Ctx(date)
        table = scrub(table, ctx)
        if kind == "plan":
            fields = norm_plan(table, ctx, snaps)
        elif kind == "label":
            fields = norm_label(table, ctx, snaps)
        else:
            fields = norm_record(table, ctx, snaps, f"ANL-{max(work.highest('ANL'), 0) + 1:04d}", work)
        entry = stage(kind, fields)
        row.update(kind=kind, id=entry.key, version=fields.get("version"), cuts=list(ctx.notes))
        notes += [f"cut: file {n} ({name}): {c[5:].lstrip()}" for c in ctx.notes]
        if entry.key in work.entries[kind]:
            row.update(result="refused", reason="is already stored: a record is written once, and a change is a new version")
            notes.append(f"file {n} ({name}) is {entry.key}, which is already stored: it is not stored again")
            refused += 1
            continue
        work.entries[kind][entry.key] = entry
        if len(state.derive(work).notes) > base_notes:
            del work.entries[kind][entry.key]
            row.update(result="refused", reason="would close a replaces cycle")
            notes.append(f"file {n} ({name}) would close a replaces cycle: it is not stored")
            refused += 1
            continue
        row["result"] = "stored" if data is not None else "would-store"
        staged.append(entry)
        stored += 1
    derived = state.derive(work)
    for row in rows:
        if row["id"] and row["result"] in ("stored", "would-store"):
            entry = work.find(row["id"])
            row["gaps"] = len(entry.fields.get("gap_notes", [])) + len(gap_lines(work, derived, entry))
    written = False
    code = 0
    if staged and data is not None:
        problem = write.guard(library.store, staged)
        if problem:
            from .contract import failure
            return failure("add", "rejected", "the independent checker refuses the write: nothing was written",
                           problems=problem, private=True), 1
        write.write_all(data, staged)
        written = True
    if data is None and staged:
        notes.append("dry run: nothing was written (no --data): this is what would be stored")
    total = len(rows)
    cuts = any(n.startswith("cut:") for n in notes)
    if total and unreadable == total:
        return contract.failure("add", "bad-input", f"no file could be read ({unreadable} of {total}); nothing was stored",
                                problems=[f"file {r['n']} ({r['file']}) {r['reason']}" for r in rows[:NOTE_SHOWN]], private=True), 2
    if not total:
        return contract.failure("add", "bad-input", "no file was given", private=True), 2
    if not stored and refused:
        code = 1
    elif unreadable or refused or cuts:
        code = 3
    lines = [f"file {r['n']} ({r['file']}): {r['result']}" + (f" as {r['id']}" if r["id"] else "")
             + (f", {r['gaps']} gaps" if r["gaps"] else "") for r in rows]
    data_out = {"files": rows, "total": total, "stored": stored, "unreadable": unreadable, "refused": refused,
                "written": written, "more": 0, "text": "\n".join(lines)}
    return contract.answer("add", data_out, notes=notes[:200], private=True), code


NOTE_SHOWN = 20

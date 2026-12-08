"""The independent checker of a DISSECT data folder.

Written from the design (docs/design.md: its invariants S01 to S60 and its section "Family rulings that hold here") and the
decisions alone. It imports the standard library only and shares no code with the library it checks: the canonical JSON, the
hashes, the one-line reading of text, the IDs, the derived states, the gaps and the defanging rule are all stated again here.

    is_live(value, indicator_type)      -> bool   (design 4.3: does a stored value still look live?)
    scan_text(text)                     -> list   (a live scheme or a bare at-sign in any text)
    check_folder(path, catalogues=(), as_of=None) -> (problems, notes)
    derive_states(path)                 -> {id@version or ANL id: state}
    derive_gaps(path)                   -> [{id, kind, gap}]
    check_answer(document, path, ...)   -> problems
    check_findings(document, path, as_of=None) -> problems
    python3 -m dissectlib.lint --data DIR [--catalogue FILE]... [--as-of D] [--json]

A problem is a break of something the design says plainly. A note is a point the design leaves open, an unknown word of a
vocabulary, a stale reference, an odd thing that is not forbidden. A gap is stated, never an error: it is the content of
`derive_gaps`, never a problem and never a note, and it never changes an exit code.
Exit: 0 clean, 1 a problem, 3 only notes, 2 the folder cannot be read.

This module only ever REWRITES nothing and turns nothing back into a live form: it has no function that undoes a defanging.
It never opens a sample (it has none to open) and imports no network or process library.
"""
import argparse
import datetime
import hashlib
import json
import os
import re
import sys
import unicodedata

# ---- the design's words, stated again -------------------------------------------------------------------------------

PLAN_SECTIONS = ("identify", "deconstruct", "inspect", "study", "extract", "classify", "handling")
INDICATOR_TYPES = ("domain", "url", "address", "email", "file-hash", "file-name", "path", "registry-key", "mutex", "text")
NETWORK_TYPES = ("domain", "url", "address", "email")
CONFIDENCE = ("low", "medium", "high")
DECISION_WORDS = ("accept", "reject")
STATES = ("draft", "accepted-stated", "rejected-stated", "superseded", "suggested")
TRUST_WORDS = ("skeleton", "drafted", "reviewed", "tested")
DANGER_CLASSES = ("fetch-and-run", "obscured", "instruction", "weakens-defence", "grants-access", "wipe", "command-shape")
COMPUTED_KEYS = ("state", "trust_status", "stale", "suggested", "gaps")
TEXT_CAP = 1000
LIST_CAP = 100
GAP_CAP = 20
FILE_BYTES = 100000 * 10          # the add cap is 100,000 bytes; a stored record is read up to 1 MB
SNAPSHOT_ITEMS_CAP = 20000
STATED_SENTENCE = "claim written in a file"
STALE_NOTE = "stale: the decision was written against a different version of the record"

KINDS = (("plan", "plans", "dissect-plan/1"), ("label", "labels", "dissect-label/1"),
         ("record", "records", "dissect-record/1"), ("decision", "decisions", "dissect-decision/1"))

# the keys each schema defines (design section 1), `content_hash` aside. `reference_checks` is the optional schema key of
# the sibling reconciliations; `version` (plans and labels), `references` and `review_date` are schema keys too (design 1).
DEFINED = {
    "plan": ("schema", "id", "version", "title", "summary") + PLAN_SECTIONS + ("references", "replaces", "review_date",
                                                                              "defaults", "gap_notes", "created",
                                                                              "reference_checks"),
    "label": ("schema", "id", "version", "definition", "naming_rule", "techniques", "proposal", "references", "replaces",
              "review_date", "defaults", "gap_notes", "created", "reference_checks"),
    "record": ("schema", "id", "sample", "plan_ref", "findings", "indicators", "embedded", "classification", "by",
               "by_model", "references", "replaces", "review_date", "defaults", "gap_notes", "created",
               "reference_checks"),
    "decision": ("schema", "id", "target", "target_sha256", "decision", "by", "date", "reason"),
}
# keys a person gave for the hash of `content_hash` (design 1.1.1 as overridden by family ruling 1)
EXEMPT_KEYS = ("content_hash",)

PLAN_ID = re.compile(r"fk\.[a-z][a-z0-9-]{1,30}\Z")
LABEL_ID = re.compile(r"(?:cap|fam|kind)\.[a-z][a-z0-9-]{1,30}\Z")
RECORD_ID = re.compile(r"ANL-\d{4,}\Z")
DECISION_ID = re.compile(r"DEC-\d{4,}\Z")
ID_SHAPE = {"plan": PLAN_ID, "label": LABEL_ID, "record": RECORD_ID, "decision": DECISION_ID}
ID_CODE = {"plan": "S01", "label": "S02", "record": "S03", "decision": "S04"}
HASH_CODE = {"plan": "S05", "label": "S06", "record": "S07"}
TECHNIQUE = re.compile(r"T\d{4}(?:\.\d{3})?\Z")
HEX64 = re.compile(r"[0-9a-f]{64}\Z")
HEXDIGITS = re.compile(r"(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})\Z")
DATE = re.compile(r"\d{4}-\d{2}-\d{2}\Z")
TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,99}\Z")
PLACEHOLDER = re.compile(r"\[withheld: ([^\]]*)\]")
SCHEME = re.compile(r"(?:https?|ftp)://", re.IGNORECASE)
SELF_PLAN_REF = re.compile(r"(fk\.[a-z][a-z0-9-]{1,30})@([1-9]\d*)\Z")
COMMAND_SHAPE = re.compile(r"(?:^|\s)--[a-z][\w-]+|`|\$\(|\bsudo\b|\|\s*\w+|^\s*[$>#]\s|\b\w+\.exe\b", re.IGNORECASE)
EFFECTS = ("read-only", "changes", "destructive")
GATES = {"changes": "approve", "destructive": "two-person"}     # owner ruling 2026-12-08: derived on a read, never stored
GATE_SENTENCE = ("not a static step: needs a person's approval and an isolated analysis place that a person has confirmed; "
                 "this library neither sets up nor checks that place")
APART_SECTIONS = ("deconstruct", "extract")      # design 5.4: a step takes something apart unless it says `takes_apart: false`

# a sample is hash, size and kind only; a key that names content or a place is a hard problem anywhere
SAMPLE_KEYS = ("sha256", "size", "file_kind")
EMBEDDED_KEYS = ("sha256", "size")
SAMPLE_WORDS = {"path", "paths", "bytes", "content", "contents", "base64", "b64", "payload", "blob", "binary", "raw",
                "body", "url", "uri", "location", "file_path", "filepath", "filename", "directory", "dir", "hex", "dump",
                "data", "sample_path", "sample_url", "source_path", "file", "files", "text_body"}
SAMPLE_SUBSTRINGS = ("base64", "payload", "blob", "filepath", "file_path", "samplepath", "sample_path", "sample_url")

# the wording of a stored gap note or default row (design 2.4, 6)
GAP_ROWS = (
    r"summary not stated", r"title not stated", r"definition not stated", r"naming rule not stated",
    r"proposal not stated", r"sample not stated", r"record follows no stored plan",
    r"record follows superseded plan version", r"record names no author",
    r"indicator confidence not stated, read as low", r"classification has no would_change",
    r"plan section \S+ has no step", r"step in section \S+ has no stop condition",
    r"\S+ version [1-9]\d* section \S+ step \d+: not read-only \((?:changes|destructive)\), gate (?:approve|two-person)",
    r"label \S+ used but not stored", r"technique \S+ has unknown shape",
    r"required field missing: \S+", r"indicator \d+ was defanged at intake",
    r".{1,300} names missing (?:plan|label|record|decision) \S+",
    r"(?:\S+ )?names no item of the \S+ catalogue", r"(?:\S+ )?names \d+ items of the \S+ catalogue: a person must choose",
    r"level not in the known list, kept as other",
    r"stale: the item is no longer in the \S+ catalogue",
    r"stale: the decision was written against a different version of the record",
    r"stated: this decision is a claim written in a file, not an authenticated record",
    r"cut: \d+ \S+ not (?:stored|processed)", r"duplicate id: \S+ appears in two files",
    r"indicator type \S+ not in the known list, kept as stated",
    r"[\w.-]+ is longer than 1000 characters and was cut",
    r"[\w.-]+: invisible or control characters were removed",
    # the wordings of intake that the design's table of 2.4.1 adds (one list, used by the library and by this checker)
    r"[\w ]+ is not a list, read as empty", r"id not of the form \S+, read as \S+",
    r"version is not a whole number from 1 to 999999, read as 1",
    r"created is not a calendar date YYYY-MM-DD, read as the date of the add",
    r"review_date is not a calendar date YYYY-MM-DD, read as not stated",
    r"replaces is not an ID of this kind, read as not stated",
    r"step \d+ in section \S+ is not a table or a text, read as empty",
    r"step \d+ in section \S+ has no action_effect: read as destructive",
    r"step \d+ in section \S+ has an action_effect that is not a known word: read as destructive",
    r"plan section \S+ is not a list of steps, read as empty",
    r"sample is not a table, read as not stated",
    r"sample (?:sha256 is not a SHA-256|size is not a whole number|file_kind is not a plan ID), read as not stated",
    r"plan_ref names no version and no plan of that ID is stored, read as not stated",
    r"plan_ref is not a plan ID and a version, read as not stated",
    r"indicator \d+ is not a table, left out", r"indicator \d+ is a file-hash that is not hexadecimal digits only: kept as text",
    r"indicator confidence not in the known list, read as low",
    r"classification is not a table, read as not stated",
    r"classification confidence not stated or not in the known list, read as low",
    r"by_model is not true or false, read as true \(the cautious reading\)",
    r"finding \d+ is not a table, left out", r"finding \d+ section not in the known list, kept as other",
    r"finding \d+ was defanged at intake",
    r"embedded item \d+ has no (?:SHA-256|whole-number size), read as not stated",
    r"a number with a fraction was read as nothing: no float is stored",
)
DEFAULT_ROWS = (r"by_model: false \(default\)", r"references: not checked \(no catalogue for \S+\)",
                r"indicator confidence: low \(default\)", r"version: 1 \(default\)",
                r"created: \d{4}-\d{2}-\d{2} \(default, the date of the add\)",
                r"plan_ref: \S+ version [1-9]\d* \(default, the highest stored version\)")
GAP_RE = [re.compile(p + r"\Z") for p in GAP_ROWS]
DEFAULT_RE = [re.compile(p + r"\Z") for p in DEFAULT_ROWS]


class FolderUnreadable(Exception):
    """The data folder itself cannot be read (exit 2)."""


# ---- the defanging rule (design 4.3), read from the table alone -----------------------------------------------------

def _reading(text):
    """The later reading every stored text gets (family ruling 2): NFKC, format and control characters removed."""
    t = unicodedata.normalize("NFKC", text)
    return "".join(c for c in t if unicodedata.category(c) not in ("Cf", "Cc"))


def _readings(text):
    folded = _reading(text)
    return (text,) if folded == text else (text, folded)


def _live_reading(value, indicator_type):
    if indicator_type == "file-hash":
        return HEXDIGITS.match(value) is None
    if indicator_type in NETWORK_TYPES:
        rest = value.replace("[.]", "").replace("[@]", "")
        return "." in rest or "@" in rest or SCHEME.search(value) is not None
    rest = value.replace("[@]", "")
    return "@" in rest or SCHEME.search(value) is not None


def is_live(value, indicator_type):
    """True when a stored indicator value still looks live for its type (design 4.3). A value that is not a text is never
    called safe. Only the ASCII `[.]` and `[@]` are the defanged forms; the value is judged as stored and as its later NFKC
    reading with hidden characters removed: live if either reading is."""
    if not isinstance(value, str):
        return True
    return any(_live_reading(r, indicator_type) for r in _readings(value))


def _bare_ats(text):
    return [m.start() for m in re.finditer("@", text)
            if not (text[m.start() - 1:m.start()] == "[" and text[m.end():m.end() + 1] == "]")]


def scan_text(text):
    """A list of findings for any text: a live scheme or a bare at-sign. A finding says what and where, never repeats it."""
    if not isinstance(text, str):
        return []
    found = set()
    for r in _readings(text):
        for m in SCHEME.finditer(r):
            found.add(f"a live scheme (offset {m.start()})")
        for pos in _bare_ats(r):
            found.add(f"a bare at-sign (offset {pos})")
    return sorted(found)


# ---- canonical JSON, hashes, the one-line reading -------------------------------------------------------------------

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def sha(value):
    return hashlib.sha256(canonical(value).encode("utf-8")).hexdigest()


def fold_line(text, cap=TEXT_CAP):
    """Family ruling 2: NFKC; format characters out; white space folded; other control characters out; stripped; cut."""
    t = unicodedata.normalize("NFKC", text)
    t = "".join(c for c in t if unicodedata.category(c) != "Cf")
    t = " ".join(t.split())
    t = "".join(c for c in t if unicodedata.category(c) not in ("Cc", "Cs"))
    t = " ".join(t.split())
    return t[:cap]


def _hidden(text, newline_ok=False):
    return any(unicodedata.category(c) in ("Cc", "Cf", "Cs") and not (newline_ok and c == "\n") for c in text)


def _isint(x):
    return isinstance(x, int) and not isinstance(x, bool)


def _isstr(x):
    return isinstance(x, str)


def _date(x):
    if not (_isstr(x) and DATE.match(x)):
        return False
    try:
        datetime.date.fromisoformat(x)
    except ValueError:
        return False
    return True


def _number(rid):
    m = re.search(r"(\d+)\Z", rid)
    return int(m.group(1)) if m else -1


def _no_constant(text):
    raise ValueError("NaN or Infinity (not JSON)")


def _pairs(pairs):
    seen = {}
    for key, value in pairs:
        if key in seen:
            raise ValueError("a key twice: " + fold_line(str(key))[:40])
        seen[key] = value
    return seen


def _loads(text):
    return json.loads(text, object_pairs_hook=_pairs, parse_constant=_no_constant)


class _Report:
    def __init__(self):
        self.problems = set()
        self.notes = set()

    def hard(self, code, where, message):
        self.problems.add(f"{code} {where}: {message}")

    def soft(self, where, message, code="NOTE"):
        self.notes.add(f"{code} {where}: {message}")


# ---- reading the folder ---------------------------------------------------------------------------------------------

def _split_ref(ref):
    """`fk.x@2` -> ("fk.x", 2); `fk.x` -> ("fk.x", None); a version that is not a positive integer -> ("...", 0)."""
    base, at, ver = ref.partition("@")
    if not at:
        return base, None
    return base, (int(ver) if re.fullmatch(r"[1-9]\d*", ver) else 0)


def _holder(key):
    """How a gap names its holder: a sentence holds no at-sign (ruling 7 of the reconciliation), so `fk.x version 2`."""
    kind, rid, ver = key
    return f"{rid} version {ver}" if kind in ("plan", "label") else rid


def _node_name(key):
    kind, rid, ver = key
    return f"{rid}@{ver}" if kind in ("plan", "label") else rid


class _Model:
    """Every stored record of a folder, read as data. `nodes` maps (kind, id, version) to (file, record); a record or a
    decision is always version 1."""

    def __init__(self, path, rep=None, view=None):
        self.path = path
        self.rep = rep or _Report()
        self.nodes = {}
        self.bad = set()
        if view is not None:
            self._from_view(view)
            return
        try:
            if not os.path.isdir(path):
                raise FolderUnreadable("not a folder")
            os.listdir(path)
        except OSError as e:
            raise FolderUnreadable(e.__class__.__name__)
        found = False
        for kind, sub, schema in KINDS:
            base = os.path.join(path, sub)
            if os.path.islink(base) or (os.path.exists(base) and not os.path.isdir(base)):
                self.rep.hard("FILE", sub, "not a folder of records")
                continue
            if not os.path.isdir(base):
                continue
            found = True
            try:
                names = sorted(os.listdir(base))
            except OSError:
                raise FolderUnreadable(sub)
            for name in names:
                self._file(kind, sub, schema, base, name)
        self._finish(found)

    def _from_view(self, view):
        """The folder as it WOULD be: {path inside the folder: text of the file}, already in memory (nothing is read)."""
        found = False
        for kind, sub, schema in KINDS:
            names = sorted(rel[len(sub) + 1:] for rel in view if rel.startswith(sub + "/") and "/" not in rel[len(sub) + 1:])
            found = found or bool(names)
            for name in names:
                self._file(kind, sub, schema, None, name, view[f"{sub}/{name}"])
        self._finish(found)

    def _finish(self, found):
        if not found:
            self.rep.soft(".", "no record folder (plans, labels, records, decisions) is there")
        self.versions = {}
        for (kind, rid, ver) in self.nodes:
            self.versions.setdefault((kind, rid), []).append(ver)
        for key in self.versions:
            self.versions[key].sort()
        self._derive()

    def _file(self, kind, sub, schema, base, name, given=None):
        file = f"{sub}/{name}"
        if not name.endswith(".json"):
            self.rep.soft(file, "a file that is not a record file (.json), not read")
            return
        try:
            if given is None:
                full = os.path.join(base, name)
                if os.path.islink(full) or not os.path.isfile(full):
                    self.rep.hard("FILE", file, "not a regular file")
                    return
                with open(full, "r", encoding="utf-8", newline="") as fh:
                    text = fh.read(FILE_BYTES + 1)
            else:
                text = given
            if len(text.encode("utf-8")) > FILE_BYTES:
                self.rep.hard("FILE", file, "larger than 1 MB")
                return
            if text.startswith("\ufeff"):
                text = text[1:]
            rec = _loads(text)
        except (OSError, ValueError, RecursionError) as e:
            self.rep.hard("FILE", file, "unreadable: " + fold_line(e.__class__.__name__ + " " + str(e))[:120])
            return
        if not isinstance(rec, dict):
            self.rep.hard("FILE", file, "not a JSON object")
            return
        if rec.get("schema") != schema:
            self.rep.hard("SCHEMA", file, f"schema is not {schema}")
        stem = name[:-5]
        stem_id, stem_ver = (stem, None)
        if kind in ("plan", "label") and "@" in stem:
            stem_id, stem_ver = _split_ref(stem)
            if stem_ver == 0:
                self.rep.hard(ID_CODE[kind], file, "the version in the file name is not a positive integer")
                stem_ver = None
        rid = rec.get("id")
        if not _isstr(rid):
            self.rep.hard(ID_CODE[kind], file, "has no id text")
            rid = stem_id
        elif rid != stem_id:
            self.rep.hard(ID_CODE[kind], file, "id does not match the file name")
        if not ID_SHAPE[kind].match(rid):
            self.rep.hard(ID_CODE[kind], file, "id has the wrong shape")
        ver = 1
        if kind in ("plan", "label"):
            key_ver = rec.get("version")
            if "version" in rec and not (_isint(key_ver) and key_ver >= 1):
                self.rep.hard(ID_CODE[kind], file, "`version` is not a positive integer")
                key_ver = None
            elif "version" in rec and stem_ver is not None and key_ver != stem_ver:
                self.rep.hard(ID_CODE[kind], file, "`version` differs from the version in the file name")
            ver = stem_ver or (key_ver if _isint(key_ver) else None) or 1
        key = (kind, rid, ver)
        if key in self.nodes:
            self.rep.hard(ID_CODE[kind], file, f"duplicate id: {_node_name(key)} appears in two files "
                                               f"({self.nodes[key][0]})")
            self.bad.add(key)
            return
        self.nodes[key] = (file, rec)

    # -- derived structure --

    def ids(self, kind):
        return sorted((k for k in self.nodes if k[0] == kind), key=lambda k: (k[1], k[2]) if kind in ("plan", "label")
                      else (_number(k[1]), k[1]))

    def rec(self, key):
        return self.nodes[key][1]

    def highest(self, kind, rid):
        v = self.versions.get((kind, rid))
        return (kind, rid, v[-1]) if v else None

    def resolve(self, kind, ref, me=None):
        """The nodes a reference names: `id@n` exactly, a bare `id` means every version (those below `me` when `me` is a
        version of the same id)."""
        if not _isstr(ref):
            return []
        base, ver = _split_ref(ref)
        out = []
        for v in self.versions.get((kind, base), []):
            key = (kind, base, v)
            if ver is not None:
                if v == ver:
                    out.append(key)
            elif me is not None and me[1] == base:
                if v < me[2]:
                    out.append(key)
            else:
                out.append(key)
        return [k for k in out if k != me]

    def _derive(self):
        self.edges = {k: set() for k in self.nodes}
        self.selfref = set()
        for key in self.nodes:
            kind, rid, ver = key
            rec = self.rec(key)
            target = rec.get("replaces")
            if kind in ("plan", "label", "record") and _isstr(target):
                hits = self.resolve(kind, target, key)
                self.edges[key].update(hits)
                base, tver = _split_ref(target)
                if base == rid and (tver == ver or (tver is None and kind == "record")):
                    self.selfref.add(key)
            if kind in ("plan", "label"):
                for v in self.versions[(kind, rid)]:
                    if v < ver:
                        self.edges[key].add((kind, rid, v))
        self.superseded = set()
        for key, outs in self.edges.items():
            self.superseded.update(outs)
        self.cycles = set(self.selfref)
        state = {}

        def visit(node, stack):
            state[node] = 1
            stack.append(node)
            for nxt in sorted(self.edges[node]):
                if state.get(nxt) == 1:
                    self.cycles.update(stack[stack.index(nxt):])
                elif nxt not in state:
                    visit(nxt, stack)
            stack.pop()
            state[node] = 2

        sys.setrecursionlimit(max(sys.getrecursionlimit(), 5000))
        for node in sorted(self.nodes):
            if node not in state:
                visit(node, [])
        self.superseded -= {k for k in self.cycles if k in self.selfref}   # a record that names itself is not replaced by it
        # decisions: which node each one is about
        self.dec = {}
        for key in self.ids("decision"):
            rec = self.rec(key)
            self.dec[key] = self.target_of(rec.get("target"))

    def target_of(self, target):
        """The node a decision's `target` names, or None. A bare plan or label id means its highest stored version."""
        if not _isstr(target):
            return None
        base, ver = _split_ref(target)
        for kind in ("plan", "label", "record"):
            if ID_SHAPE[kind].match(base):
                if kind == "record" and ver is not None:
                    return None
                if ver is None:
                    return self.highest(kind, base)
                key = (kind, base, ver)
                return key if key in self.nodes else None
        return None

    # -- states --

    def node_hash(self, key):
        """The hash a decision binds to: every key the schema defines, `content_hash` included (family ruling 1)."""
        rec = self.rec(key)
        defined = DEFINED[key[0]] + ("content_hash",)
        try:
            return sha({k: v for k, v in rec.items() if k in defined})
        except (ValueError, TypeError, RecursionError):
            return None

    def winning(self, key):
        """The winning non-stale decision about a node: the later date, then the higher DEC number."""
        h = self.node_hash(key)
        best = None
        for dk, tgt in self.dec.items():
            if tgt != key:
                continue
            rec = self.rec(dk)
            if rec.get("decision") not in DECISION_WORDS or h is None or rec.get("target_sha256") != h:
                continue
            order = (rec["date"] if _date(rec.get("date")) else "", _number(dk[1]))
            if best is None or order > best[0]:
                best = (order, dk)
        return best[1] if best else None

    def state(self, key):
        if key in self.superseded:
            return "superseded"
        rec = self.rec(key)
        if key[0] == "record" and rec.get("by_model") is True:
            return "suggested"
        win = self.winning(key)
        if win is None:
            return "draft"
        return "accepted-stated" if self.rec(win).get("decision") == "accept" else "rejected-stated"


# ---- derived states and gaps ----------------------------------------------------------------------------------------

def derive_states(path):
    """{name: state} for every plan and label version (`fk.x@1`) and every record (`ANL-0001`): draft, accepted-stated,
    rejected-stated, superseded; for a record also `suggested` when `by_model` is true. A folder that cannot be read raises
    FolderUnreadable."""
    m = _Model(path)
    return {_node_name(k): m.state(k) for k in m.ids("plan") + m.ids("label") + m.ids("record")}


def _blank(x):
    return not (_isstr(x) and x.strip())


def _read_effect(word):
    """A step's action_effect as read: a known word as it is, a missing, unknown or odd one as destructive."""
    return word if _isstr(word) and word in EFFECTS else "destructive"


def _takes_apart(section, step):
    if not isinstance(step, dict):
        return False
    flag = step.get("takes_apart")
    return flag if isinstance(flag, bool) else section in APART_SECTIONS


def _gaps_of(m, key):
    kind, rid, ver = key
    rec = m.rec(key)
    out = set()
    if kind == "plan":
        if _blank(rec.get("title")):
            out.add("title not stated")
        if _blank(rec.get("summary")):
            out.add("summary not stated")
        for section in PLAN_SECTIONS:
            steps = rec.get(section)
            if not isinstance(steps, list) or not steps:
                out.add(f"plan section {section} has no step")
                continue
            for step in steps:
                if _takes_apart(section, step) and _blank(step.get("stop_condition")):
                    out.add(f"step in section {section} has no stop condition")
            for number, step in enumerate([x for x in steps if isinstance(x, dict)], 1):
                word = _read_effect(step.get("action_effect"))
                if word != "read-only":
                    out.add(f"{_holder(key)} section {section} step {number}: not read-only ({word}), gate {GATES[word]}")
        for ref in rec.get("references") if isinstance(rec.get("references"), list) else []:
            if _isstr(ref):
                out.update(_missing_ref(m, "references", ref, _holder(key)))
        out.update(_missing_replaces(m, key))
    elif kind == "label":
        for field, text in (("definition", "definition not stated"), ("naming_rule", "naming rule not stated"),
                            ("proposal", "proposal not stated")):
            if _blank(rec.get(field)):
                out.add(text)
        for t in rec.get("techniques") if isinstance(rec.get("techniques"), list) else []:
            if _isstr(t) and not TECHNIQUE.match(t):
                out.add(f"technique {_one(t)} has unknown shape")
        out.update(_missing_replaces(m, key))
    elif kind == "record":
        sample = rec.get("sample")
        if not isinstance(sample, dict):
            out.add("sample not stated")
        else:
            out.update(_missing_ref(m, "file_kind", sample.get("file_kind"), _holder(key)))
        ref = rec.get("plan_ref")
        plan = None
        if _isstr(ref):
            base, ver_ = _split_ref(ref)
            plan = m.highest("plan", base) if ver_ is None else ((("plan", base, ver_)) if ("plan", base, ver_) in m.nodes
                                                                  else None)
        if plan is None:
            out.add("record follows no stored plan")
        elif plan in m.superseded:
            out.add("record follows superseded plan version")
        if _blank(rec.get("by")):
            out.add("record names no author")
        cls = rec.get("classification")
        if isinstance(cls, dict):
            if _blank(cls.get("would_change")):
                out.add("classification has no would_change")
            for lab in cls.get("labels") if isinstance(cls.get("labels"), list) else []:
                if _isstr(lab) and not (LABEL_ID.match(lab) and m.versions.get(("label", lab))):
                    out.add(f"label {_one(lab)} used but not stored")
            for t in cls.get("techniques") if isinstance(cls.get("techniques"), list) else []:
                if _isstr(t) and not TECHNIQUE.match(t):
                    out.add(f"technique {_one(t)} has unknown shape")
        for ind in rec.get("indicators") if isinstance(rec.get("indicators"), list) else []:
            if isinstance(ind, dict) and _blank(ind.get("confidence")):
                out.add("indicator confidence not stated, read as low")
        out.update(_missing_replaces(m, key))
    return sorted(out)


def _one(text):
    """How a gap names a thing: the design's `<ID>` for a name that is plainly a token (`fk.x@2` as `fk.x version 2`: a sentence holds
    no at-sign); any other text as `x-` and 16 hex digits of its SHA-256, so no hostile text is repeated."""
    if not isinstance(text, str):
        text = repr(text)
    found = re.fullmatch(r"((?:fk|cap|fam|kind)\.[a-z][a-z0-9-]{1,30})@([1-9]\d{0,5})", text)
    if found:
        return f"{found.group(1)} version {found.group(2)}"
    if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,99}", text) and not re.fullmatch(r"x-[0-9a-f]{16}", text):
        return text
    return "x-" + hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()[:16]


def _missing_replaces(m, key):
    rec = m.rec(key)
    target = rec.get("replaces")
    if not _isstr(target) or not target.strip():
        return []
    kind = key[0]
    if not m.resolve(kind, target, key) and target != key[1]:
        base, ver = _split_ref(target)
        if base == key[1] or not ID_SHAPE[kind].match(base):
            return []
        return [f"replaces of {_holder(key)} names missing {kind} {_one(target)}"]
    return []


def _missing_ref(m, what, ref, holder):
    """A reference to a plan or label that is not stored is a gap, said with the design's words (6, last row). A label used
    that is not stored has its own wording and is stated by the caller for a classification."""
    if not _isstr(ref):
        return []
    base, ver = _split_ref(ref)
    if PLAN_ID.match(base):
        if (("plan", base, ver) in m.nodes) if ver else bool(m.versions.get(("plan", base))):
            return []
        return [f"{what} of {holder} names missing plan {_one(ref)}"]
    if LABEL_ID.match(base):
        if what == "file_kind" or what == "references":
            if (("label", base, ver) in m.nodes) if ver else bool(m.versions.get(("label", base))):
                return []
            return [f"{what} of {holder} names missing label {_one(ref)}"]
    return []


def derive_gaps(path, as_of=None):
    """Every gap of the decisions, with its exact wording: [{id, kind, gap}], sorted. A gap is stated, never an error. With an
    `as_of` date a `review_date` before it is a gap too (design, question 3: records past their review date are listed as gaps)."""
    m = _Model(path)
    out = []
    for key in m.ids("plan") + m.ids("label") + m.ids("record"):
        gaps = set(_gaps_of(m, key))
        due = m.rec(key).get("review_date")
        if as_of is not None and _date(as_of) and _date(due) and due < as_of:
            gaps.add(f"{_holder(key)} is due for review (review_date {due})")
        for g in gaps:
            out.append({"id": _node_name(key), "kind": key[0], "gap": g})
    return sorted(out, key=lambda d: (d["id"], d["gap"]))


# ---- the checks over records ----------------------------------------------------------------------------------------

def _walk(value, path=""):
    if isinstance(value, dict):
        for k, v in value.items():
            yield from _walk(v, f"{path}.{k}" if path else str(k))
    elif isinstance(value, list):
        for i, v in enumerate(value):
            yield from _walk(v, f"{path}[{i}]")
    else:
        yield path, value


def _keys(value):
    if isinstance(value, dict):
        for k, v in value.items():
            yield k, v
            yield from _keys(v)
    elif isinstance(value, list):
        for v in value:
            yield from _keys(v)


def _sample_key(key):
    k = str(key).lower()
    return k != "content_hash" and (k in SAMPLE_WORDS or any(s in k for s in SAMPLE_SUBSTRINGS))


def _is_placeholder(text):
    m = PLACEHOLDER.fullmatch(text)
    return m is not None and m.group(1) in DANGER_CLASSES


_ID_FIELDS = ("plan_ref", "replaces", "target", "references", "classification.labels", "classification.techniques",
              "techniques", "sample.file_kind", "id")


def _id_field(path):
    p = re.sub(r"\[\d+\]", "", path)
    return p in _ID_FIELDS


def _generic(rep, file, rec, kind):
    for key, _ in _keys(rec):
        if key in COMPUTED_KEYS:
            rep.hard("S08", file, f"holds a computed field `{key}`")
        if _sample_key(key):
            rep.hard("S40", file, f"holds a key `{fold_line(str(key))[:30]}` that names sample content or a place: a sample "
                                  "is hash, size and kind only")
    for path, value in _walk(rec):
        if isinstance(value, float):
            rep.hard("S37", file, f"{path} is a floating-point number")
        elif _isstr(value):
            if _hidden(value):
                rep.hard("S32", file, f"{path} holds a tab, a line feed, a control or a format character")
            elif fold_line(value, 10 ** 9) != value:
                rep.soft(file, f"{path} is not one folded line (family ruling 2)", "S17")
            if len(value) > TEXT_CAP:
                rep.soft(file, f"{path} is longer than {TEXT_CAP} characters (it should have been cut)", "S17")
            if re.search(r"indicators\[\d+\]\.value\Z", path):
                continue
            if "[withheld:" in value and not _is_placeholder(value):
                rep.soft(file, f"{path} imitates the placeholder [withheld: ...] (family ruling 3)", "S59")
            hits = [] if _id_field(path) and EXACT_VERSIONED_ID.match(value) else scan_text(value)
            if hits and not _is_placeholder(value):
                rep.hard("S42", file, f"{path} holds {hits[0]}")


def _shape(rep, file, rec, spec, optional=(), kind="x"):
    for field, ok in spec.items():
        if field in rec and not ok(rec[field]):
            rep.hard("SCHEMA", file, f"`{field}` has the wrong type or shape")
    for key in rec:
        if key in spec or key in optional or key in COMPUTED_KEYS or key == "content_hash" or _sample_key(key):
            continue
        rep.soft(file, f"unknown key `{fold_line(str(key))[:30]}`: it changes neither hash (family ruling 1)")


def _liststr(x, cap=10 ** 9):
    return isinstance(x, list) and all(_isstr(i) for i in x)


def _opt_str(x):
    return x is None or _isstr(x)


def _hex(x):
    return _isstr(x) and bool(HEX64.match(x))


def _common_checks(rep, m, key):
    kind = key[0]
    file, rec = m.nodes[key]
    _generic(rep, file, rec, kind)
    if "schema" not in rec:
        rep.hard("SCHEMA", file, "missing key `schema`")
    if kind != "decision":
        h = rec.get("content_hash")
        if not _hex(h):
            rep.hard(HASH_CODE[kind], file, "content_hash is missing or is not 64 lower-case hex digits")
        else:
            content = {k: v for k, v in rec.items() if k in DEFINED[kind]}
            try:
                if sha(content) != h:
                    rep.hard(HASH_CODE[kind], file, "content_hash does not recompute from the stored keys (family ruling 1)")
            except (ValueError, TypeError, RecursionError):
                rep.hard(HASH_CODE[kind], file, "content cannot be hashed")
        if "created" not in rec:
            rep.soft(file, "required field missing: created")
    for field in ("defaults", "gap_notes"):
        rows = rec.get(field)
        if isinstance(rows, list):
            for row in rows:
                if not _isstr(row):
                    continue
                pats = GAP_RE if field == "gap_notes" else DEFAULT_RE
                if not any(p.match(row) for p in pats):
                    rep.soft(file, f"a {field} row in a wording the design does not give", "S57")
            if field == "gap_notes" and len(rows) > GAP_CAP:
                rep.soft(file, f"more than {GAP_CAP} gap notes (a cut should have been counted)", "S35")
    if kind in ("plan", "label", "record"):
        t = rec.get("replaces")
        if key in m.cycles:
            rep.hard("S54", file, "replaces makes a cycle (a record that replaces itself is one)")
        elif _isstr(t) and t.strip() and not m.resolve(kind, t, key):
            rep.soft(file, f"replaces names {_one(t)}, which is not stored (a gap, see derive_gaps)", "S53")
        if _isstr(t) and t.strip() and not (TOKEN.match(t.replace("@", "-")) and (ID_SHAPE[kind].match(_split_ref(t)[0]))):
            rep.soft(file, "replaces is not an ID of this kind", "S55")
    if kind != "record" and rec.get("created") is not None and "created" in rec and not _date(rec["created"]):
        rep.hard("S21", file, "created is not YYYY-MM-DD")
    if kind == "record" and "created" in rec and not _date(rec["created"]):
        rep.hard("S21", file, "created is not YYYY-MM-DD")


def _steps(rep, file, rec):
    for section in PLAN_SECTIONS:
        steps = rec.get(section)
        if steps is None:
            continue
        if not isinstance(steps, list):
            rep.hard("SCHEMA", file, f"`{section}` is not a list of steps")
            continue
        if len(steps) > LIST_CAP:
            rep.soft(file, f"`{section}` holds more than {LIST_CAP} steps (a cut should have been counted)", "S35")
        for n, step in enumerate(steps, 1):
            where = f"{file} {section}[{n}]"
            if not isinstance(step, dict):
                rep.hard("SCHEMA", where, "a step is not a table")
                continue
            if not _isstr(step.get("text")):
                rep.hard("SCHEMA", where, "a step has no `text`")
            for field in ("stop_condition", "record"):
                if field in step and not _opt_str(step[field]):
                    rep.hard("SCHEMA", where, f"`{field}` is not text or null")
            if "takes_apart" in step and not isinstance(step["takes_apart"], bool):
                rep.hard("SCHEMA", where, "`takes_apart` is not true or false")
            if "action_effect" in step and not _isstr(step["action_effect"]):
                rep.hard("SCHEMA", where, "`action_effect` is not text")
            for key in ("gate", "gated"):
                if key in step:
                    rep.hard("S61", where, f"a stored `{key}`: the gate of a step is computed on a read, never stored")
            for key in step:
                if key not in ("text", "stop_condition", "record", "action_effect", "takes_apart", "gate", "gated") \
                        and not _sample_key(key) and key not in COMPUTED_KEYS:
                    rep.soft(where, f"unknown key `{fold_line(str(key))[:30]}`")
            for field in ("text", "stop_condition", "record"):
                v = step.get(field)
                if _isstr(v) and COMMAND_SHAPE.search(v):
                    rep.soft(where, f"{field} looks like a command line or a tool call: plans hold words only", "S41")


def _check_plans(m, rep, snaps):
    for key in m.ids("plan"):
        file, rec = m.nodes[key]
        _common_checks(rep, m, key)
        _shape(rep, file, rec, {"schema": lambda x: x == "dissect-plan/1", "id": _isstr, "title": _isstr,
                                "summary": _isstr, "references": _liststr, "replaces": _opt_str,
                                "defaults": _liststr, "gap_notes": _liststr},
               optional=PLAN_SECTIONS + ("created", "reference_checks", "version", "review_date"), kind="plan")
        _steps(rep, file, rec)
        refs = rec.get("references") if isinstance(rec.get("references"), list) else []
        if len(refs) > 50:
            rep.soft(file, "more than 50 references (a cut should have been counted)", "S35")
        for ref in refs:
            if _isstr(ref) and not (PLAN_ID.match(_split_ref(ref)[0]) or LABEL_ID.match(_split_ref(ref)[0])
                                    or TECHNIQUE.match(ref) or re.fullmatch(r"[A-Za-z0-9]+:[^\s:]\S*", ref)):
                rep.soft(file, f"reference {_one(ref)} has a shape the design does not give")
        _reference_checks(rep, file, rec, snaps, refs)


def _check_labels(m, rep, snaps):
    for key in m.ids("label"):
        file, rec = m.nodes[key]
        _common_checks(rep, m, key)
        _shape(rep, file, rec, {"schema": lambda x: x == "dissect-label/1", "id": _isstr, "definition": _isstr,
                                "naming_rule": _isstr, "techniques": _liststr, "proposal": _isstr,
                                "replaces": _opt_str, "defaults": _liststr, "gap_notes": _liststr},
               optional=("created", "reference_checks", "version", "references", "review_date"), kind="label")
        techs = rec.get("techniques") if isinstance(rec.get("techniques"), list) else []
        if len(techs) > 50:
            rep.soft(file, "more than 50 techniques (a cut should have been counted)", "S35")
        _reference_checks(rep, file, rec, snaps, [t for t in techs if _isstr(t)])


def _sample_check(rep, file, sample, where="sample"):
    if sample is None:
        return
    if not isinstance(sample, dict):
        rep.hard("SCHEMA", file, f"`{where}` is not a table or null")
        return
    for k in sample:
        if k not in SAMPLE_KEYS:
            rep.hard("S40", file, f"{where} holds a key `{fold_line(str(k))[:30]}`: a sample is hash, size and kind only")
    # a field not stated is null (design 2.4: a gap, the file is kept); a value that is there must have its shape
    if sample.get("sha256") is not None and not _hex(sample.get("sha256")):
        rep.hard("SCHEMA", file, f"{where}.sha256 is not 64 lower-case hex digits")
    if sample.get("size") is not None and not (_isint(sample.get("size")) and sample["size"] >= 0):
        rep.hard("SCHEMA", file, f"{where}.size is not a non-negative integer")
    fk = sample.get("file_kind")
    if fk is not None and not (_isstr(fk) and (PLAN_ID.match(_split_ref(fk)[0]) or LABEL_ID.match(fk) and fk.startswith("kind."))):
        rep.hard("SCHEMA", file, f"{where}.file_kind is not a file-kind ID (fk.<slug> or kind.<slug>)")


def _check_records(m, rep, snaps):
    for key in m.ids("record"):
        file, rec = m.nodes[key]
        _common_checks(rep, m, key)
        _shape(rep, file, rec, {"schema": lambda x: x == "dissect-record/1", "id": _isstr,
                                "plan_ref": _opt_str, "by": _isstr, "by_model": lambda x: isinstance(x, bool),
                                "replaces": _opt_str, "defaults": _liststr, "gap_notes": _liststr,
                                "findings": lambda x: isinstance(x, list), "indicators": lambda x: isinstance(x, list),
                                "embedded": lambda x: isinstance(x, list)},
               optional=("sample", "classification", "created", "reference_checks", "references", "review_date"), kind="record")
        _sample_check(rep, file, rec.get("sample"))
        ref = rec.get("plan_ref")
        if _isstr(ref):
            base, ver = _split_ref(ref)
            if not PLAN_ID.match(base) or ver == 0:
                rep.soft(file, "plan_ref has a shape the design does not give (`fk.<slug>@<version>`): read as naming no plan",
                         "S55")
            elif ver is None:
                rep.soft(file, "plan_ref names no version: read as the highest stored version", "S55")
        if "by_model" not in rec and "by_model: false (default)" not in (rec.get("defaults") or []):
            rep.soft(file, "by_model is absent and the defaults row `by_model: false (default)` is missing", "S31")
        findings = rec.get("findings") if isinstance(rec.get("findings"), list) else []
        for n, f in enumerate(findings, 1):
            where = f"{file} findings[{n}]"
            if not isinstance(f, dict):
                rep.hard("SCHEMA", where, "a finding is not a table")
                continue
            if not _isstr(f.get("text")):
                rep.hard("SCHEMA", where, "a finding has no `text`")
            if not _isstr(f.get("section")):
                rep.hard("SCHEMA", where, "a finding has no `section`")
            elif f["section"] not in PLAN_SECTIONS:
                rep.soft(where, f"section {_one(f['section'])} is not a plan section name", "S55")
            for k in f:
                if k not in ("section", "text") and not _sample_key(k) and k not in COMPUTED_KEYS:
                    rep.soft(where, f"unknown key `{fold_line(str(k))[:30]}`")
        inds = rec.get("indicators") if isinstance(rec.get("indicators"), list) else []
        if len(inds) > 200:
            rep.soft(file, "more than 200 indicators (a cut should have been counted)", "S35")
        for n, ind in enumerate(inds, 1):
            _indicator(rep, f"{file} indicators[{n}]", ind)
        emb = rec.get("embedded") if isinstance(rec.get("embedded"), list) else []
        for n, e in enumerate(emb, 1):
            where = f"{file} embedded[{n}]"
            if not isinstance(e, dict):
                rep.hard("SCHEMA", where, "an embedded item is not a table")
                continue
            for k in e:
                if k not in EMBEDDED_KEYS:
                    rep.hard("S40", where, f"holds a key `{fold_line(str(k))[:30]}`: an embedded file is hash and size only")
            if e.get("sha256") is not None and not _hex(e.get("sha256")):
                rep.hard("SCHEMA", where, "sha256 is not 64 lower-case hex digits")
            if e.get("size") is not None and not (_isint(e.get("size")) and e["size"] >= 0):
                rep.hard("SCHEMA", where, "size is not a non-negative integer")
        cls = rec.get("classification")
        if cls is not None:
            _classification(rep, m, file, cls)
        _reference_checks(rep, file, rec, snaps, [])


def _indicator(rep, where, ind):
    if not isinstance(ind, dict):
        rep.hard("SCHEMA", where, "an indicator is not a table")
        return
    t, v = ind.get("type"), ind.get("value")
    if not _isstr(t):
        rep.hard("SCHEMA", where, "type is not a text")
    if not _isstr(v):
        rep.hard("SCHEMA", where, "value is not a text")
    if "found_in" not in ind:
        rep.soft(where, "required field missing: found_in")
    elif not _isstr(ind["found_in"]):
        rep.hard("SCHEMA", where, "found_in is not a text")
    for k in ind:
        if k not in ("type", "value", "found_in", "confidence") and not _sample_key(k) and k not in COMPUTED_KEYS:
            rep.soft(where, f"unknown key `{fold_line(str(k))[:30]}`")
    c = ind.get("confidence")
    if c is None:
        rep.soft(where, "indicator confidence not stated, read as low", "S55")
    elif not _isstr(c):
        rep.hard("SCHEMA", where, "confidence is not a text")
    elif c not in CONFIDENCE:
        rep.soft(where, f"confidence word {_one(c)} is not low, medium or high: read as low", "S55")
    if not (_isstr(t) and _isstr(v)):
        return
    if t not in INDICATOR_TYPES:
        rep.soft(where, f"indicator type {_one(t)} not in the known list, kept as stated", "S55")
    if _is_placeholder(v):
        return
    types = {t}
    folded = t.strip().casefold()
    if folded in INDICATOR_TYPES:
        types.add(folded)           # a case or space variant of a known word is judged by the known word's row too
    if any(is_live(v, x) for x in types):
        rep.hard("S42", where, f"the {t} value still looks live: it is stored defanged only (design 4.3)")


def _classification(rep, m, file, cls):
    if not isinstance(cls, dict):
        rep.hard("SCHEMA", file, "classification is not a table or null")
        return
    for field in ("labels", "techniques"):
        if field in cls and not _liststr(cls[field]):
            rep.hard("SCHEMA", file, f"classification.{field} is not a list of texts")
        elif isinstance(cls.get(field), list) and len(cls[field]) > 50:
            rep.soft(file, f"classification.{field} holds more than 50 entries (a cut should have been counted)", "S35")
    for field in ("confidence", "would_change"):
        if field in cls and not _opt_str(cls[field]):
            rep.hard("SCHEMA", file, f"classification.{field} is not a text")
    if _isstr(cls.get("confidence")) and cls["confidence"] not in CONFIDENCE:
        rep.soft(file, f"classification confidence {_one(cls['confidence'])} is not low, medium or high: read as low", "S55")
    if cls.get("confidence") is None:
        rep.soft(file, "classification confidence not stated, read as low", "S55")
    for lab in cls.get("labels") if isinstance(cls.get("labels"), list) else []:
        if _isstr(lab) and not LABEL_ID.match(lab):
            rep.soft(file, f"label {_one(lab)} has a shape the design does not give (cap., fam. or kind.)", "S55")
    for k in cls:
        if k not in ("labels", "techniques", "confidence", "would_change") and not _sample_key(k) and k not in COMPUTED_KEYS:
            rep.soft(file, f"classification: unknown key `{fold_line(str(k))[:30]}`")


def _check_decisions(m, rep, as_of):
    for key in m.ids("decision"):
        file, rec = m.nodes[key]
        _generic(rep, file, rec, "decision")
        _shape(rep, file, rec, {"schema": lambda x: x == "dissect-decision/1", "id": _isstr, "target": _isstr,
                                "target_sha256": _hex, "decision": _isstr, "by": lambda x: _isstr(x) and bool(x.strip()),
                                "date": _date, "reason": _opt_str}, optional=("content_hash",), kind="decision")
        for field in ("by", "date", "target", "target_sha256"):
            if field not in rec:
                rep.hard("S12" if field in ("by", "date") else "S10", file, f"missing `{field}`")
        if "content_hash" in rec and not _hex(rec["content_hash"]):
            rep.hard("SCHEMA", file, "content_hash is not 64 lower-case hex digits")
        word = rec.get("decision")
        if word not in DECISION_WORDS:
            rep.soft(file, f"decision word {_one(word) if _isstr(word) else '?'} is not accept or reject: it counts for "
                           "nothing", "S55")
        tgt = m.dec[key]
        if tgt is None:
            rep.hard("S54", file, f"names {_one(rec['target']) if _isstr(rec.get('target')) else 'nothing'}, which is not "
                                  "a stored plan, label or record version")
        else:
            if rec.get("target_sha256") != m.node_hash(tgt):
                rep.soft(file, STALE_NOTE, "S10")
            base, ver = _split_ref(rec["target"])
            if ver is None and tgt[0] in ("plan", "label"):
                rep.soft(file, "target names no version: read as the highest stored version", "S55")
        if word == "reject" and _blank(rec.get("reason")):
            rep.hard("S12", file, "a rejection without a reason")
        if word == "accept" and rec.get("reason") is not None:
            rep.soft(file, "an acceptance holds a reason (null for accept)", "S55")
        if as_of and _date(rec.get("date")) and rec["date"] > as_of:
            rep.soft(file, "dated after --as-of", "S58")


def _snapshots(catalogues, rep):
    out = {}
    for n, c in enumerate(catalogues, 1):
        label = f"catalogue {n}"
        doc = c
        if not isinstance(c, dict):
            try:
                with open(c, "r", encoding="utf-8", newline="") as fh:
                    raw = fh.read(FILE_BYTES * 10 + 1)
                if len(raw) > FILE_BYTES * 10:
                    raise ValueError
                doc = _loads(raw)
            except (OSError, ValueError, TypeError, RecursionError):
                rep.soft(label, "a snapshot that is not readable: counted as not supplied")
                continue
        if (not isinstance(doc, dict) or doc.get("schema") != "library-catalogue/1" or not _isstr(doc.get("library"))
                or not TOKEN.match(doc["library"]) or not isinstance(doc.get("items"), list)):
            rep.soft(label, "a snapshot that is not a library-catalogue/1 document: counted as not supplied")
            continue
        items = {}
        for it in doc["items"][:SNAPSHOT_ITEMS_CAP]:
            if isinstance(it, dict) and _isstr(it.get("id")):
                items[it["id"]] = it.get("sha256")
        if len(doc["items"]) > SNAPSHOT_ITEMS_CAP:
            rep.soft(label, "a snapshot longer than 20,000 items was cut")
        out.setdefault(doc["library"], items)
    return out


def _ok_catalogue(x):
    """null, or the snapshot used: {library, version, content_sha256} (the design of 2.6, as in the sibling libraries)."""
    return x is None or (isinstance(x, dict) and set(x) == {"library", "version", "content_sha256"}
                         and _isstr(x["library"]) and _isstr(x["version"]) and _hex(x["content_sha256"]))


def _reference_checks(rep, file, rec, snaps, refs):
    """Rows `{reference, checked, catalogue, item_sha256, reason}` against the supplied snapshots (design 2.6)."""
    rows = rec.get("reference_checks")
    if rows is None:
        return
    if not isinstance(rows, list):
        rep.hard("SCHEMA", file, "reference_checks is not a list")
        return
    for n, row in enumerate(rows, 1):
        where = f"{file} reference_checks[{n}]"
        if not isinstance(row, dict) or set(row) != {"reference", "checked", "catalogue", "item_sha256", "reason"}:
            rep.hard("SCHEMA", where, "a row is not {reference, checked, catalogue, item_sha256, reason}")
            continue
        ok = (_isstr(row["reference"]) and ":" in row["reference"] and isinstance(row["checked"], bool)
              and _ok_catalogue(row["catalogue"]) and (row["item_sha256"] is None or _hex(row["item_sha256"]))
              and _opt_str(row["reason"]))
        if not ok:
            rep.hard("SCHEMA", where, "a row has a field of the wrong type or shape")
            continue
        token, _, piece = row["reference"].partition(":")
        if row["checked"]:
            if row["catalogue"] is None or row["item_sha256"] is None:
                rep.hard("SCHEMA", where, "checked, but no catalogue or no item_sha256")
            elif token in snaps:
                got = snaps[token]
                if piece not in got:
                    rep.soft(where, f"stale: the item is no longer in the {_one(token)} catalogue", "S10")
                elif got[piece] != row["item_sha256"]:
                    rep.soft(where, "stale: the item has changed since the reference was checked", "S10")
            else:
                rep.soft(where, f"no snapshot for {_one(token)} was supplied: staleness is not known", "S10")
        else:
            if row["item_sha256"] is not None:
                rep.hard("SCHEMA", where, "unchecked, but item_sha256 is not null")
            if row["reason"] is None:
                rep.soft(where, "unchecked and no reason is given", "S31")


def check_folder(path, catalogues=(), as_of=None, view=None):
    """Check a data folder: returns (problems, notes), each a sorted list of one-line texts. `catalogues` are
    library-catalogue/1 files (or parsed documents). A folder that cannot be read raises FolderUnreadable."""
    rep = _Report()
    if as_of is not None and not _date(as_of):
        rep.hard("S21", "--as-of", "is not YYYY-MM-DD")
        as_of = None
    m = _Model(path, rep, view)
    snaps = _snapshots(list(catalogues), rep)
    _check_plans(m, rep, snaps)
    _check_labels(m, rep, snaps)
    _check_records(m, rep, snaps)
    _check_decisions(m, rep, as_of)
    if as_of:
        for key in m.ids("plan") + m.ids("label") + m.ids("record"):
            c = m.rec(key).get("created")
            if _date(c) and c > as_of:
                rep.soft(m.nodes[key][0], "created after --as-of", "S58")
    return sorted(rep.problems), sorted(rep.notes)


# ---- the checks over an answer --------------------------------------------------------------------------------------

_CLOCK = re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}|\b\d{1,2}:\d{2}:\d{2}\b")
_ERROR_CODES = ("unknown-id", "unknown-section", "unknown-platform", "bad-input", "unknown-argument", "rejected",
                "incomplete", "not-built", "too-large", "rate-limited", "internal", "unreadable", "refused")


def _strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for k, v in value.items():
            if isinstance(k, str):
                yield k
            yield from _strings(v)
    elif isinstance(value, list):
        for v in value:
            yield from _strings(v)


def _dicts(value):
    if isinstance(value, dict):
        yield value
        for v in value.values():
            yield from _dicts(v)
    elif isinstance(value, list):
        for v in value:
            yield from _dicts(v)


def _machine_names(folder):
    names = set()
    try:
        names.add(os.uname().nodename)
    except (AttributeError, OSError):
        pass
    for var in ("USER", "LOGNAME", "USERNAME"):
        if os.environ.get(var):
            names.add(os.environ[var])
    return {n for n in names if len(n) >= 4}


def _machine_paths(folder):
    out = {os.path.abspath(str(folder)), str(folder), os.path.dirname(os.path.abspath(str(folder)))}
    try:
        out.update({os.getcwd(), os.path.expanduser("~")})
    except OSError:
        pass
    return [p for p in out if len(p) > 1 and p != os.sep]


def _lookup(m, ident):
    """The node a shown id names: an exact `id@n`, a record id, or a bare plan or label id (its highest version)."""
    if not _isstr(ident):
        return None
    base, ver = _split_ref(ident)
    for kind in ("plan", "label", "record"):
        if ID_SHAPE[kind].match(base):
            if kind == "record":
                key = ("record", base, 1)
                return key if ver is None and key in m.nodes else None
            return m.highest(kind, base) if ver is None else ((kind, base, ver) if (kind, base, ver) in m.nodes else None)
    return None


def _shown_states(document):
    """(id, state, dict) for every table that shows a state beside an id or a record_id."""
    for d in _dicts(document):
        for key in ("state", "status"):
            val = d.get(key)
            if not _isstr(val):
                continue
            for idkey in ("id", "record_id"):
                if _isstr(d.get(idkey)):
                    yield d[idkey], val, key, d


def _common_text_checks(document, folder, notes, problems, data_text_ok=True):
    names = _machine_names(folder)
    where = _machine_paths(folder)
    texts = list(_strings(document))
    data = document.get("data")
    body = data.get("text") if isinstance(data, dict) and isinstance(data.get("text"), str) else None
    for t in texts:
        if _hidden(t, newline_ok=(t == body)):
            problems.append("S32 a text holds a control or format character")
        if "Traceback (most recent call last)" in t:
            problems.append("S19 a traceback is in the answer")
        if any(w in t for w in where):
            problems.append("S33 a text names a path")
        if _CLOCK.search(t):
            problems.append("S33 a text names a clock time")
        for n in names:
            if re.search(rf"(?<![\w-]){re.escape(n)}(?![\w-])", t, re.IGNORECASE):
                problems.append("S33 a text names the user or the host")
        for mm in PLACEHOLDER.finditer(t):
            if mm.group(1) not in DANGER_CLASSES:
                problems.append("S18 a withheld placeholder names no class of the design")
        if len(t) > 60000:
            problems.append("S16 a text is longer than any cap")
    return texts


# Ruling 7 of the reconciliation: the `@` of `<id>@<version>` is exempt from the at-sign rule ONLY in an ID-shaped field or an ID
# column of an output, and only for a value that is EXACTLY an ID of that shape. Everywhere else (a note, a sentence, a body of
# text, a finding statement) a bare `@` is live.
EXACT_VERSIONED_ID = re.compile(r"(?:fk|cap|fam|kind)\.[a-z][a-z0-9-]{1,30}@[1-9]\d*\Z")
ID_COLUMNS = ("id", "record_id", "plan_ref", "replaces", "target", "related", "replaced_by", "superseded_by", "follows")


def _id_shaped(key, text):
    return key in ID_COLUMNS and EXACT_VERSIONED_ID.match(text) is not None


def _keyed_strings(value, key=None):
    """(the key a string sits under, the string): a string in a list sits under the key of the list."""
    if isinstance(value, str):
        yield key, value
    elif isinstance(value, dict):
        for k, v in value.items():
            if isinstance(k, str):
                yield key, k
            yield from _keyed_strings(v, k if isinstance(k, str) else key)
    elif isinstance(value, list):
        for v in value:
            yield from _keyed_strings(v, key)


def _scan_output(text, key=None):
    """scan_text for a text an output prints; only an exact ID in an ID column is excused."""
    if _id_shaped(key, text):
        return []
    return scan_text(text)


def _live_everywhere(document, problems):
    for key, t in _keyed_strings(document):
        if _is_placeholder(t):
            continue
        for hit in _scan_output(t, key):
            problems.append(f"S43 a text holds {hit}: no output prints a live form")
    for d in _dicts(document):
        t, v = d.get("type"), d.get("value")
        if _isstr(t) and _isstr(v) and not _is_placeholder(v):
            types = {t}
            if t.strip().casefold() in INDICATOR_TYPES:
                types.add(t.strip().casefold())
            if any(is_live(v, x) for x in types):
                problems.append(f"S43 a {fold_line(t, 30)} indicator value is live for its type")


def _parse_document(document):
    if isinstance(document, (str, bytes)):
        try:
            return _loads(document.decode("utf-8") if isinstance(document, bytes) else document), None
        except (ValueError, RecursionError, UnicodeDecodeError) as e:
            return None, f"S27 the answer is not JSON: {fold_line(str(e))[:80]}"
    return document, None


def _dropped_gates(document):
    """S62: a step that is not read-only is shown with its gate word and the fixed sentence beside it, in a table or in a text."""
    found = set()
    for d in _dicts(document):
        word = d.get("action_effect")
        if _isstr(d.get("text")) and "action_effect" in d and word != "read-only":
            want = GATES.get(word, "two-person") if _isstr(word) else "two-person"
            if d.get("gate") != want:
                found.add(f"S62 a step that is not read-only ({fold_line(str(word), 20)}) is shown without its gate word {want}")
            if d.get("gated") != GATE_SENTENCE:
                found.add("S62 a step that is not read-only is shown without the fixed sentence of its gate")
    for t in _strings(document):
        lines = t.split("\n")
        for n, line in enumerate(lines):
            m = re.match(r"\s*action_effect: (\S.*)\Z", line)
            if not m or m.group(1).strip() == "read-only":
                continue
            word = m.group(1).strip()
            want = GATES.get(word, "two-person")
            beside = [x.strip() for x in lines[n + 1:n + 3]]
            if f"gate: {want}" not in beside:
                found.add(f"S62 a step that is not read-only is shown without its gate word {want}")
            if f"gated: {GATE_SENTENCE}" not in beside:
                found.add("S62 a step that is not read-only is shown without the fixed sentence of its gate")
    return sorted(found)


def check_answer(document, path, catalogues=(), as_of=None):
    """Problems in one `library-answer/1` document (a parsed object or its JSON text) against the folder it was made from.
    A folder that cannot be read raises FolderUnreadable."""
    document, err = _parse_document(document)
    if err:
        return [err]
    if not isinstance(document, dict):
        return ["S27 the answer is not an object"]
    problems = []
    add = problems.append
    for key, ok in (("schema", lambda x: x == "library-answer/1"), ("library", lambda x: _isstr(x) and bool(x)),
                    ("version", lambda x: _isstr(x) and bool(x)), ("command", lambda x: _isstr(x) and bool(x)),
                    ("ok", lambda x: isinstance(x, bool)), ("private", lambda x: isinstance(x, bool)),
                    ("notes", lambda x: isinstance(x, list) and all(_isstr(i) for i in x)),
                    ("cut", lambda x: isinstance(x, bool))):
        if key not in document:
            add(f"S27 the envelope lacks `{key}`")
        elif not ok(document[key]):
            add(f"S27 `{key}` has the wrong type or value")
    notes = [n for n in document.get("notes", []) if _isstr(n)] if isinstance(document.get("notes"), list) else []
    data = document.get("data")
    if document.get("ok") is True:
        if not isinstance(data, dict):
            add("S27 an answer with ok true has no `data` object")
        if "error" in document:
            add("S27 an answer with ok true holds an `error`")
    elif document.get("ok") is False:
        err = document.get("error")
        if not isinstance(err, dict) or not _isstr(err.get("code")) or not _isstr(err.get("message")):
            add("S28 an answer with ok false has no `error` with a code and a message")
        elif err["code"] not in _ERROR_CODES:
            add(f"S28 the error code `{fold_line(err['code'])[:30]}` is not one of the contract's")
    more = data.get("more") if isinstance(data, dict) else None
    if document.get("cut") is True and document.get("ok") is True and not (_isint(more) and more >= 1):
        add("S29 cut is true but data.more does not count what was left out")
    if document.get("cut") is False and _isint(more) and more > 0:
        add("S35 data.more counts left-out entries but cut is false")
    if document.get("cut") is False and any(n.lower().startswith("cut:") for n in notes):
        add("S35 a note says something was cut but cut is false")
    m = _Model(path)
    stated = False
    for ident, val, key, d in _shown_states(document):
        if val in ("approved", "rejected", "accepted"):
            add(f"S11 the reserved word `{val}` is shown as a state (only the -stated words are built)")
            continue
        node = _lookup(m, ident)
        if node is not None and (val in STATES):
            derived = m.state(node)
            if val != derived:
                add(f"S09 {ident} is shown as {val}, derived {derived}")
        if val in ("accepted-stated", "rejected-stated"):
            stated = True
        if val in ("reviewed", "tested"):
            add(f"S13 a state or trust of {val} is shown, which no data file can make")
    for d in _dicts(document):
        for key in ("trust_status", "trust"):
            tv = d.get(key)
            word = tv.get("status") if isinstance(tv, dict) else tv
            if _isstr(word) and word in ("reviewed", "tested"):
                add(f"S13 trust is shown as {word}, which no data file can make")
            elif _isstr(word) and key == "trust_status" and word not in TRUST_WORDS:
                add("S13 a trust word that is not one of skeleton, drafted, reviewed, tested")
        if _isstr(d.get("decision")) and ("target_sha256" in d or "target" in d):
            stated = True
            node = m.target_of(d.get("target"))
            if node is not None and d.get("target_sha256") not in (None, m.node_hash(node)):
                if not any("stale" in n.lower() for n in notes):
                    add("S25 a decision that does not match its target is shown without a stale note")
        for nm in (d.get("name"), d.get("command")):
            if _isstr(nm) and re.match(r"\s*(re)?fang\b|\s*unfang\b|\s*refang\b", nm, re.IGNORECASE):
                add("S44 a refang command is listed")
        for flag in ("review-due", "lapsed"):
            if flag in (d.get("flags") or []) and as_of is None:
                add(f"S58 {flag} is shown without an --as-of date")
    if stated:
        if not any("stated" in n for n in notes):
            add('S11 a stated decision is shown without the word "stated" in the notes')
        if not any(STATED_SENTENCE in t for t in _strings(document)):
            add("S60 a stated decision is shown without the sentence that it is a claim written in a file")
    texts = _common_text_checks(document, path, notes, problems)
    withheld_shown = any("[withheld:" in t for t in texts if t not in notes)
    if withheld_shown and not any("withheld" in n for n in notes):
        add("S18 text was withheld but the notes do not say which field")
    for n in notes:
        if len(n) > TEXT_CAP:
            add("S16 a note is longer than 1000 characters")
    _live_everywhere(document, problems)
    problems += _dropped_gates(document)
    return sorted(set(problems))


# ---- the checks over a findings document ----------------------------------------------------------------------------

_RULE_SHAPES = (re.compile(r"\brule\s+\w+\s*(?::\s*\w+\s*)?\{", re.I), re.compile(r"\bcondition\s*:", re.I),
                re.compile(r"\blogsource\s*:", re.I), re.compile(r"\bdetection\s*:", re.I),
                re.compile(r"(?m)^\s*alert\s+(?:tcp|udp|icmp|ip|http|dns|tls)\b", re.I),
                re.compile(r"\bsid\s*:\s*\d+", re.I), re.compile(r"\bstrings\s*:", re.I),
                re.compile(r"\bmeta\s*:", re.I), re.compile(r"\bselection\s*:", re.I))
_RULE_KEYS = ("rule", "rules", "yara", "sigma", "signature", "signatures", "snort", "suricata", "query", "regex")


def _unwrap(document):
    if isinstance(document, dict) and isinstance(document.get("data"), dict) \
            and document["data"].get("schema") == "dissect-findings/1":
        return document["data"]
    return document


def _marking(entry):
    """The marking of an entry: `label` when it is a word, else `marking`. (A `labels` entry names the taxonomy label in
    `label_id`; `label` of every entry is the marking, design 1.5.)"""
    lab = entry.get("label")
    if _isstr(lab) and not LABEL_ID.match(lab):
        return lab
    return entry.get("marking")


def check_findings(document, path, as_of=None, target=None):
    """Problems in one `dissect-findings/1` document (parsed, or JSON text; or a library-answer holding one as `data`)."""
    document, err = _parse_document(document)
    if err:
        return [err.replace("S27", "S43").replace("the answer", "the document")]
    document = _unwrap(document)
    if not isinstance(document, dict):
        return ["S27 the findings document is not an object"]
    problems = []
    add = problems.append
    if document.get("schema") != "dissect-findings/1":
        add("S27 schema is not dissect-findings/1")
    for key in ("library", "version"):
        if not (_isstr(document.get(key)) and document[key]):
            add(f"S27 `{key}` is missing or is not a text")
    for key in ("generated", "as_of"):
        v = document.get(key)
        if v is not None and not _date(v):
            add(f"S21 `{key}` is not YYYY-MM-DD or null")
    if as_of is not None:
        if document.get("as_of") != as_of:
            add("S21 `as_of` is not the --as-of date given")
        if document.get("generated") != as_of:
            add("S21 `generated` is not the --as-of date given")
    elif document.get("generated") != document.get("as_of"):
        add("S21 `generated` and `as_of` differ")
    m = _Model(path)
    for key in ("records", "indicators", "techniques", "labels"):
        if not isinstance(document.get(key), list):
            add(f"S27 `{key}` is not a list")
    target = target or document.get("library")
    recs = {}
    for e in document.get("records") if isinstance(document.get("records"), list) else []:
        if not isinstance(e, dict):
            add("S27 an entry of `records` is not a table")
            continue
        rid = e.get("id")
        node = ("record", rid, 1) if _isstr(rid) else None
        if node not in m.nodes:
            add(f"S38 record {fold_line(str(rid), 30)} is not a stored analysis record")
            continue
        recs[rid] = node
        _entry_state(m, node, e, add, rid)
        stored = m.rec(node)
        sample = e.get("sample")
        if sample is not None:
            if not isinstance(sample, dict) or set(sample) - set(SAMPLE_KEYS):
                add(f"S40 {rid}: a sample is shown as hash, size and file kind only")
            elif sample != stored.get("sample"):
                add(f"S38 {rid}: the sample is not the stored one")
        if e.get("plan_ref") != stored.get("plan_ref"):
            add(f"S38 {rid}: plan_ref is not the stored one")
        for ind in e.get("indicators") if isinstance(e.get("indicators"), list) else []:
            _from_record(m, node, ind, add, rid)
        if e.get("classification") is not None and not _same(e.get("classification"), stored.get("classification")):
            add(f"S38 {rid}: the classification is not the stored one")
    for e in document.get("indicators") if isinstance(document.get("indicators"), list) else []:
        if not isinstance(e, dict) or recs.get(e.get("record_id")) is None:
            add("S38 an indicator names no record of the document, or is not a table")
            continue
        node = recs[e["record_id"]]
        _entry_state(m, node, e, add, e["record_id"])
        _from_record(m, node, e, add, e["record_id"])
    for e in document.get("techniques") if isinstance(document.get("techniques"), list) else []:
        if not isinstance(e, dict) or recs.get(e.get("record_id")) is None:
            add("S38 a technique names no record of the document, or is not a table")
            continue
        node = recs[e["record_id"]]
        _entry_state(m, node, e, add, e["record_id"])
        cls = m.rec(node).get("classification")
        techs = cls.get("techniques") if isinstance(cls, dict) and isinstance(cls.get("techniques"), list) else []
        if e.get("technique") not in techs and not (_isstr(e.get("technique")) and _is_placeholder(e["technique"])):
            add(f"S38 {e['record_id']}: technique {fold_line(str(e.get('technique')), 30)} is not in its stored classification")
        elif isinstance(cls, dict) and e.get("confidence") not in (cls.get("confidence"), None, "low") \
                or (isinstance(cls, dict) and e.get("confidence") == "low" and cls.get("confidence") not in ("low", None)
                    and cls.get("confidence") in CONFIDENCE):
            add(f"S38 {e['record_id']}: the confidence is not the stored classification's")
    for e in document.get("labels") if isinstance(document.get("labels"), list) else []:
        if not isinstance(e, dict) or recs.get(e.get("record_id")) is None:
            add("S38 a label names no record of the document, or is not a table")
            continue
        node = recs[e["record_id"]]
        _entry_state(m, node, e, add, e["record_id"])
        cls = m.rec(node).get("classification")
        labs = cls.get("labels") if isinstance(cls, dict) and isinstance(cls.get("labels"), list) else []
        lab = e.get("label_id") if "label_id" in e else e.get("label")      # design 7.1: `label_id` is the taxonomy label
        if not (_isstr(lab) and (lab in labs or _is_placeholder(lab))):      # a withheld text stands for what was stored
            add(f"S38 {e['record_id']}: a label is not in its stored classification")
    if target == "detect":
        for t in _strings(document):
            if any(p.search(t) for p in _RULE_SHAPES):
                add("S39 a text is shaped like a rule: DETECT gets leads for rule requests, never rules")
        for d in _dicts(document):
            for k in d:
                if _isstr(k) and k.lower() in _RULE_KEYS:
                    add(f"S39 a key `{k}` holds something shaped like a rule")
    for d in _dicts(document):
        for k in d:
            if _sample_key(k) and k != "label":
                add(f"S40 a key `{fold_line(str(k), 30)}` names sample content or a place: only hash, size and file kind")
    names, where = _machine_names(path), _machine_paths(path)
    for t in _strings(document):
        if any(w in t for w in where):
            add("S33 a text names a path")
        if _CLOCK.search(t):
            add("S33 a text names a clock time")
        if _hidden(t):
            add("S32 a text holds a control or format character")
        for n in names:
            if re.search(rf"(?<![\w-]){re.escape(n)}(?![\w-])", t, re.IGNORECASE):
                add("S33 a text names the user or the host")
    _live_everywhere(document, problems)
    problems += _dropped_gates(document)
    return sorted(set(problems))


def _entry_state(m, node, e, add, rid):
    derived = m.state(node)
    if derived in ("rejected-stated", "superseded"):
        add(f"S38 {rid} is {derived}: an export leaves rejected and superseded records out and counts them")
    if "state" in e and e["state"] != derived:
        add(f"S09 {rid} is shown as {e['state']}, derived {derived}")
    mark = _marking(e)
    if mark is None:
        return
    stated = _isstr(mark) and "stated" in mark
    if stated != (derived == "accepted-stated"):
        add(f"S38 {rid}: only an accepted-stated record is marked as a stated claim (derived {derived}, marked {mark!r})")
    if not stated and mark not in ("draft", "suggested"):
        add(f"S38 {rid}: a record that is not stated is labelled draft or suggested, not {fold_line(str(mark), 30)!r}")
    if m.rec(node).get("by_model") is True and mark != "suggested":
        add(f"S38 {rid}: a model's record is labelled suggested")


def _same(shown, kept):
    """A printed value is the stored one, but a text that was withheld is printed as its placeholder."""
    if isinstance(shown, str) and _is_placeholder(shown):
        return True
    if isinstance(shown, dict) and isinstance(kept, dict):
        return set(shown) == set(kept) and all(_same(shown[k], kept[k]) for k in shown)
    if isinstance(shown, list) and isinstance(kept, list):
        return len(shown) == len(kept) and all(_same(a, b) for a, b in zip(shown, kept))
    return shown == kept


def _from_record(m, node, ind, add, rid):
    if not isinstance(ind, dict):
        add(f"S38 {rid}: an indicator is not a table")
        return
    stored = m.rec(node).get("indicators")
    def same(shown, kept):
        return shown == kept or (_isstr(shown) and _is_placeholder(shown))      # a withheld text stands for what was stored

    for s in stored if isinstance(stored, list) else []:
        if isinstance(s, dict) and same(ind.get("type"), s.get("type")) and same(ind.get("value"), s.get("value")) \
                and same(ind.get("found_in"), s.get("found_in")) \
                and (same(ind.get("confidence"), s.get("confidence")) or (s.get("confidence") or "low") == (ind.get("confidence") or "low")):
            return
    add(f"S38 {rid}: an indicator is not one of the stored record's")


# ---- the command line -----------------------------------------------------------------------------------------------

def main(argv=None):
    parser = argparse.ArgumentParser(prog="python3 -m dissectlib.lint", add_help=True,
                                     description="Check a DISSECT data folder against the design's invariants.")
    parser.add_argument("--data", required=True, metavar="DIR")
    parser.add_argument("--catalogue", action="append", default=[], metavar="FILE")
    parser.add_argument("--as-of", default=None, metavar="D")
    parser.add_argument("--json", action="store_true")
    try:
        args = parser.parse_args(argv)
    except SystemExit as e:
        return 0 if e.code in (0, None) else 2
    if args.as_of is not None and not _date(args.as_of):
        print("--as-of is not YYYY-MM-DD")
        return 2
    try:
        problems, notes = check_folder(args.data, args.catalogue, args.as_of)
        gaps = derive_gaps(args.data)
    except FolderUnreadable as e:
        out = {"ok": False, "error": "the data folder cannot be read: " + str(e), "problems": [], "notes": [], "gaps": []}
        print(json.dumps(out, sort_keys=True) if args.json else "cannot read the data folder: " + str(e))
        return 2
    if args.json:
        print(json.dumps({"ok": not problems, "problems": problems, "notes": notes, "gaps": gaps}, sort_keys=True, indent=1))
    else:
        for line in problems:
            print("problem: " + line)
        for line in notes:
            print("note: " + line)
        print(f"{len(problems)} problems, {len(notes)} notes, {len(gaps)} gaps")
    return 1 if problems else (3 if notes else 0)


if __name__ == "__main__":
    sys.exit(main())

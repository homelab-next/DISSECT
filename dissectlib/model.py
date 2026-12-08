"""The constants of the design: the token, the words, the caps, the four schemas and the keys each defines."""

TOKEN = "dissect"
CONTRACT = 1

LIBRARIES = ("hunt", "clear", "harden", "assess", "strat2task", "path", "case", "learn", "asq", "loadout", "goals", "plans",
             "publish", "detect", "dissect", "scripts")

PLAN, LABEL, RECORD, DECISION = "dissect-plan/1", "dissect-label/1", "dissect-record/1", "dissect-decision/1"
FINDINGS = "dissect-findings/1"
SCHEMA_OF = {"plan": PLAN, "label": LABEL, "record": RECORD}
KINDS = ("plan", "label", "record")

SECTIONS = ("identify", "deconstruct", "inspect", "study", "extract", "classify", "handling")
TAKES_APART = ("deconstruct", "extract")           # sections whose steps take something apart unless a step says it does not
INDICATOR_TYPES = ("domain", "url", "address", "email", "file-hash", "file-name", "path", "registry-key", "mutex", "text")
CONFIDENCE = ("low", "medium", "high")
LABEL_PREFIXES = ("cap", "fam", "kind")
STATES = ("superseded", "suggested", "accepted-stated", "rejected-stated", "draft")
STANDINGS = ("counts", "outweighed", "stale", "superseded", "orphan", "unrecognised", "not-listed")
DECISION_WORDS = ("accept", "reject")
TRUST_WORDS = ("skeleton", "drafted", "reviewed", "tested")
FLAGS = ("review-due",)
EXPORT_FOR = ("detect", "hunt", "clear", "publish")
EXPORT_LABELS = ("stated", "suggested", "draft")
ACTION_EFFECTS = ("read-only", "changes", "destructive")
# the gate of a step that is not read-only (owner ruling 2026-12-08): derived on every read, never stored
GATES = {"changes": "approve", "destructive": "two-person"}
GATE_SENTENCE = ("not a static step: needs a person's approval and an isolated analysis place that a person has confirmed; "
                 "this library neither sets up nor checks that place")


def read_effect(word):
    """How a step's action_effect is read: a known word as it is; a missing, unknown or odd one as `destructive` (cautious)."""
    return word if isinstance(word, str) and word in ACTION_EFFECTS else "destructive"


def gate_of(word):
    """The gate word of a step with this stored action_effect, or None when it is read-only."""
    read = read_effect(word)
    return None if read == "read-only" else GATES[read]


def gated_count(plan_fields):
    """How many stored steps of a plan are not read-only."""
    total = 0
    for name in SECTIONS:
        steps = plan_fields.get(name)
        total += sum(1 for s in (steps if isinstance(steps, list) else []) if isinstance(s, dict) and gate_of(s.get("action_effect")))
    return total


def gated_note(count):
    return f"holds {count} step(s) that are not read-only"


FOLLOWS_GATED_NOTE = "the plan it follows holds steps that are not read-only"

NOTES = {
    "stated": "stated: this decision is a claim written in a file, not an authenticated record",
    "stale": "stale: the decision was written against a different version of the record",
}
NO_DATES = "review dates were not checked: no --as-of date was given"

TEXT_CAP = 1000
LIST_CAP = 100
STEPS_CAP = 100
REFS_CAP = 50
TAGS_CAP = 50
INDICATORS_CAP = 200
FINDINGS_CAP = 200
EMBEDDED_CAP = 200
GAP_NOTES_CAP = 20
NOTE_CAP = 20
INTAKE_FILES_CAP = 100
INTAKE_BYTES = 100_000
STORED_BYTES = 1 << 20
SNAPSHOT_BYTES = 16 << 20
SNAPSHOT_IDS_CAP = 20_000
FILES_CAP = 10_000
ROWS_CAP = 200
SIZE_MAX = (1 << 63) - 1
VERSION_MAX = 999_999

SLUG = r"[a-z][a-z0-9-]{1,30}"
PLAN_ID = rf"fk\.{SLUG}"
LABEL_ID = rf"(?:cap|fam|kind)\.{SLUG}"
RECORD_ID = r"ANL-[0-9]{4,}"
DECISION_ID = r"DEC-[0-9]{4,}"
TECHNIQUE = r"T[0-9]{4}(?:\.[0-9]{3})?"

# the keys each schema defines, in the order a template shows them (family ruling 1: every one is hashed except content_hash)
PLAN_KEYS = ("schema", "id", "version", "title", "summary", *SECTIONS, "references", "replaces", "review_date", "reference_checks",
             "defaults", "gap_notes", "created", "content_hash")
LABEL_KEYS = ("schema", "id", "version", "definition", "naming_rule", "techniques", "proposal", "references", "replaces",
              "review_date", "reference_checks", "defaults", "gap_notes", "created", "content_hash")
RECORD_KEYS = ("schema", "id", "sample", "plan_ref", "findings", "indicators", "embedded", "classification", "by", "by_model",
               "references", "replaces", "review_date", "reference_checks", "defaults", "gap_notes", "created", "content_hash")
DECISION_KEYS = ("schema", "id", "target", "target_sha256", "decision", "by", "date", "reason")
KEYS = {"plan": PLAN_KEYS, "label": LABEL_KEYS, "record": RECORD_KEYS, "decision": DECISION_KEYS}
# keys that would be computed on a read: never stored (a stored one is noted and ignored)
COMPUTED = ("state", "trust_status", "trust", "status", "stale", "suggested", "standing", "label", "flags")

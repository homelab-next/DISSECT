"""What DISSECT emits, as library-describe/1: its schemas, commands, tools and words. It reads no data folder, so it is public and
the same wherever it is asked. `tools` lists the six tools of the read-only MCP server: none of them writes, none takes a person's
name and none takes a path. Only the commands that are built are listed: the contract test runs every example."""

from . import __version__, contract
from .answer import SECTION_NAMES
from .model import (ACTION_EFFECTS, GATES, GATE_SENTENCE, CONFIDENCE, CONTRACT, DECISION, DECISION_WORDS, EXPORT_FOR, FINDINGS, FLAGS, INDICATOR_TYPES, LABEL,
                    LABEL_PREFIXES, LIBRARIES, LIST_CAP, PLAN, RECORD, ROWS_CAP, SECTIONS, STANDINGS, STATES, TEXT_CAP, TOKEN)

STATUS = (
    ("skeleton", "none", "a record with no content of its own beyond its ID"),
    ("drafted", "draft", "a person or a model wrote content; nobody else has confirmed it"),
    ("reviewed", "checked", "a person other than the author confirmed it, in an authenticated record from the host"),
    ("tested", "proven", "run against the real thing and recorded in an authenticated record from the host"),
)

SCHEMAS = {
    contract.CATALOGUE: {"private": True, "hash": {"field": "content_sha256", "without": ["content_sha256", "taken"]}},
    contract.DESCRIBE: {"private": False, "hash": None},
    contract.ANSWER: {"private": False, "hash": None, "maps": ["trust.status", "data.items[].status"]},
    PLAN: {"private": True, "form": "json", "hash": {"field": "content_hash", "without": ["content_hash"]}},
    LABEL: {"private": True, "form": "json", "hash": {"field": "content_hash", "without": ["content_hash"]}},
    RECORD: {"private": True, "form": "json", "hash": {"field": "content_hash", "without": ["content_hash"]}},
    DECISION: {"private": True, "form": "json", "hash": None},
    FINDINGS: {"private": True, "form": "json", "hash": None},
}

DATA_EXAMPLES = "dissectlib/data/inbox"
COMMANDS = (
    {"name": "describe", "emits": contract.DESCRIBE, "arguments": [], "action_effect": "read-only", "example": ["describe", "--json"]},
    {"name": "catalogue", "emits": contract.CATALOGUE, "arguments": [], "action_effect": "read-only",
     "example": ["catalogue", "--json"]},
    {"name": "get", "emits": contract.ANSWER, "arguments": ["id", "section", "as-of", "catalogue"], "action_effect": "read-only",
     "example": ["get", "ANL-0001", "--json"], "unknown": ["get", "ANL-9999", "--json"]},
    {"name": "list", "emits": contract.ANSWER, "arguments": ["kind", "state", "query", "limit", "as-of", "catalogue"],
     "action_effect": "read-only", "example": ["list", "--kind", "record", "--json"]},
    {"name": "gaps", "emits": contract.ANSWER, "arguments": ["limit", "as-of", "catalogue"], "action_effect": "read-only",
     "example": ["gaps", "--as-of", "2026-12-01", "--json"]},
    {"name": "template", "emits": contract.ANSWER, "arguments": ["kind"], "action_effect": "read-only",
     "example": ["template", "record", "--json"], "unknown": ["template", "no-such-kind", "--json"]},
    {"name": "export", "emits": contract.ANSWER, "arguments": ["for", "as-of", "catalogue"], "action_effect": "read-only",
     "example": ["export", "--for", "detect", "--as-of", "2026-12-01", "--json"]},
    {"name": "check", "emits": contract.ANSWER, "arguments": ["catalogue", "as-of"], "action_effect": "read-only",
     "example": ["check", "--json"]},
    # without --data these write nothing: they say what they would do (the example reads the shipped examples)
    {"name": "add", "emits": contract.ANSWER, "arguments": ["files", "catalogue", "date"], "action_effect": "changes",
     "example": ["add", f"{DATA_EXAMPLES}/record-held-back.toml", "--date", "2026-01-02", "--json"]},
    # a decision is a claim written in a file: `accepted-stated` / `rejected-stated`; no MCP tool writes one
    {"name": "accept", "emits": contract.ANSWER, "arguments": ["id", "by", "date"], "action_effect": "changes",
     "example": ["accept", "ANL-0003", "--by", "B. Reviewer", "--date", "2026-03-12", "--json"]},
    {"name": "reject", "emits": contract.ANSWER, "arguments": ["id", "by", "date", "reason"], "action_effect": "changes",
     "example": ["reject", "ANL-0003", "--by", "B. Reviewer", "--date", "2026-03-12", "--reason",
                 "The finding does not follow from the evidence.", "--json"]},
)

TOOLS = (("describe", "describe"), ("find", "list"), ("gaps", "gaps"), ("get", "get"), ("list", "list"), ("export", "export"))


def build():
    return {
        "schema": contract.DESCRIBE, "contract": CONTRACT, "library": TOKEN, "version": __version__,
        "title": "File-analysis plans, a taxonomy and analysis records of what a person found: records only, nothing here runs or "
                 "opens a sample",
        "schemas": {name: dict(rule) for name, rule in SCHEMAS.items()},
        "commands": [dict(command) for command in COMMANDS],
        "tools": [{"name": f"{TOKEN}_{name}", "command": command} for name, command in TOOLS],
        "vocab": {
            "status": [{"word": word, "tier": tier, "means": means} for word, tier, means in STATUS],
            "status_scope": None,
            "states": list(STATES), "standings": list(STANDINGS), "flags": list(FLAGS), "decisions": list(DECISION_WORDS),
            "sections": {kind: list(names) for kind, names in SECTION_NAMES.items()},
            "plan_sections": list(SECTIONS),
            "kinds": ["plan", "label", "record", "decision"],
            "indicator_types": list(INDICATOR_TYPES), "confidence": list(CONFIDENCE),
            "label_prefixes": list(LABEL_PREFIXES), "export_for": list(EXPORT_FOR),
            "export_labels": ["stated", "suggested", "draft"],
            # `changes` writes a record under --data; nothing changes a system
            "action_effect": ["read-only", "changes"],
            "step_action_effect": list(ACTION_EFFECTS),
            "step_gates": dict(GATES),
            "step_gate_sentence": GATE_SENTENCE,
            "libraries": list(LIBRARIES),
        },
        "common_arguments": ["json", "data", "context"],
        "private_inputs": ["--data", "--context", "FAMILY_PRIVATE_DIR"],
        "overlay": {"folder": "dissect", "files": ["dissect/catalogues/<token>.json", "dissect/roles.toml", "dissect/plans/",
                                                   "dissect/labels/"],
                    "adds": "caution only: who may accept, private plans and labels (always drafts), snapshots to compare with",
                    "private": True},
        "exit": {"0": "done", "1": "refused or a failed check", "2": "input it does not know or cannot read", "3": "served, incomplete"},
        "limits": {"text": TEXT_CAP, "list": LIST_CAP, "rows": ROWS_CAP, "mcp_text": 60_000, "files_per_add": 100, "gap_notes": 20,
                   "steps": 100, "indicators": 200, "references": 50, "tags": 50, "snapshot_items": 20_000,
                   "record_bytes": 1 << 20, "record_file_bytes": 100_000},
    }

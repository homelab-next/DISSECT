"""Small invented record files, made at run time. A live-looking value is built by concatenation, never written out."""
import hashlib

H = "ht" + "tp"
SHA = hashlib.sha256(b"invented sample for tests").hexdigest()


def plan(**over):
    base = {"schema": "dissect-plan/1", "id": "fk.script", "title": "Script", "summary": "A script, read as text.",
            "identify": [{"text": "Note the file type from its header."}],
            "deconstruct": [{"text": "List embedded items by hash.", "stop_condition": "Stop after three layers."}],
            "inspect": [{"text": "Read the text."}], "study": [{"text": "Note every name."}],
            "extract": [{"text": "List each block.", "stop_condition": "Stop after ten blocks."}],
            "classify": [{"text": "Choose labels."}], "handling": [{"text": "Keep it in the isolated place."}]}
    base.update(over)
    return {k: v for k, v in base.items() if v is not None}


def label(**over):
    base = {"schema": "dissect-label/1", "id": "cap.obfuscation", "definition": "Hides its content.", "naming_rule": "A word group.",
            "techniques": ["T1027"], "proposal": "Write a label file."}
    base.update(over)
    return {k: v for k, v in base.items() if v is not None}


def record(**over):
    base = {"schema": "dissect-record/1", "sample": {"sha256": SHA, "size": 25, "file_kind": "fk.script"},
            "plan_ref": "fk.script@1", "by": "A. Analyst",
            "findings": [{"section": "identify", "text": "A script."}],
            "indicators": [{"type": "domain", "value": "example.com", "found_in": "strings", "confidence": "low"}],
            "embedded": [{"sha256": SHA, "size": 3}],
            "classification": {"labels": ["cap.obfuscation"], "techniques": ["T1027"], "confidence": "low",
                               "would_change": "A second reading."}}
    base.update(over)
    return {k: v for k, v in base.items() if v is not None}

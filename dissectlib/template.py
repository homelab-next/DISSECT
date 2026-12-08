"""The TOML forms `dissect template plan|label|record` prints (design 2.1): a skeleton a person fills in. Nothing here reads a data
folder. Every word in them is generic; a sample appears only as its SHA-256, its size and a file-kind ID."""

KINDS = ("plan", "label", "record")

PLAN = '''# An analysis plan for ONE file kind (design 1.1). Steps are in plain words: no tool names and no command lines.
# Every step says its action_effect: read-only, changes or destructive. A step that is not read-only is kept and shown with a gate
# (approve or two-person); a step with no action_effect is read as destructive and reported. This library runs nothing.
schema = "dissect-plan/1"
id = "fk.example-kind"            # fk.<slug>
version = 1                       # a change is a new version
title = ""
summary = ""
references = []                   # taxonomy labels, technique tags, or <token>:<id> pointers to another library
# replaces = "fk.example-kind@1"
# review_date = "2027-01-01"

# Seven sections, each an ordered list of steps: identify, deconstruct, inspect, study, extract, classify, handling.
# A step that takes something apart (deconstruct and extract by default) needs a stop_condition in words.
[[identify]]
text = "Note the file type from its header."
action_effect = "read-only"
record = "the file type as named"

[[deconstruct]]
text = "List embedded items by hash."
action_effect = "read-only"
stop_condition = "Stop after three layers."
record = "each embedded item as a hash and a size"
'''

LABEL = '''# A taxonomy label (design 1.2): cap.<slug> a capability, fam.<slug> a family, kind.<slug> a file kind.
schema = "dissect-label/1"
id = "cap.example-capability"
version = 1
definition = ""
naming_rule = ""
techniques = []                   # ATT&CK technique IDs as tags, for example T1000
proposal = ""                     # how a new label of this kind is proposed
references = []
'''

RECORD = '''# An analysis record (design 1.3): what a person found, elsewhere, in an isolated place. A sample is only ever its SHA-256,
# its size and a file-kind ID. Indicators are defanged when added: write them as found and they are rewritten.
schema = "dissect-record/1"
plan_ref = ""                     # the plan followed: its ID, an at sign, then the version number
by = ""                           # the person who filled this in
by_model = false                  # true when a model drafted it: it is then suggested, counting for nothing
references = []

[sample]
sha256 = ""                       # 64 hexadecimal digits
size = 0
file_kind = "fk.example-kind"

[[findings]]
section = "identify"
text = ""

[[indicators]]
type = "domain"                   # domain, url, address, email, file-hash, file-name, path, registry-key, mutex or text
value = "example.com"
found_in = "the strings of the file"
confidence = "low"                # low, medium or high

[[embedded]]
sha256 = ""
size = 0

[classification]
labels = []
techniques = []
confidence = "low"
would_change = ""                 # what evidence would change the judgement
'''


def build(kind):
    return {"plan": PLAN, "label": LABEL, "record": RECORD}.get(kind) if isinstance(kind, str) else None

Date: 2026-12-07. An outline for the owner to review, not a design.

## 1. Purpose

DISSECT is a defensive file-analysis library. It produces analysis **plans** and **records** for an executor (a person, an agent framework, or CASE working in an isolated analysis environment). The library itself never runs, opens, unpacks, downloads or stores a sample, makes no network contact and holds no credentials; a sample is referenced only by its hash and size.

The six words, as jobs:

- **Deconstruction**: the ordered plan to take a file apart safely — identify the type, containers and layers, what to unpack in what order, with handling rules and stop conditions.
- **Inspection**: what to look at first — metadata, structure, embedded items, signing, strings: all read-only.
- **Static Study**: deeper reading without running — imports and capabilities, script logic, obfuscation noted as a finding.
- **Extraction**: what to pull out as data — indicators, configuration, embedded files by hash; each with where it was found and a confidence.
- **Classification**: what kind of thing it is and what it can do, mapped to ATT&CK techniques, with confidence and what would change the judgement.
- **Taxonomy**: the shared vocabulary — file kinds, capability labels, family naming rules, how a new label is proposed.

In the family lifecycle DISSECT sits beside HUNT and CLEAR: it answers "what is this file and what can it do" so that HUNT knows what to look for, CLEAR knows the scope and indicators, DETECT gets new rules, and PUBLISH gets reportable findings. Testing (observing behaviour by running a sample) is a later stage and only as a plan with strict isolation prerequisites, effect labels and a person-only gate.

## 2. What it owns (and what it does not own)

DISSECT owns: static analysis plans, analysis records, the file taxonomy vocabulary, extraction records, classification judgements, and the proposal pipeline to DETECT, HUNT, CLEAR, LEARN and PUBLISH.

DISSECT does not own:

- **DETECT** (Detection Engineering, Telemetry, Events, Correlation & Triage): DISSECT proposes rules; DETECT holds them.
- **HUNT**: DISSECT says what to look for; HUNT plans the hunt.
- **CLEAR**: DISSECT supplies indicators and scope; CLEAR plans the response.
- **LEARN** (Lessons, Evidence, Analysis, Root Causes, Next Steps): LEARN owns lesson records; DISSECT feeds proposals into LEARN's pipeline.
- **PUBLISH** (Products, Updates, Briefs, Longforms, Insights, Stories, Highlights): PUBLISH writes up findings for an audience; DISSECT produces the findings.
- **LOADOUT** (Loops, Operating instructions, Actions, Domain knowledge, Objectives, Utilities, Tools): LOADOUT holds agent workflows and SOPs that may point at DISSECT items by ID; DISSECT does not hold them.
- **ASSESS**: ASSESS checks whether safeguards work; DISSECT analyses files.
- **CASE**: CASE hosts and runs; DISSECT plans and records.

## 3. The objects

### 3.1 The item: an analysis plan, pulled by ID

One item per **file-kind ID** (e.g. `fk-pe32`, `fk-elf64`, `fk-script-ps`, `fk-doc-ooxml`, `fk-pdf`, `fk-archive-zip`). The skeleton is generated from the taxonomy file (`data/taxonomy.toml`), so every kind exists from day one at status `skeleton`.

Sections (each `dissect get fk-pe32 --section S [--platform P]`):

| section | content |
|---|---|
| `summary` | what this file kind is, one paragraph, vendor-neutral |
| `identify` | how to confirm the type: magic bytes, header fields, container signatures |
| `deconstruct` | ordered unpacking steps: what to extract, in what order, with stop conditions |
| `inspect` | read-only checks: metadata, signing, embedded items, overlay, sections |
| `study` | deeper static reading: imports, capabilities, script logic, obfuscation findings |
| `extract` | what to pull out: indicators, config blocks, embedded files by hash, each with confidence |
| `classify` | what kind of thing it is, ATT&CK technique mapping, confidence, what would change the judgement |
| `handling` | safety rules: defang strings, screen hostile text, never follow embedded URLs |
| `references` | taxonomy ids, ATT&CK technique ids, D3FEND ids (references only) |

Catalogue item: `kind = "analysis-plan"`, `action_effect` `read-only`, `status` per platform.

### 3.2 A second kind: an analysis record

`kind = "analysis-record"`, filled by an executor after analysis: sample hash, file kind, findings per section, extracted indicators, classification judgement with confidence, ATT&CK techniques observed. Schema `dissect-record/1` (TOML, person-filled from a template).

### 3.3 A third kind: a taxonomy label

`kind = "taxonomy-label"`, pulled by label id (e.g. `cap-credential-dump`, `fam-fakefamily`). Holds the definition, naming rules, examples (invented only), and how a new label is proposed.

### 3.4 ID scheme

IDs are `[a-z][a-z0-9-]{1,30}`. File kinds: `fk-<type>`. Capability labels: `cap-<name>`. Family labels: `fam-<name>`. References to other libraries use `<token>:<id>` (e.g. `hunt:T1053.005`).

### 3.5 Trust status

Computed from hash-named records, never typed in a data file. Words: `skeleton` (taxonomy entry only), `drafted` (content written, unchecked), `reviewed` (a person other than the author passed this hash), `tested` (applied against a real sample in isolation, findings confirmed). A plan states the weakest status it rests on.

### 3.6 Private parts

`bindings/<env>.toml`: for each file kind, which tools the environment uses, who approves analysis, which labels are already in use. Kept outside every repository, like HUNT's and CLEAR's.

## 4. Inputs and outputs

| From | What | Record | To | What |
|---|---|---|---|---|
| CLEAR | incident indicators, sample hashes | `clear-handover/1` (proposed: not yet built) | DETECT | rule proposals with must-fire fixtures |
| HUNT | techniques to look for, evasion gaps | `hunt:gaps` answer | HUNT | what to hunt (indicators from extraction) |
| Executor | analysis findings | `dissect-record/1` (TOML) | CLEAR | scope and indicators |
| Executor | analysis findings | `dissect-record/1` | LEARN | proposals via `improvement/1` |
| Executor | analysis findings | `dissect-record/1` | PUBLISH | reportable findings |
| ASQ | questions blocking analysis | `asq-question/1` (proposed: not yet built) | DISSECT | context for what to analyse |
| GOALS | objectives and authorities | strategy documents | DISSECT | who may approve analysis |
| LOADOUT | workflows pointing at DISSECT items | loop definitions | CASE | ingested and run |

**Gaps nobody produces**: no library currently emits `clear-handover/1` or `asq-question/1`; both are proposed. DISSECT works with nothing supplied: without a CLEAR handover it accepts sample hashes directly; without ASQ questions it analyses what it is given.

**Defaults with no input**: every file kind starts at `skeleton`; extraction produces no indicators without a sample hash; classification produces no ATT&CK mapping without a technique reference.

**The one private overlay**: `--context DIR` or `FAMILY_PRIVATE_DIR`, subfolder `dissect/`, holding bindings and environment-specific tool references.

## 5. Boundaries with neighbouring repositories

**DETECT** (Detection Engineering, Telemetry, Events, Correlation & Triage): DISSECT proposes rules from extraction findings; DETECT holds, tests and versions them. The line is: DISSECT says "this file shows technique T, here are the indicators"; DETECT turns that into a rule with must-fire and must-not-fire fixtures. Overlap to decide: who owns the indicator format.

**HUNT**: DISSECT supplies what to look for (indicators, techniques); HUNT plans the hunt. The line is: DISSECT answers "what is this file"; HUNT answers "where else does this appear". No overlap expected.

**CLEAR**: DISSECT supplies scope and indicators for an incident; CLEAR plans the response. The line is: DISSECT produces the evidence; CLEAR decides the action. Overlap to decide: whether DISSECT writes a `clear-handover/1` or only answers `get`.

**LEARN** (Lessons, Evidence, Analysis, Root Causes, Next Steps): LEARN owns lesson records and proposals; DISSECT feeds proposals into LEARN's pipeline via `improvement/1`. The line is: LEARN decides what changes; DISSECT only proposes. No overlap expected.

**PUBLISH** (Products, Updates, Briefs, Longforms, Insights, Stories, Highlights): PUBLISH writes up findings for an audience; DISSECT produces the findings. The line is: PUBLISH formats; DISSECT analyses. No overlap expected.

**LOADOUT** (Loops, Operating instructions, Actions, Domain knowledge, Objectives, Utilities, Tools): LOADOUT holds agent workflows and SOPs that point at DISSECT items by ID; DISSECT does not hold them. The line is: LOADOUT says "run this workflow"; DISSECT says "analyse this file kind this way". No overlap expected.

**ASSESS**: ASSESS checks whether safeguards work; DISSECT analyses files. The line is: ASSESS tests; DISSECT studies. No overlap expected.

**CASE**: CASE hosts and runs; DISSECT plans and records. The line is: CASE executes; DISSECT plans. No overlap expected.

## 6. Trust and review model

Status per item and platform, computed from hash-named records: `skeleton` (taxonomy entry only), `drafted` (content written, unchecked), `reviewed` (a person other than the author passed this hash), `tested` (applied against a real sample in isolation, findings confirmed, nothing broke beyond stated handling rules).

Person-only gates: a model may only propose content (drafting, classification suggestions, new taxonomy labels). A model's review never makes `reviewed`. A model's classification never reaches `tested`.

Hostile-text rules: every string taken from a sample is hostile data, shown defanged and screened, never executed or followed. No command lines in public content. Public repos contain invented data only: no real samples, no live indicators, no tool command lines.

## 7. Risks

1. **Sample contamination.** An executor might run a sample outside isolation. DISSECT plans only; the isolation prerequisites in `handling` are a plan, not enforcement.
2. **False classification.** A model-drafted classification is a lead, not advice. Confidence and "what would change the judgement" are mandatory fields.
3. **Indicator staleness.** Extracted indicators go stale fast. Records carry a date and a sample hash; a reader checks age.
4. **Licence.** D3FEND, ATT&CK and vendor guides each have terms; reference ids only until checked.
5. **Taxonomy sprawl.** Without naming rules, labels multiply. The taxonomy section enforces a proposal process.
6. **Scope creep into sandboxing.** DISSECT says what to analyse and how; it never builds or manages the sandbox.
7. **Hostile input bypass.** A crafted file could try to inject commands into analysis output. The defang-and-screen rule applies to every string field.

## 8. Staged build plan

**Stage A (first slice)**: skeleton of every file-kind ID from `data/taxonomy.toml`; `dissect get`, `dissect list`, `dissect catalogue --json`, `dissect describe --json`, `dissect gaps`, MCP server (`dissect_describe`, `dissect_get`, `dissect_list`, `dissect_find`, `dissect_gaps`); contract test copied from HUNT; `dissect-record/1` TOML template and `dissect outcome check`. Shippable when: `dissect get fk-pe32 --section classify --json` returns a `library-answer/1` with honest status.

**Stage B (first useful slice)**: drafted content for the five most common file kinds (PE32, ELF64, PowerShell, OOXML, PDF); extraction records with indicator output; classification with ATT&CK mapping; proposal pipeline to DETECT and HUNT. Shippable when: five items reach `drafted`, a `dissect-record/1` round-trips through `outcome check`.

**Stage C (later)**: `tested` path (requires an isolated lab and a real sample); family naming rules; new-label proposal process; route analysis (which file kinds serve which technique chains); integration with ASQ and GOALS once those are built.

**Deferred**: dynamic analysis plans (running a sample in isolation); sandbox management; real indicator feeds; automated rule generation for DETECT.

## 9. Owner decisions needed

1. **Item key**: file-kind IDs (recommended: they exist from the taxonomy and map cleanly to analysis steps) or hash-based IDs, or both as kinds.
2. **Does DISSECT compose plans** (recommended: yes, for multi-sample incidents) or only serve items in stage A?
3. **Licences**: D3FEND reference ids; ATT&CK technique ids; no vendor text. Confirm.
4. **Gate words**: reuse the family's (`none`, `approve`, `two-person`). Confirm.
5. **Package and command names**: `dissect` for both. Public library, Apache-2.0, Python stdlib only. Confirm.
6. **Extraction output format**: JSON indicators in `dissect-record/1`, or a separate `dissect-indicators/1` schema. Recommended: keep in `dissect-record/1` for stage B, split later if needed.
7. **Classification confidence scale**: three levels (`low`, `medium`, `high`) or numeric. Recommended: three levels with a mandatory "what would change the judgement" field.

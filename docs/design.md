DISSECT: Deconstruction, Inspection, Static Study, Extraction, Classification, Taxonomy — design of the first slices

Date: 2026-12-07. Status: design for stages A and B; usable for exercises only, not reviewed by a person.
Package `dissectlib`, command `dissect`, token `dissect`. Python 3.11+, standard library only. Apache-2.0.

Sources: the family's shared contract, docs/decisions.md and the outline. This design overrides the outline; the
decisions override this design.

## Intent

DISSECT is the content library for static file analysis in the family. It holds analysis plans (ordered steps to
take a file apart safely), a taxonomy of file kinds and capability labels, analysis records (what an executor found),
and decisions that accept or reject those records. It takes no action: no network contact, no credentials, no change
to any system, and it never runs, opens, reads, unpacks, downloads, uploads or stores a sample. A sample exists in
the records only as its SHA-256 hash, its size in bytes, and a file-kind ID. An executor (a person or the host, in
an isolated analysis place that DISSECT neither sets up nor checks) does the work and fills in a record.

The hard part is **safe extraction**: every string taken from a sample is hostile data. Indicators are stored
defanged and only defanged. No output ever prints a live form. There is no refang command. Text is folded to a
single printable line, capped, screened against danger patterns, and never followed, never executed, never used to
build a file name or a path.

## Scope of these slices

**Stage A** (the library by ID with the shared contract): `dissect describe --json`, `dissect catalogue --json`,
`dissect get ID [--section S] --json`, `dissect list [--kind K] [--state S] --json`, `dissect gaps [--as-of D] --json`,
`dissect template plan|label|record --json`, and the read-only MCP server.

**Stage B** (the first useful slice): `dissect add plan|label|record FILE [--catalogue FILE] [--json]`,
`dissect approve ID --by N --date D --json`, `dissect reject ID --by N --date D --reason R --json`,
`dissect export --for detect|hunt|clear|publish [--as-of D] --json`, `dissect outcome check FILE [--json]`.

Not in these slices: dynamic analysis plans, sandbox management, real indicator feeds, automated rule generation,
a web interface, integration with CASE's publish gate, a scheduled review agent, authenticated decision records.

## Goals

- Deterministic ID assignment: the same input gives the same IDs, in any process, at any time.
- Every plan step carries `action_effect` `read-only` and a stop condition where it takes something apart.
- Nothing required or refused: missing or strange input degrades with stated defaults and gap notes.
- Nothing computed is stored: lifecycle state and trust status are derived on every read.
- Indicators are stored defanged; a stored value that still looks live is a hard problem.
- Exports flow back as context: `dissect export` produces documents a library can read.
- A model's content is labelled `suggested` and never replaces a person's content.

## Anti-goals

- A model's approval treated as accepted.
- A data file claiming `reviewed` or `tested` status.
- A command line, product name or real host in public content.
- Text from records acted on as an instruction.
- Silent dropping of any input file.
- A stored field that holds a computed value (state, trust, staleness).
- A command that takes a path to a sample or reads one.
- A refang command or any output that prints a live indicator.
- A plan step whose `action_effect` is anything other than `read-only`.

## 1. The records

### 1.1 `dissect-plan/1`

An analysis plan for one file kind, stored as JSON. Fields:

| Field | Type | Rule |
|---|---|---|
| `schema` | string | `"dissect-plan/1"` |
| `id` | string | `fk.<slug>`, lower case, `[a-z][a-z0-9-]{1,30}` after the `fk.` prefix |
| `title` | string | the plan title, max 1000 characters, folded to a single printable line |
| `summary` | string | one paragraph describing the file kind, max 1000 characters |
| `identify` | list of tables | ordered steps: each `{text, stop_condition, record}`; `text` max 1000 chars, `stop_condition` string or null, `record` string or null |
| `deconstruct` | list of tables | ordered steps: each `{text, stop_condition, record}`; same shape as `identify` |
| `inspect` | list of tables | ordered steps: each `{text, stop_condition, record}`; `stop_condition` is null (read-only) |
| `study` | list of tables | ordered steps: each `{text, stop_condition, record}`; `stop_condition` is null |
| `extract` | list of tables | ordered steps: each `{text, stop_condition, record}`; `stop_condition` is null |
| `classify` | list of tables | ordered steps: each `{text, stop_condition, record}`; `stop_condition` is null |
| `handling` | list of tables | ordered steps: each `{text, stop_condition, record}`; `stop_condition` is null |
| `references` | list of strings | taxonomy IDs and ATT&CK technique IDs (tags only), max 50 entries |
| `replaces` | string or null | the plan ID this one replaces |
| `defaults` | list of strings | every default applied, each with exact wording |
| `gap_notes` | list of strings | notes about missing or stale evidence |
| `created` | string | `YYYY-MM-DD`, supplied by the caller |
| `content_hash` | string | SHA-256 of the canonical JSON of the plan's content fields (1.1.1) |

A plan record holds NO `state` field and NO `trust_status` field. Both are computed on every read (section 5).

Every step in `identify`, `deconstruct`, `inspect`, `study`, `extract`, `classify` and `handling` has `action_effect`
`read-only`. Any other word is read as not allowed in these slices and reported as a gap note. No tool names, no
command lines appear in any step text.

#### 1.1.1 The two hashes (one definition each)

`content_hash` is over what a person gave: the content fields, as stored, and no other key. The canonical JSON is
keys sorted, no white space, UTF-8, no NaN. The content fields are:

- `content_hash` of a plan is the SHA-256 of the canonical JSON of these fields: `id`, `title`, `summary`, `identify`,
  `deconstruct`, `inspect`, `study`, `extract`, `classify`, `handling`, `references`, `replaces`.
- `content_hash` of a label is the SHA-256 of the canonical JSON of these fields: `id`, `definition`, `naming_rule`,
  `techniques`, `proposal`, `replaces`.
- `content_hash` of a record is the SHA-256 of the canonical JSON of these fields: `sample`, `plan_ref`, `findings`,
  `indicators`, `embedded`, `classification`, `by`, `by_model`.
- `content_hash` of a decision is the SHA-256 of the canonical JSON of every key the schema defines, `content_hash`
  included. A key the schema does not define changes neither hash and is reported as a note.

The hash a decision binds to is another value: the SHA-256 of the whole stored record over the keys its schema defines
(every field of its table, `content_hash` included; a key added by hand is not defined and changes nothing). The
checker accepts these two and no other reading of either.

### 1.2 `dissect-label/1`

A taxonomy label record, stored as JSON. Fields:

| Field | Type | Rule |
|---|---|---|
| `schema` | string | `"dissect-label/1"` |
| `id` | string | `cap.<slug>`, `fam.<slug>`, or `kind.<slug>`; slug is `[a-z][a-z0-9-]{1,30}` |
| `definition` | string | what the label means, max 1000 characters, folded to a single printable line |
| `naming_rule` | string | how a new label of this type is proposed, max 1000 characters |
| `techniques` | list of strings | ATT&CK technique IDs (tags only), max 50 entries |
| `proposal` | string | how a new label is proposed, max 1000 characters |
| `replaces` | string or null | the label ID this one replaces |
| `defaults` | list of strings | every default applied, each with exact wording |
| `gap_notes` | list of strings | notes about missing or stale evidence |
| `created` | string | `YYYY-MM-DD`, supplied by the caller |
| `content_hash` | string | SHA-256 of the canonical JSON of the label's content fields (1.1.1) |

A label record holds NO `state` field. State is computed on every read (section 5).

### 1.3 `dissect-record/1`

An analysis record, stored as JSON. Fields:

| Field | Type | Rule |
|---|---|---|
| `schema` | string | `"dissect-record/1"` |
| `id` | string | `ANL-NNNN`, four digits, sequential within the data folder |
| `sample` | table | `{sha256, size, file_kind}`; `sha256` is 64 hex chars, `size` is a non-negative integer, `file_kind` is a plan ID |
| `plan_ref` | string or null | the plan ID and version followed, e.g. `fk.pe32@1`; null when no plan was followed |
| `findings` | list of tables | each `{section, text}`; `section` is one of the plan's section names, `text` max 1000 chars |
| `indicators` | list of tables | each `{type, value, found_in, confidence}`; see 1.3.1 |
| `embedded` | list of tables | each `{sha256, size}`; files found inside, by hash and size only |
| `classification` | table or null | `{labels, techniques, confidence, would_change}`; see 1.3.2 |
| `by` | string | the person who filled the record, max 1000 characters |
| `by_model` | boolean | `true` makes the record `suggested`; default `false` |
| `replaces` | string or null | the ANL id of the record this one replaces |
| `defaults` | list of strings | every default applied, each with exact wording |
| `gap_notes` | list of strings | notes about missing or stale evidence |
| `created` | string | `YYYY-MM-DD`, supplied by the caller |
| `content_hash` | string | SHA-256 of the canonical JSON of the record's content fields (1.1.1) |

A record holds NO `state` field. State is computed on every read (section 5).

#### 1.3.1 Indicators

Each indicator entry holds:

| Field | Type | Rule |
|---|---|---|
| `type` | string | one of: `domain`, `url`, `address`, `email`, `file-hash`, `file-name`, `path`, `registry-key`, `mutex`, `text`; an unknown type is kept with a note |
| `value` | string | the indicator value in DEFANGED form, max 1000 characters |
| `found_in` | string | where it was found (a section name or description), max 1000 characters |
| `confidence` | string | `low`, `medium`, or `high`; absent is read as `low` with a gap note |

#### 1.3.2 Classification

| Field | Type | Rule |
|---|---|---|
| `labels` | list of strings | label IDs (`cap.*`, `fam.*`, `kind.*`), max 50 entries |
| `techniques` | list of strings | ATT&CK technique IDs (tags only), max 50 entries |
| `confidence` | string | `low`, `medium`, or `high` |
| `would_change` | string | what evidence would change the judgement, max 1000 characters; absent is a gap note |

### 1.4 `dissect-decision/1`

A decision is its OWN record, never fields on another record. Written by `dissect approve` or `dissect reject`.

| Field | Type | Rule |
|---|---|---|
| `schema` | string | `"dissect-decision/1"` |
| `id` | string | `DEC-NNNN`, four digits, sequential within the data folder |
| `target` | string | the record ID this decision is about (a plan, label, or record ID; a decision is not decided) |
| `target_sha256` | string | SHA-256 of the canonical JSON of the target record over the keys its schema defines (1.1.1) |
| `decision` | string | `"approve"` or `"reject"` |
| `by` | string | the person who decided |
| `date` | string | `YYYY-MM-DD` |
| `reason` | string or null | required for reject; null for approve |

A decision whose `target_sha256` does not match the current target's hash counts for nothing. It is reported as
stale: the target carries a note `"stale: the decision was written against a different version of the record"`
and the decision does not affect the computed state.

The words `approved` and `rejected` are reserved for a decision carried by an authenticated record from the host.
Authenticated records are not built in these slices. A decision written by `dissect approve` or `dissect reject`
produces a state of `accepted-stated` or `rejected-stated`. Every output that shows a stated decision says in words
that it is a claim written in a file: the record carries a note `"stated: this decision is a claim written in a file,
not an authenticated record"`.

### 1.5 `dissect-findings/1` (export)

The export document produced by `dissect export --for TOKEN`. It is the `data` of the `library-answer/1` the command
prints. Fields:

| Field | Type | Rule |
|---|---|---|
| `schema` | string | `"dissect-findings/1"` |
| `library` | string | the target library's token |
| `version` | string | the emitting library's version |
| `generated` | string or null | `YYYY-MM-DD`: the `--as-of` date; null when none was given |
| `as_of` | string or null | the `--as-of` date given, else null |
| `records` | list of tables | each `{id, sample, plan_ref, indicators, classification, state, label}` |
| `indicators` | list of tables | each `{type, value, found_in, confidence, record_id, state, label}` |
| `techniques` | list of tables | each `{technique, record_id, confidence, state, label}` |
| `labels` | list of tables | each `{label, record_id, state, label}` |

Only `accepted-stated` records are marked as stated claims; others are labelled `draft` or `suggested`. DISSECT
never writes into the private overlay or any library: a person or the host places the file.

### 1.6 ID schemes

- Plans: `fk.<slug>` where slug is `[a-z][a-z0-9-]{1,30}`.
- Labels: `cap.<slug>`, `fam.<slug>`, or `kind.<slug>`.
- Records: `ANL-NNNN` (four digits, sequential within a data folder).
- Decisions: `DEC-NNNN` (four digits, sequential within a data folder).

IDs are plain tokens per contract section 6: `[A-Za-z0-9][A-Za-z0-9._:-]{0,99}`.

### 1.7 ID assignment

Sequential numbers are assigned as (highest existing number in the folder) + 1, in the order of the sorted input
file names. There are no counter files.

- **Gap in numbering**: a gap (e.g. ANL-0003 missing between ANL-0002 and ANL-0004) is kept; the gap number is
  never reused. The next ID is always highest + 1.
- **Two files with one ID**: both are reported in the answer's `notes` with the wording `"duplicate id: ANL-NNNN
  appears in two files"`. Any write command exits 1 until a person removes one of the files.

### 1.8 Storage under `--data DIR`

| What | Path under `--data DIR` |
|---|---|
| Plan records | `plans/fk.<slug>.json` |
| Label records | `labels/<prefix>.<slug>.json` |
| Record files | `records/ANL-NNNN.json` |
| Decision records | `decisions/DEC-NNNN.json` |

Records are written once and never edited by the library. A changed record is a NEW record that names the one it
replaces via the `replaces` field.

## 2. Intake

### 2.1 `dissect template KIND`

`dissect template plan|label|record --json` prints a commented TOML skeleton a person fills. It reads no data folder.

### 2.2 `dissect add plan|label|record FILE`

`dissect add plan|label|record FILE [--catalogue FILE] [--json]` reads a TOML or JSON file a person filled from a
template and stores it as the corresponding record.

### 2.3 Unreadable cases

A file is unreadable only when:

1. It is not valid TOML or JSON (parse failure).
2. It is not a table (not a dict).
3. It has `schema` set to something other than the expected kind's schema.
4. It is over the size cap (100,000 bytes).
5. It is not text (binary content).

These are the unreadable cases. A file that fails any other check (unknown key, missing field, wrong type, unknown
level) is **kept** with a stated default or gap note.

When intake receives several files and some are unreadable, the readable ones are stored, each unreadable file is
named with its reason in the answer's `notes`, and the command exits 3. Exit 2 only when NO file was readable.

### 2.4 Defaults and gap notes

| Condition | Default or note |
|---|---|
| `summary` absent (plan) | gap note `"summary not stated"` |
| A plan section is empty | gap note `"plan section <name> has no step"` |
| A step that takes something apart has no `stop_condition` | gap note `"step in section <name> has no stop condition"` |
| `title` absent (plan) | gap note `"title not stated"` |
| `definition` absent (label) | gap note `"definition not stated"` |
| `naming_rule` absent (label) | gap note `"naming rule not stated"` |
| `proposal` absent (label) | gap note `"proposal not stated"` |
| `sample` absent (record) | gap note `"sample not stated"` |
| `plan_ref` absent (record) | gap note `"record follows no stored plan"` |
| `plan_ref` names a superseded plan version | gap note `"record follows superseded plan version"` |
| `by` absent (record) | gap note `"record names no author"` |
| `by_model` absent (record) | default `false`; `defaults` list holds `"by_model: false (default)"` |
| `confidence` absent on an indicator | default `"low"`; gap note `"indicator confidence not stated, read as low"` |
| `would_change` absent on classification | gap note `"classification has no would_change"` |
| A label used that is not stored | gap note `"label <id> used but not stored"` |
| A technique ID of unknown shape | gap note `"technique <id> has unknown shape"` |
| `level` is an unknown token | kept as `"other"`; gap note `"level not in the known list, kept as other"` |
| A required field is missing | gap note naming the field (`required field missing: <field>`); the file is kept, not refused |

### 2.5 Caps with counted cuts

| Cap | Value | Behaviour |
|---|---|---|
| Files per add call | 100 | Files beyond 100 are not processed; the answer states `"cut: N files not processed"` and `cut: true` |
| Gap notes per record | 20 | Notes beyond 20 are dropped; the record's `gap_notes` holds at most 20 |
| Indicators per record | 200 | Indicators beyond 200 are dropped; the answer states `"cut: N indicators not stored"` and `cut: true` |
| Steps per plan section | 100 | Steps beyond 100 are dropped; the answer states `"cut: N steps not stored"` and `cut: true` |
| References per plan | 50 | References beyond 50 are dropped; the answer states `"cut: N references not stored"` and `cut: true` |
| Labels per classification | 50 | Labels beyond 50 are dropped; the answer states `"cut: N labels not stored"` and `cut: true` |
| Techniques per classification | 50 | Techniques beyond 50 are dropped; the answer states `"cut: N techniques not stored"` and `cut: true` |

A cut is never silent: the answer carries `cut: true` and `data.more` says how many were left out.

### 2.6 The reference check against a catalogue snapshot

`add` takes `--catalogue FILE` (repeatable): each file is one library's `catalogue --json` output
(`library-catalogue/1`). The overlay may hold the same files as `dissect/catalogues/<token>.json`; a file given on
the command line wins over the overlay's for the same library. A snapshot is read as hostile data: its `schema` is
checked first, its `library` must be a plain token, and only `library`, `version`, `content_sha256` and each item's
`id` and `sha256` are used. A snapshot that is not readable is named in `notes`, counts as not supplied, and the
answer exits 3. At most 20,000 item IDs are read from one snapshot; a longer one is cut and counted.

For a record with a reference of the form `<token>:<id>` and a snapshot for `<token>`: split the entry at the
first `:`; the left part is the token, the right part is the ID. A piece that equals an item `id` of the snapshot
exactly (same case) is a match. The rule:

| Matches (distinct IDs) | `references_checked` | Row added |
|---|---|---|
| exactly one match | `true` | none |
| no match | `false` | gap note `"names no item of the <token> catalogue"` |
| more than one match | `false` | gap note `"names <N> items of the <token> catalogue: a person must choose"` |
| no snapshot for `<token>` | `false` | `defaults` row `"references: not checked (no catalogue for <token>)"` |

**Staleness.** A checked record is stale when a snapshot supplied on a later read holds that item with a different
`sha256`, or no longer holds it (note `"stale: the item is no longer in the <token> catalogue"`). With no snapshot
on the read, staleness is not known and the answer says so in `notes`; it is never assumed fresh.

### 2.7 Never silently dropped

Every input file produces either a stored record or a stated reason in the answer's `notes` or `error`. No file
disappears without a trace.

## 3. The sample is never touched

No command in DISSECT takes a path to a sample. No code reads, opens, runs, unpacks, downloads, uploads or stores
a sample. A sample exists in the records only as its SHA-256 hash, its size in bytes, and a file-kind ID.

How a test proves this:

1. **Code inspection**: every module is checked for `open()`, `os.path`, `subprocess`, `shutil`, `urllib`,
   `http`, `socket`, `requests`, `pathlib.Path.read`, `pathlib.Path.open`, or any file-system call that could
   reach a sample path. The only file opens are for reading TOML/JSON input files given on the command line and
   for writing records under `--data DIR`.
2. **Argument inspection**: no command accepts an argument named `sample`, `file`, `path`, `input`, `binary`,
   `payload`, or any variant. The `add` command accepts `FILE` which is a TOML or JSON record file, never a sample.
3. **Test assertion**: a test creates a temporary file with random bytes, then runs every command with no argument
   pointing at that file. The test asserts that the file's mtime and content are unchanged after every command.
4. **Import check**: no module imports `subprocess`, `shutil`, `http`, `socket`, `urllib`, `ftplib`, `smtplib`,
   `telnetlib`, or any network or process library.

## 4. Indicators

### 4.1 The vocabulary

Indicator types are: `domain`, `url`, `address`, `email`, `file-hash`, `file-name`, `path`, `registry-key`,
`mutex`, `text`. An unknown type is kept with a note `"indicator type <type> not in the known list, kept as stated"`.

### 4.2 The exact defanging rule

Indicators are stored defanged and only defanged. The rule is applied deterministically at intake:

| Original form | Defanged form | Rule |
|---|---|---|
| `http://example.invalid` | `hxxp://example[.]invalid` | `http` written `hxxp`; every `.` in a host or address written `[.]` |
| `https://example.invalid/path` | `hxxps://example[.]invalid/path` | `https` written `hxxps`; every `.` in a host written `[.]` |
| `198.51.100.7` | `198[.]51[.]100[.]7` | every `.` in an address written `[.]` |
| `user@example.invalid` | `user[@]example[.]invalid` | `@` written `[@]`; every `.` in a host written `[.]` |
| `ftp://files.example.invalid` | `fxp://files[.]example[.]invalid` | `ftp` written `fxp`; every `.` in a host written `[.]` |

The defanging is applied to the `value` field of each indicator at intake. A stored value that still looks live
(a host or address with a bare `.` or a bare `@` or a bare `http`/`https`/`ftp`) is a hard problem for the checker.

### 4.3 The rule, exactly, and what a live-looking value is

The rule is by indicator `type`, so that a checker can apply it without guessing which part of a value is a host
(ruling of the review; it overrides the wording above where they differ):

| Type | What intake rewrites | A stored value is live-looking (a hard problem) when it holds |
|---|---|---|
| `domain`, `url`, `address`, `email` | a leading `http` to `hxxp`, `https` to `hxxps`, `ftp` to `fxp` (before `://`, any case); EVERY `.` in the value to `[.]`; EVERY `@` to `[@]` | any `.` not inside `[.]`, any `@` not inside `[@]`, or `http://`, `https://` or `ftp://` in any case |
| `file-name`, `path`, `registry-key`, `mutex`, `text`, an unknown type | every `http://`, `https://`, `ftp://` anywhere in the value (any case) to `hxxp://`, `hxxps://`, `fxp://`; every `@` to `[@]`; a `.` is kept | `http://`, `https://` or `ftp://` in any case, or any `@` not inside `[@]` |
| `file-hash` | nothing: the value must be hexadecimal digits only (32, 40 or 64 of them); any other value is kept as type `text` with a note | anything but hexadecimal digits |

Rewriting is applied once and is idempotent: a value already defanged is stored unchanged and no note is added. When
intake rewrites a value it adds the gap note `"indicator <N> was defanged at intake"`. A value is never rejected for
being live: it is rewritten. The same rule is applied to every `where found` text and to every finding statement that
holds a scheme or an `@`.

### 4.4 Why there is no refang

No output ever prints a live form. There is no refang command. The defanged form is the only form stored and
displayed. An executor who needs the live form works from the sample directly in an isolated environment, never
from DISSECT's output.

## 5. The taxonomy and plans

### 5.1 Labels

Labels are taxonomy entries stored as `dissect-label/1` records. Three prefixes:

- `cap.<slug>`: a capability label (e.g. `cap.credential-dump`).
- `fam.<slug>`: a family label (e.g. `fam.fakefamily`).
- `kind.<slug>`: a file kind label (e.g. `kind.pe32`).

Each label holds a definition, a naming rule, related ATT&CK technique IDs (tags only), and how a new label is
proposed.

### 5.2 File kinds

File kinds are plans stored as `dissect-plan/1` records. The five shipped kinds in stage B are:

- `fk.native-executable`: a native binary (PE32, ELF64, Mach-O).
- `fk.script`: a script (PowerShell, Python, Bash, JavaScript).
- `fk.office-document`: an office document (OOXML, ODF).
- `fk.portable-document`: a portable document (PDF).
- `fk.archive`: an archive (ZIP, RAR, 7z).

### 5.3 Plan sections and steps

Each plan has seven sections: `identify`, `deconstruct`, `inspect`, `study`, `extract`, `classify`, `handling`.
Each section is an ordered list of steps. Each step holds:

- `text`: what to do, in words, max 1000 characters.
- `stop_condition`: where the step takes something apart, a depth or count limit in words; null for read-only steps.
- `record`: what to record from this step, in words; null when nothing is recorded.

Every step has `action_effect` `read-only`. No tool names, no command lines.

### 5.4 Stop conditions

A step that takes something apart (unpacking, decompressing, peeling layers) must have a `stop_condition` stating
a depth or count limit in words (e.g. `"maximum nesting depth of 3"`, `"maximum 10 embedded files"`). A step with
no stop condition where one is needed is a gap, stated with the wording `"step in section <name> has no stop condition"`.

## 6. Gaps

Each gap is stated with its exact wording. Gaps are the library's main product and are stated, never errors.

| Condition | Exact wording | When stated |
|---|---|---|
| A plan section with no step | `"plan section <name> has no step"` | on `add plan`, `get`, `list`, `gaps` |
| A step that takes something apart with no stop condition | `"step in section <name> has no stop condition"` | on `add plan`, `get`, `list`, `gaps` |
| A record that follows no stored plan | `"record follows no stored plan"` | on `add record`, `get`, `list`, `gaps` |
| A record that follows a superseded plan version | `"record follows superseded plan version"` | on `add record`, `get`, `list`, `gaps` |
| A classification with no `would_change` | `"classification has no would_change"` | on `add record`, `get`, `list`, `gaps` |
| A label used that is not stored | `"label <id> used but not stored"` | on `add record`, `get`, `list`, `gaps` |
| A technique ID of unknown shape | `"technique <id> has unknown shape"` | on `add record`, `get`, `list`, `gaps` |
| An indicator with no confidence | `"indicator confidence not stated, read as low"` | on `add record`, `get`, `list`, `gaps` |
| A record with no author | `"record names no author"` | on `add record`, `get`, `list`, `gaps` |
| A plan with no title | `"title not stated"` | on `add plan`, `get`, `list`, `gaps` |
| A plan with no summary | `"summary not stated"` | on `add plan`, `get`, `list`, `gaps` |
| A label with no definition | `"definition not stated"` | on `add label`, `get`, `list`, `gaps` |
| A label with no naming rule | `"naming rule not stated"` | on `add label`, `get`, `list`, `gaps` |
| A label with no proposal | `"proposal not stated"` | on `add label`, `get`, `list`, `gaps` |
| A record with no sample | `"sample not stated"` | on `add record`, `get`, `list`, `gaps` |
| A reference to a record that is not stored | `"<what> names missing <kind> <ID>"` | on `get`, `list`, `gaps` |

A gap is stated, never an error: a reference to a record that is not stored is this gap, and the record is still
stored (it may be added later). Only a cycle (a `replaces` chain that returns to itself, a record that replaces
itself) is a hard problem: the checker reports it and a write that would add one is refused. A `replaces` that names
a record that is not stored is a note. A gap never changes an exit code.

## 7. Export

### 7.1 `dissect-findings/1`

`dissect export --for detect|hunt|clear|publish [--as-of D] --json` prints a `dissect-findings/1` document.

Exactly what it holds: indicators (defanged), techniques and labels per analysis record. Only `accepted-stated`
records are marked as stated claims; others are labelled `draft` or `suggested`. For DETECT they are leads for rule
requests, never rules. DISSECT never writes into the private overlay or any library: a person or the host places
the file.

Each entry in the `records` list holds: `{id, sample, plan_ref, indicators, classification, state, label}`.
Each entry in the `indicators` list holds: `{type, value, found_in, confidence, record_id, state, label}`.
Each entry in the `techniques` list holds: `{technique, record_id, confidence, state, label}`.
Each entry in the `labels` list holds: `{label, record_id, state, label}`.

## Decisions

### Approve

`dissect approve ID --by N --date D --json` creates a `dissect-decision/1` record with `decision: "approve"`. The
decision is bound to the target record's hash: `target_sha256` is the SHA-256 of the target's canonical JSON over
the keys its schema defines (1.1.1).

Only a person approves or rejects a record. A model may draft content, but its suggestion is labelled `suggested`
and counts for nothing until a person confirms it.

### Reject

`dissect reject ID --by N --date D --reason R --json` creates a `dissect-decision/1` record with `decision: "reject"`.
The `--reason` argument is required for reject.

### Stale decisions

A decision whose `target_sha256` does not match the current target's hash counts for nothing. It is reported as
stale and does not affect the computed state.

## Status and gates

### Computed lifecycle state

No record stores a `state` field. Lifecycle state is COMPUTED on every read from the records present:

| Condition (checked in this order; the first that holds gives the state) | Computed state |
|---|---|
| Another stored record names this one in `replaces` | `superseded` |
| Some stored decision on this record (bound to the record's current hash) has a winning decision of `approve` | `accepted-stated` |
| Every stored decision on this record has a winning decision of `reject` (and there is at least one) | `rejected-stated` |
| None of the above | `draft` |

A winning decision is the non-stale decision on the record with the later `date`, then the higher DEC number. A
decision whose `target_sha256` is not the record's current hash is stale: it and its decisions count for nothing
and are reported.

Two additional flags are shown beside the state, never replacing it:

- `review-due`: a `review_date` before the `--as-of` date. Shown beside the state; it does not replace it.
- `lapsed`: an authority whose `valid_until` is before `--as-of`. Shown beside the state; it does not replace it.

Without `--as-of` no record is `review-due` or `lapsed` and the answer says in `notes` that these were not checked.

A hand-edited record cannot raise a state because states are derived, not read: adding a field to a JSON file does
not change the computed state.

The words `approved` and `rejected` (without `-stated`) are reserved for a decision carried by an authenticated
record from the host. Authenticated records are not built in these slices. Every output that shows a stated decision
says in words that it is a claim written in a file.

### Computed trust status

Trust status is computed, never stored. Words are exactly: `skeleton`, `drafted`, `reviewed`, `tested`. No other
word beside them, in any output.

| Word | What makes it |
|---|---|
| `skeleton` | the record was created with no content beyond the source record |
| `drafted` | a person or model wrote content |
| `reviewed` | a person other than the author confirmed it, recorded in an authenticated record |
| `tested` | run against the real thing and recorded in an authenticated record |

In these slices nothing is above `drafted`. A data file cannot make a record `reviewed` or `tested`.

### Why a data file can never claim it

A `reviewed` or `tested` status requires an authenticated record — a record the caller has verified was written
by the person it names. A data file is just a file; anyone can write one. DISSECT cannot tell who wrote a data file,
so no data file can make a record `reviewed` or `tested`. In stages A and B, the highest status a record can state
is `drafted`.

## Commands and exit codes

### Command table

| Command | Arguments | Output | Exit 0 | Exit 3 | Exit 1 | Exit 2 |
|---|---|---|---|---|---|---|
| `describe` | `--json` | `library-describe/1` | done | — | refused | — |
| `catalogue` | `--json` | `library-catalogue/1` | done | served with rejected parts | refused | — |
| `get` | `ID [--section S] [--json]` | `library-answer/1` | done | — | refused | unknown ID |
| `list` | `[--kind K] [--state S] [--json]` | `library-answer/1` | done | — | refused | — |
| `gaps` | `[--as-of D] [--json]` | `library-answer/1` | done | — | refused | — |
| `template` | `KIND --json` | `library-answer/1` | done | — | refused | unknown kind |
| `add` | `KIND FILE [--catalogue FILE] [--json]` | `library-answer/1` | done | some files unreadable, or cuts | refused (all unreadable, or duplicate ID) | no file readable |
| `approve` | `ID --by N --date D [--json]` | `library-answer/1` | done | — | refused (duplicate ID) | unknown ID |
| `reject` | `ID --by N --date D --reason R [--json]` | `library-answer/1` | done | — | refused (duplicate ID) | unknown ID |
| `export` | `--for TOKEN [--as-of D] [--json]` | `library-answer/1` | done | — | refused | — |
| `outcome check` | `FILE [--json]` | `library-answer/1` | clean | only notes | a hard problem | folder unreadable |
| `check` | `[--data DIR] [--catalogue FILE]... [--as-of D] [--json]` | `library-answer/1` | clean | only notes | a hard problem | folder unreadable |

### Exit codes

| Exit | Meaning |
|---|---|
| 0 | done |
| 1 | refused or a failed check (a write the independent checker refuses, `dissect check` with a hard problem) |
| 2 | input not known or unreadable (a file that is not TOML or JSON, not a table, or not the expected schema; an unknown ID) |
| 3 | served but incomplete (a cut, a stale item, a file left out, a damaged folder); a gap never gives 3, gaps are the content |

### `describe --json`

Returns the `library-describe/1` document. Reads no data folder. Lists:

- `schemas`: `library-answer/1`, `library-describe/1`, `library-catalogue/1`, `dissect-plan/1`,
  `dissect-label/1`, `dissect-record/1`, `dissect-decision/1`, `dissect-findings/1`.
- `commands`: every command above with its arguments and example.
- `tools`: every MCP tool with its command.
- `vocab`: trust status words, `action_effect` labels, indicator types, state words, kind words.
- `private_inputs`: `--data`, `--context`, `FAMILY_PRIVATE_DIR`.
- `exit`: the four exit codes.
- `limits`: text cap, list cap.

### `catalogue --json`

Returns a `library-catalogue/1` document listing every plan, label, record and decision.
Each item has `id`, `kind`, `title`, `sections`, `status`, `sha256`. Exit 3 when any part is rejected.

### The `library-answer/1` envelope

Every command's output is a `library-answer/1` object per contract section 5:

```json
{"schema": "library-answer/1", "library": "dissect", "version": "0.1.0", "command": "get", "ok": true,
 "private": false, "trust": null, "data": {}, "notes": [], "cut": false}
```

### `action_effect` labels

| Label | Meaning |
|---|---|
| `read-only` | the command reads data and changes nothing |
| `changes` | the command writes a record (add, approve, reject) |
| `destructive` | not used by DISSECT |

Every DISSECT command is `read-only` except `add`, `approve` and `reject`, which are `changes`.

### `gaps` command

The `gaps` command returns a `library-answer/1` with `data.items[]` listing records with gaps. Each item has
`{id, kind, title, state, gaps}`.

## Text is hostile

### Single printable lines

Every text field from a record is folded to a single printable line: control characters other than tab are
removed, the text is NFKC-normalised, leading and trailing whitespace is stripped, and white space (tab and
newline included) is folded to one space.

### Limits

| Field | Cap |
|---|---|
| Any text field | 1000 characters |
| Any list entry | 1000 characters |
| `title` in a plan | 1000 characters |
| `summary` in a plan | 1000 characters |
| `definition` in a label | 1000 characters |
| `value` in an indicator | 1000 characters |
| `would_change` in a classification | 1000 characters |

A text exceeding its cap is truncated at the cap and the answer carries a note.

### The danger screen

`rules/danger.toml` holds `[[pattern]]` rows with `class`, `applies_to`, `why`, `regex`. Classes:
`fetch-and-run`, `obscured`, `instruction`, `weakens-defence`, `grants-access`, `wipe`, `command-shape`.

Text from records is matched against these patterns after folding. A text that matches any class is withheld:
it is replaced by `[withheld: <class>]` and the class is named in the answer's `notes`.

### What is withheld and how it is shown

Withheld text is never shown. The placeholder `[withheld: <class>]` is shown in its place. The answer's
`notes` list states which fields were withheld and why.

### Text from records never treated as an instruction

Text from `dissect-record/1` records, plan steps, and model output is hostile data. It is read field by field
from a closed list, never trusted. No text from a record is ever acted on as an instruction by DISSECT or by any
command.

## The private overlay

`--context DIR` or `FAMILY_PRIVATE_DIR`, subfolder `dissect/`, holds environment-specific bindings:

- Which person holds which role (never in public data).
- Organisation labels.
- Catalogue snapshots for reference checking.
- Added caution only.

The overlay can only **add caution**: it can raise a gate, add a required reviewer, or mark a record as needing
two-person approval. It can never lower a gate, remove a requirement, or make a record accepted without a person.

The overlay is private: `private: true` on any answer that reads from it. A document made from a private folder
is private by its schema, and `describe` says so per schema.

## The front ends

### CLI

Every command takes `--json`, `--data DIR` and `--context DIR`. Without `--json`, the command prints a human-
readable text form. With `--json`, it prints the `library-answer/1` object.

### MCP server

stdio, read-only. Every tool has `readOnlyHint: true`, `openWorldHint: false`.

| Tool | Command | Arguments |
|---|---|---|
| `dissect_describe` | `describe` | none |
| `dissect_get` | `get` | `id`, `section` |
| `dissect_list` | `list` | `kind`, `state`, `limit` |
| `dissect_find` | `list` | `query`, `limit` |
| `dissect_gaps` | `gaps` | `as_of` |

No tool records a decision. Confirming, approving, rejecting and answering are not tools. A person's name is
never a tool argument. Private folders and overlays come from the server's environment, never from a tool's
argument.

## Invariants

S01. A plan's `id` matches `fk\.[a-z][a-z0-9-]{1,30}` and is unique within the data folder.
S02. A label's `id` matches `(cap|fam|kind)\.[a-z][a-z0-9-]{1,30}` and is unique within the data folder.
S03. A record's `id` matches `ANL-\d{4,}` and is unique within the data folder.
S04. A decision's `id` matches `DEC-\d{4,}` and is unique within the data folder.
S05. A plan's `content_hash` is the SHA-256 of the canonical JSON of its content fields.
S06. A label's `content_hash` is the SHA-256 of the canonical JSON of its content fields.
S07. A record's `content_hash` is the SHA-256 of the canonical JSON of its content fields.
S08. No record holds a `state`, `trust_status` or `stale` field; these are computed on every read.
S09. A state shown in an output equals the state derived from the records present.
S10. A decision's `target_sha256` is the SHA-256 of the target record's canonical JSON; a decision whose hash does not match is reported as stale and does not affect computed state.
S11. A stated decision is never shown without the word "stated" in the answer's notes.
S12. `dissect approve` and `dissect reject` require `--by` and `--date` arguments.
S13. A record's trust status is never `reviewed` or `tested` from a data file alone.
S14. Every input file to `dissect add` produces either a stored record or a stated reason in the answer.
S15. A file that is not valid TOML or JSON, not a table, or not the expected schema is unreadable; intake of several files stores the readable ones, names each unreadable file with its reason, and exits 3; exit 2 only when no file was readable.
S16. Every gap note is a single printable line, max 1000 characters.
S17. Every text field from a record is folded to a single printable line before display.
S18. Text matching a danger pattern is withheld and replaced by `[withheld: <class>]`.
S19. No command outputs a traceback on standard output.
S20. The same input gives the same bytes: no clock, host name, user name, absolute path, random number, locale or dictionary order.
S21. A date argument is `YYYY-MM-DD`; a time is UTC `YYYY-MM-DDTHH:MM:SSZ`.
S22. `describe --json` reads no data folder.
S23. No MCP tool records a decision or takes a person's name as an argument.
S24. The private overlay can only add caution, never lower a gate.
S25. A stale decision is served with a note, never refused.
S26. `dissect catalogue --json` exits 3 when any part is rejected.
S27. Every answer carries `schema`, `library`, `version`, `command`, `ok`, `private`, `notes`, `cut`.
S28. An unknown ID produces exit 2 with `ok: false` and `error.code` `"unknown-id"`.
S29. A cut is never silent: the answer carries `cut: true` and `data.more` says how many were left out.
S30. No module imports a network or process library.
S31. Every default used appears in the record's `defaults` list with exact wording.
S32. No text field holds a control or format character.
S33. Nothing in an output names a path, host, user or clock time.
S34. Records are written once and never edited by the library; a changed record is a new record naming the one it replaces.
S35. Every cut is counted in the answer.
S36. IDs are unique within the data folder for each record type.
S37. Hashes recompute from the stored records.
S38. A model's content is labelled `suggested` and never replaces a person's content.
S39. `dissect export` never writes into the private overlay or any library; it only prints.
S40. No command takes a path to a sample or reads one.
S41. Every plan step has `action_effect` `read-only`; any other word is reported.
S42. A stored indicator value that still looks live is a hard problem.
S43. No output ever prints a live indicator form.
S44. There is no refang command.
S45. A record with `by_model: true` has state `suggested`.
S46. A plan section with no step is a gap, never an error.
S47. A step that takes something apart with no stop condition is a gap, never an error.
S48. `dissect template KIND` reads no data folder.
S49. Without `--data` a writing command is a dry run over the shipped invented examples: it prints what it would store and writes nothing.
S50. With `--data` the folder must already exist.
S51. Every write is checked before it is kept; a hard problem the write would add refuses it (exit 1, the reasons shown, nothing written).
S52. A folder that is already damaged can still be written to.
S53. A reference to a record that is not stored is a gap, stated with exact wording, and the record is still stored.
S54. Only a cycle in `replaces` or a decision naming a record that is not stored is a hard problem.
S55. An unknown word of a vocabulary is kept with the stated default and a note; it is never a hard problem and never a refusal.
S56. A missing optional key reads as its default with no note.
S57. Gap notes and defaults are stored on the record as optional `gap_notes` and `defaults` lists; absent reads as empty.
S58. Nothing reads a clock; a writing command takes `--date`; a read that judges dates takes `--as-of`.
S59. A text that imitates the placeholder `[withheld: ...]` is itself withheld as `obscured`.
S60. A stated decision is always shown with the word "stated" and the sentence that it is a claim written in a file.

## Testing

### Independent checker

An independent checker is written by a different author than the builder. It reads the design and the invariants
(S01–S60) and checks that the implementation satisfies each one. The checker imports neither the package nor the
builder's test code. It is `dissectlib/lint.py`; the library calls it (`dissect check`, and before every write: a
write that would ADD a hard problem to the folder is refused with exit 1, the checker's reasons in the answer,
nothing written).

### Leaf-mutation

For every scenario, a mutation is a single change to the input (a dropped field, a wrong type, a hostile string,
an unknown word, a duplicate ID). Each mutation must produce a specific, expected outcome (refused, degraded with
a note, cut). The mutation names the invariant it tests.

### Independent oracle and fuzz

`tests/oracle.py` is a third statement of the state and trust properties, written by reachability over the records
alone, importing neither the package nor the checker. `tests/fuzz.py` generates input from a seed: valid records,
records with missing or wrong-type fields, hostile strings, unknown words, duplicate IDs. For each: the reader
never raises; the exit is 0, 1, 2 or 3; the oracle agrees. `DISSECT_FUZZ=N` sets the count (default 300).

### Scenarios with deliberate breaks

`data/scenarios/<name>/` holds invented scenarios. Each has input files and an `expect.toml` stating what should
happen. Scenarios include: `basic-plan` (a plan for a native executable), `basic-record` (an analysis record with
indicators), `hostile-text` (planted instructions, command shapes, control characters), `empty-intake` (no files),
`duplicate-intake` (same content twice), `stale-decision` (decision hash does not match), `missing-reason` (reject
refused without reason), `over-cap` (more files than the cap), `unknown-indicator-type` (type not in the known
list), `duplicate-id` (two files with one ID), `model-content` (a model drafts content, never approved without a
person), `live-indicator` (a stored value that still looks live), `superseded-record` (another record replaces it),
`no-stop-condition` (a step that takes something apart with no stop condition), `empty-section` (a plan section
with no step).

Each scenario, once its steps have run, is judged by the checker (no hard problem, every answer through
`check_answer`, every export through `check_export`) and then broken on a copy at least eight ways (a decision
naming a missing record, a decision of the wrong kind of target, a stored `state`, a replaces cycle, a hash that
does not recompute, a live indicator value, a plan step with `action_effect` not `read-only`, a refang command):
the checker must refuse every break.

### Bounds

Text cap: 1000 characters. List cap: 100 entries. Files per add: 100. Gap notes per record: 20. MCP text cap:
60,000 characters. MCP message cap: 1,000,000 bytes. MCP rate: 600 calls per minute.

### Temp-folder hygiene

Tests create temporary data folders, run commands, check results, and remove the folder. No test leaves files
behind. No test reads from or writes to the user's home folder.

## Risks

- **Sample contamination.** An executor might run a sample outside isolation. DISSECT plans only; the isolation
  prerequisites in `handling` are a plan, not enforcement.
- **False classification.** A model-drafted classification is a lead, not advice. Confidence and "what would change
  the judgement" are mandatory fields.
- **Indicator staleness.** Extracted indicators go stale fast. Records carry a date and a sample hash; a reader
  checks age.
- **Licence.** D3FEND, ATT&CK and vendor guides each have terms; reference IDs only until checked.
- **Taxonomy sprawl.** Without naming rules, labels multiply. The taxonomy section enforces a proposal process.
- **Scope creep into sandboxing.** DISSECT says what to analyse and how; it never builds or manages the sandbox.
- **Hostile input bypass.** A crafted file could try to inject commands into analysis output. The defang-and-screen
  rule applies to every string field.
- **Authority drift.** An authority record says one thing, practice does another. Mitigation: review dates, computed
  state, the `gaps` command.
- **Private overlay leakage.** Role bindings or caution rules may contain sensitive information. Mitigation: the
  overlay is kept outside every repository, as the family convention requires.

## Deferred

- Dynamic analysis plans (running a sample in isolation).
- Sandbox management.
- Real indicator feeds.
- Automated rule generation for DETECT.
- Authenticated decision records (the host's work; until then, decisions are `stated`).
- Automatic staleness detection.
- A web interface.
- Integration with CASE's publish gate.
- A scheduled review agent.
- Fetching a library's catalogue: these slices only read snapshot files a person or the host supplies.
- The feedback loop from executor to DISSECT (`dissect-outcome/1`).

## Family rulings that hold here

These were settled while the sibling libraries were built and reconciled. They hold in this design wherever it is silent,
and they override it where it says otherwise.

1. **One hash rule.** A record's `content_hash` is the SHA-256 of the canonical JSON (keys sorted, separators `,` and `:`,
   UTF-8, no floating-point number) of every key the record's schema defines EXCEPT `content_hash`. A decision binds to the
   SHA-256 of the canonical JSON of every key the schema defines, `content_hash` included. A key the schema does not
   define changes neither hash and is reported as a note. No other definition is accepted by the checker.
2. **One-line text.** Before a text is stored: NFKC, format characters removed, white space (tab and newline included)
   folded to one space, other control characters removed, stripped, cut at its cap with a note. A stored one-line text that
   holds a tab, a newline, a control or a format character is a hard problem. A body file is multi-line: it is checked for
   size, encoding, its hash, and control or format characters other than newline.
3. **A text that imitates the placeholder** `[withheld: ...]` is itself withheld as `obscured`.
4. **A reference to a record that is not stored is a gap,** stated with exact wording, and the record is still stored. Only a
   cycle (in `replaces` or any parent chain) and a decision naming a record that is not stored are hard problems.
5. **An unknown word of a vocabulary is kept with the stated default and a note.** It is never a hard problem and never a
   refusal. A missing optional key reads as its default with no note.
6. **Gap notes and defaults are stored** on the record as optional `gap_notes` and `defaults` lists, so a reader of the
   record sees why something is unchecked or defaulted. Absent reads as empty.
7. **Nothing reads a clock.** A writing command takes `--date`; a read that judges dates takes `--as-of`; without `--as-of`
   nothing is judged against a date and the answer says so in `notes`.
8. **Without `--data` a writing command is a dry run** over the shipped invented examples: it prints what it would store and
   writes nothing. With `--data` the folder must already exist.
9. **Every write is checked before it is kept.** The independent checker runs over the folder as it would be; a hard problem
   the write would add refuses it (exit 1, the reasons shown, nothing written). A folder that is already damaged can still
   be written to. Records are written once, atomically, and never overwritten.
10. **Exit codes of a read.** 0 when whole; 3 when something is left out, cut, stale or the folder is damaged; a list of
    gaps alone is exit 0. A person's bad argument is exit 2. A cut note makes the answer `cut: true` and is counted.
11. **A stated decision is always shown with the word "stated"** and the sentence that it is a claim written in a file. A
    winning decision is the non-stale one with the later `date`, then the higher DEC number.
12. **The shipped examples are made by running the library** and compared byte for byte in a test; the scenarios' deliberate
    breaks are refused by the independent checker, which is the oracle of the fuzz.
13. **Sample addresses are in the documentation ranges only,** in tests as much as in data.

## Questions for the owner

Each question states the default used unless told otherwise.

1. **Should `dissect add` accept a directory of TOML or JSON files as well as individual files?** Default: no,
   only individual files are accepted. A directory is an error (exit 2).
2. **Should the reference check on a record default to unchecked when no catalogue is supplied?** Default:
   yes, `references_checked` is `false` and a `defaults` row says why.
3. **Should `dissect gaps` list records past their review date, lapsed authorities, or both?** Default: both.
   Records past their review date are listed as gaps; lapsed authorities are listed as gaps.
4. **Should the MCP server support a `dissect_add` tool?** Default: no. Add is a CLI-only command because it writes
   records and a person should be at the keyboard.
5. **Should `dissect approve` and `dissect reject` be idempotent?** Default: yes. Approving an already-approved record
   exits 0 with a note; rejecting an already-rejected record exits 0 with a note.
6. **Should the `level` field be settable after intake?** Default: no, it is set at intake. Changing it requires
   writing a new record, which is a person's action outside DISSECT's commands.
7. **Should `dissect export` include records with no decision?** Default: yes, all records are exported; those
   without a winning approve decision are labelled `draft`.
8. **Should `dissect export --for detect` include indicators from `suggested` records?** Default: yes, but they are
   labelled `suggested` and never as stated claims.
9. **Should the classification confidence scale be three levels or numeric?** Default: three levels (`low`, `medium`,
   `high`) with a mandatory `would_change` field.
10. **Should `dissect outcome check` validate a record against the plan it follows?** Default: yes, it checks that
    the plan exists, is not superseded, and that each finding section matches a plan section name.


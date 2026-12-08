# DISSECT: notes from the build

## Design points settled while building

The 25 points the builder settled while building and the 25 the checker settled while checking are folded into ONE table in
`docs/design.md` ("Points settled while building and checking"), each with the reading that holds in the library and the checker
both. The rulings that settled the disagreements are in `docs/decisions.md` ("Rulings of the reconciliation").

# DISSECT: notes on the checker

These notes describe `dissectlib/lint.py`, the independent checker, written from `docs/decisions.md`, `docs/design.md` (its
section "Family rulings that hold here" first) and the outline alone. It shares no code with the library.

A problem is a break of something the decisions, the design or a family ruling plainly say. A note is an open point, an unknown
word of a vocabulary (read as the cautious default), a stale reference or an odd thing nothing forbids. A gap is stated, never
an error: it is the content of `derive_gaps`, it is neither a problem nor a note of `check_folder`, and it never changes an exit
code (family ruling 10).

## Checker: invariants and how each is checked

Four ways: **records** (`check_folder` over the stored files), **answer** (`check_answer` over a `library-answer/1`),
**findings** (`check_findings` over a `dissect-findings/1`), **not checkable by a checker** (a property of how the library
behaves, of its code or of a command line; the checker sees only stored files and printed documents). A property that no stored
file or printed document can show is proved elsewhere, as written in the last column.

| S | Over | How, or why not |
|---|---|---|
| S01 | records | plan id shape `fk.<slug>`; the id equals the file name; no two files hold one `(id, version)` |
| S02 | records | label id shape `(cap\|fam\|kind).<slug>`; same file-name and uniqueness rules |
| S03 | records | `ANL-\d{4,}`, equals the file name, unique |
| S04 | records | `DEC-\d{4,}`, equals the file name, unique |
| S05 | records | a plan's `content_hash` recomputed over the schema's keys present, `content_hash` excluded (family ruling 1) |
| S06 | records | the same for a label |
| S07 | records | the same for a record |
| S08 | records | `state`, `trust_status`, `stale`, `suggested`, `gaps` as a key at any depth of any stored file |
| S09 | answer, findings | every table that shows a state beside an `id` or `record_id` equals `derive_states` |
| S10 | records, answer | a decision's `target_sha256` is compared with the hash of the whole stored target; a mismatch is the note "stale: ..."; an answer showing one needs a stale note (S25) |
| S11 | answer | a shown stated decision or state needs the word "stated" in `notes`; `approved`, `rejected`, `accepted` as a state are refused |
| S12 | records | a decision must hold a non-blank `by`, a valid `date`, and a `reason` when it rejects; that the COMMAND refuses a missing `--by` is not checkable (library test) |
| S13 | answer, records | a trust word other than skeleton, drafted, reviewed, tested, or `reviewed`/`tested` at all, is refused in an answer; a stored `trust_status` is S08 |
| S14 | not checkable | what intake did with each input file leaves no stored trace for the files it turned away; the library's scenario tests prove it |
| S15 | records (part) | a stored file that is not JSON, not an object or of another schema is a hard FILE or SCHEMA problem; the intake exit codes are a command property, not checkable |
| S16 | records, answer | a one-line gap note or default row: no control character (S32); over 1000 characters is a note (S17); more than 20 gap notes is a note |
| S17 | records, answer | text not NFKC-folded to one line is a note; over the cap is a note |
| S18 | records, answer | a placeholder `[withheld: <class>]` must name one of the seven classes; in an answer the notes must say a field was withheld |
| S19 | answer | "Traceback (most recent call last)" in any string |
| S20 | answer | no clock time, host, user, absolute path of the machine; byte-for-byte determinism over repeated runs is not checkable from one document (library test) |
| S21 | records, answer, findings | `created` and decision `date` are `YYYY-MM-DD` and real dates; `--as-of` too; no clock time in an answer |
| S22 | not checkable | that `describe` reads no folder is behaviour (library test) |
| S23 | not checkable | the list of MCP tools and their arguments belongs to the MCP server (library test); the checker only refuses a listed `refang` command (S44) |
| S24 | not checkable | the private overlay is not part of a data folder |
| S25 | answer | a shown decision whose hash does not match its target needs a note containing "stale" |
| S26 | not checkable | an exit code of `catalogue` |
| S27 | answer, findings | the eight envelope keys with their types; ok true has `data` and no `error`; the findings document's own keys and lists |
| S28 | answer | ok false holds `error.code` and `error.message`; the code is one of the contract's; that an unknown ID gives exit 2 is not checkable |
| S29 | answer | `cut: true` needs `data.more` a positive integer |
| S30 | not checkable by this checker | a code scan in the library's own tests; `tests/test_lint_independent.py` proves it for `lint.py` itself |
| S31 | records | a missing `by_model` needs the defaults row "by_model: false (default)" (a note); a defaults or gap-note row in a wording the design does not give is a note |
| S32 | records, answer | tab, line feed, control or format character in a stored string is hard; in an answer only `data.text` may hold line feeds |
| S33 | answer, findings | the data folder's path, its parent, the working folder, the home folder, the host name, the user name, a clock time. A path of an indicator (`C:\Users\...`) is data, not the machine's, and is not flagged |
| S34 | records (part) | a changed record is a new record: a duplicate id or `(id, version)` is hard; that the library never edits a file cannot be seen from a folder |
| S35 | records, answer | a cut is counted: `cut` false with a note starting "cut:" or with `data.more` over 0 is refused; a stored list beyond its cap is a note |
| S36 | records | ids unique per kind (see S01 to S04); `<id>@<version>` unique |
| S37 | records | every hash recomputes; a float anywhere in a stored record is hard (no floating-point number) |
| S38 | records, findings | a model's record has the derived state `suggested`; in a findings document every indicator, technique and label comes from a stored record, and a model's record is labelled `suggested` |
| S39 | findings | the findings document is a print; that nothing is written into another library is not checkable. For `--for detect` (the document's `library`, or `target=`) nothing is shaped like a rule |
| S40 | records, findings | a sample is `sha256`, `size`, `file_kind` and nothing else; any key naming content or a place (`path`, `bytes`, `content`, `base64`, `url`, `location`, `payload` ...) anywhere is hard; that no command takes a sample path is a code scan in the library's tests |
| S41 | records | a plan step with an `action_effect` other than `read-only` is no problem (owner ruling 2026-12-08: kept, gated, listed as a gap); a missing or unknown word reads as `destructive`; an `action_effect` that is not text is a schema problem. A step text shaped like a command line is a note |
| S61 | records | a stored `gate` or `gated` on a plan step is hard: the gate is computed on a read, never stored |
| S62 | answer, findings | a shown step that is not `read-only` (a table with `text` and `action_effect`, or an `action_effect:` line of a text) is beside its gate word (`approve` for `changes`, `two-person` otherwise) and the fixed sentence, else hard |
| S42 | records | every indicator value not live for its type (design 4.3); every other string (finding statements, `found_in`, plan text, labels, authors) free of a live scheme and a bare at-sign |
| S43 | answer, findings | every string free of a live scheme and a bare at-sign; every table with `type` and `value` free of a value live for its type |
| S44 | answer (part) | a listed command named `refang` is refused; that no such code exists is a code scan in the library's tests |
| S45 | records | `derive_states`: `suggested` for `by_model` true (design point 7) |
| S46 | gaps | "plan section <name> has no step" |
| S47 | gaps | "step in section <name> has no stop condition" |
| S48 | not checkable | `template` reading no folder is behaviour |
| S49 | not checkable | the dry run without `--data` is behaviour |
| S50 | not checkable | the folder-must-exist rule is behaviour (the checker exits 2 on a missing folder) |
| S51 | not checkable | that a write is checked before it is kept is the library's calling of `check_folder` (library test); the checker's part is to be callable on a folder as it would be |
| S52 | not checkable | writing to a damaged folder is behaviour |
| S53 | gaps | a reference to a record not stored is the gap "<what> names missing <kind> <ID>" and a note; never a problem |
| S54 | records | only a `replaces` cycle (a record that replaces itself too) and a decision naming nothing stored are hard |
| S55 | records | an unknown word (indicator type, confidence, finding section, decision word, plan_ref shape) is a note, never a problem |
| S56 | records | a missing optional key reads as its default with no note |
| S57 | records | `gap_notes` and `defaults` are lists of one-line texts of the design's wording (a note otherwise); absent reads as empty |
| S58 | records (part) | the checker reads no clock (a syntax-tree test); `--as-of` makes "created/dated after --as-of" a note; a `review-due` or `lapsed` flag shown without `--as-of` is refused |
| S59 | records, answer | text that imitates the placeholder without being exactly `[withheld: <class>]` is a note in a record; a placeholder with an unknown class is hard in an answer |
| S60 | answer | a shown stated decision needs "stated" in the notes and the sentence "claim written in a file" somewhere in the document |

Also checked, not numbered in the design: the one hash rule (family ruling 1), the plan's seven sections and steps, the sample
and embedded shapes, the indicator vocabulary, technique ID shapes (a gap), labels used but not stored (a gap), decision to
one stored record or plan/label version, the reference-check rows against a supplied snapshot, and cycles.

## Checker: design points

Folded into the one table in `docs/design.md` ("Points settled while building and checking").

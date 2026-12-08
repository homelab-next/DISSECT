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
| S41 | records | every plan step has `action_effect` `read-only` (absent reads as read-only); any other word is hard. A step text shaped like a command line is a note |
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

Each is a place the design is silent or says two things. Hard only when the decisions, the design or a family ruling plainly
say so; everything else is a note or a gap.

1. **Versions.** The decisions write `<id>@<version>`; design 1.8 names the files `plans/fk.<slug>.json`. Reading: a plan or
   label file may be `<id>@<n>.json`; a bare name is version 1; an optional integer `version` key may say the same, and a
   disagreement is hard. Two files for one `(id, version)` are hard. `version` is not a schema key: it is in neither hash and
   no note is made of it. Records and decisions have no version.
2. **Supersession.** A version is superseded when a higher version of the id is stored or another stored record of the same
   kind names it in `replaces` (`id@n` exactly; a bare id means the lower versions when the replacer is a version of the same
   id, otherwise every version). The highest version is live.
3. **`file_kind`.** Design 1.3 says a plan ID; the decisions and the taxonomy say a file-kind ID and have `kind.<slug>` labels.
   Both shapes are accepted; any other shape is hard. One not stored is a gap.
4. **Required keys.** Design 2.4 says a missing field is a gap and the file is kept. So only `schema`, `id`, `content_hash`
   missing are hard; a missing `created` is a note; the gaps of design 6 are read from absent or blank values (an absent
   section reads as no step). A WRONG TYPE of a defined key is hard (the design's tables give the types).
5. **Hash text.** Design 1.1.1 lists content fields per kind, ruling 1 says every defined key but `content_hash`; ruling 1 wins,
   over the keys present. `reference_checks` is a defined optional key and is hashed. A decision has no `content_hash` in
   its table (1.1.1's wording is circular): if one is present it is only checked for shape. A decision binds to the hash over
   every defined key, `content_hash` included; a hand-added key changes nothing and is a note.
6. **Decision targets.** `target` is a record ID, `id@n` of a plan or label, or a bare plan or label ID (read as the highest
   stored version, with a note). A record ID with a version, a decision ID or any other shape names nothing: hard.
7. **`suggested`.** S45 says a `by_model` record "has state suggested"; the decisions say superseded and the four words come
   first. Reading: superseded wins, then `suggested` for any `by_model` record whatever a decision says (a person who agrees
   writes their own record that replaces it), then the winning decision, then draft. A plan or label is never suggested.
8. **Winning decision.** Non-stale only (hash matches the target's whole hash), later `date` first, then higher DEC number;
   an invalid date sorts first. A decision with a word other than approve or reject counts for nothing (note).
9. **Gaps are not notes.** The decisions say gaps are "stated, never errors" and ruling 10 says a list of gaps alone is exit 0;
   so `check_folder` does not return them and `--json` carries them as `gaps`. Stored `gap_notes` are checked only for wording.
10. **"Takes something apart".** The design gives no list. Reading: every step of `deconstruct`, and any step of another section
    whose text holds unpack, unzip, decompress, uncompress, peel, expand or unwrap. A false positive is only a gap.
11. **`action_effect`.** Design 1.1 says another word is "reported as a gap note"; the decisions and the build brief say a
    hard problem. Hard. Absent reads as `read-only` (ruling 5). Case counts: `Read-Only` is another word.
12. **Command lines in steps.** "No tool names, no command lines" cannot be decided from words alone: a text with a flag, a
    backtick, a pipe, a shell prompt or an `.exe` name is a note only.
13. **`found_in` / "where found".** Design 1.3.1 says `found_in`; the brief says "where found". `found_in` is read.
14. **Defanging look-alikes** (design 4.3 is silent). Only ASCII `[.]` and `[@]` are defanged forms. A value is judged as
    stored and as its NFKC reading with format and control characters removed, and is live if either is; so a full-width dot
    or at-sign, a one-dot leader, or a zero-width character inside a scheme cannot hide a live form, while a full-width
    bracket pair around a dot leaves a bare dot. A look-alike of a LETTER (Cyrillic in a scheme) is not a scheme: nothing can
    fetch it. A non-text value is never called safe.
15. **Unknown indicator type.** The design says an unknown type is read by the lax row. A case or space variant of a known
    word (`Domain`) is a note and is judged by BOTH its stored word's row and the known word's row (the cautious reading).
16. **Placeholder.** A text that is exactly `[withheld: <class>]` with one of the seven classes is a placeholder, not a mismatch,
    even as an indicator value of a type that would otherwise refuse it. An unknown class is an imitation (ruling 3): a note in
    a record, hard in an answer.
17. **`@` in a plan version.** A plan or label version is shown as `<id>@<version>`, which holds an at-sign that is the design's
    own separator. In stored records the fields that hold an ID (`plan_ref`, `replaces`, `target`, `references`, `id`) are
    exempt from the at-sign test (not from the scheme test); in an answer or a findings document a token that is exactly a
    plan/label ID plus `@<positive integer>` is exempt. `scan_text` itself stays strict.
18. **Findings `label` twice.** Design 1.5 gives `labels` entries `{label, record_id, state, label}`: one key twice. In an
    entry the `label` value that is a taxonomy ID is the label; a `label` value that is a word (stated, draft, suggested) or a
    `marking` key is the marking. A marking containing "stated" is a stated claim and is allowed only for accepted-stated;
    others are draft or suggested; a model's record is suggested.
19. **`generated` and `as_of`.** Both are the `--as-of` date, or null when none is given; with `as_of=` given to the checker
    both must equal it.
20. **Where references live.** Design 2.6 speaks of "a record with a reference of the form `<token>:<id>`" and gives records
    no such field. The optional `reference_checks` rows are checked wherever they stand (plan, label, record); only a plan's
    `references` and a label's `techniques` are offered as the references they should name (a note is made for nothing else).
21. **Caps.** Design 2.5 cuts at intake and counts; a stored text over 1000 characters, or a list over its cap, is a note,
    not a problem (ruling 2 makes only control and format characters hard).
22. **Paths in answers.** S33 would flag every indicator of type `path`. Only the data folder, its parent, the working folder,
    the home folder, the host and the user name are the machine's; those are flagged.
23. **Reject without a reason** is hard (design 1.4: required for reject); an approve that holds a reason is a note.
24. **Time.** The checker reads no clock; a date after `--as-of` is a note, and nothing is judged without `--as-of`.
25. **Size.** Intake's cap is 100,000 bytes; a stored file is read up to 1 MB and a larger one is a hard FILE problem.

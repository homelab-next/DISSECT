# DISSECT: notes from the build

## Design points settled while building

Where the design was silent, contradicted itself or could not be built as written, the cautious reading was built, and each such
point is listed here. The family rulings at the end of `docs/design.md` were applied wherever they speak; the rulings of the
reconciliation of the sibling libraries LOADOUT and DETECT were applied wherever the same question arises (one `reference_checks`
row shape, computed keys never stored, only `data.text` holds line feeds, a withheld text is a placeholder, a float is never stored,
a stored record over 1 MiB is unreadable, every write goes through the checker's hook).

1. **`accept`, not `approve`.** The task and the decisions say `accept` and `accepted-stated`; the design's `approve` and `approved`
   words are not used. The decision word stored is `accept` or `reject`.
2. **Versioned plans and labels.** Plans and labels are written once as `<id>@<version>` (integer, 1 to 999999, default 1; the
   defaults row `version: 1 (default)`), as in LOADOUT; the design's `fk.<slug>.json` has no version. Files are
   `plans/fk.x@1.json`, `labels/cap.x@1.json`, `records/ANL-0001.json`, `decisions/DEC-0001.json`. `get fk.x` is the highest version,
   `get fk.x@1` that one. A higher version supersedes lower ones; a record is never changed, a change is a new record.
3. **The hash rule** is family ruling 1: `content_hash` is over every key the schema defines except itself (`defaults`, `gap_notes`,
   `created`, `reference_checks`, `references`, `replaces` and `review_date` included), which overrides design 1.1.1's shorter lists.
   A decision binds to the SHA-256 of the whole stored record over the keys its schema defines. A key the schema does not define
   changes neither hash and is a note (exit 3).
4. **One winning decision** (ruling 11), not design "some approves / every rejects": the non-stale decision with the later `date`,
   then the higher DEC number gives the state. A decision on a superseded record has the standing `superseded`, one naming a record
   that is not stored `orphan`, a word or date that is not understood `unrecognised`. A later-dated decision that is written but
   outweighed is said so in the answer.
5. **`add FILE...` takes no KIND** (the task's form; the design wrote `add plan|label|record FILE`). The kind is read from the file's
   `schema`, else its ID prefix, else its keys. A `schema` that is not one of the three, a decision file included, is unreadable
   (decisions are written by `accept` and `reject`).
6. **IDs.** Records are numbered ANL-0001 upward in the order of the sorted file base names (ties by command-line order): highest
   number plus one, a gap is kept and never reused; the `id` a record file states is ignored. A plan or label whose `id` is not of the
   form is given one made from what the file says, else `unnamed-` and 12 hex digits of a hash of the file (note `id not of the form
   ... read as X`). The same `<id>@<version>` again is not stored.
7. **Exits of `add`.** Some files readable and some not, a cut, or a file refused as a duplicate or a cycle: exit 3, each named.
   None readable (or none given): exit 2. Readable files all refused: exit 1. A gap note is content, not incompleteness (exit 0).
8. **Unreadable** is: not a regular file, a link, over 100,000 bytes, not UTF-8, a NUL or other control character, not TOML or JSON, not
   a table, a schema that is not ours. The reason is a fixed wording and no byte of the file is ever shown. A stored file over 1 MiB,
   not JSON, of the wrong schema or whose name does not match its ID is left out with a note (exit 3).
9. **Dry run.** Without `--data`, `add`, `accept` and `reject` read the shipped examples and write nothing (`written: false`); with
   `--data` the folder must exist (exit 2).
10. **Steps.** A step may carry `takes_apart` (true or false); absent, a step in `deconstruct` or `extract` takes something apart. A
    step that does and has no stop condition is the gap `step in section <name> has no stop condition`, said once for a section.
    A step whose `action_effect` is anything but `read-only` is kept as written, shown as not allowed, with the new wording `step <n>
    in section <name> has an action_effect that is not read-only: read as not allowed`.
11. **The defanging rule** (design 4.3, exactly, with these readings). The scheme is rewritten wherever `://` follows it, for the
    network types too, not only at the start (so no output can hold one). Text is read as one line (NFKC first) before the rule, so
    a full-width `@` or `.` is rewritten. A type word is lower-cased; an unknown type is kept as written and takes the text rule. A
    file-hash is hexadecimal digits (either case) of length 32, 40 or 64. `indicator <N> was defanged at intake` is also said when
    the `found_in` changed; a finding that changed gets the new wording `finding <N> was defanged at intake`. Every stored free
    text, not only findings and where-found, has schemes and at-signs rewritten (a person's name with an at-sign included).
12. **The at-sign of `<id>@<version>`.** The output guard and the tests' scan leave `fk.x@1`, `cap.x@1`, `fam.x@1` and `kind.x@1`
    alone (a digit string follows, never a dotted name): the library's own notation is not a live form. An item ID of another
    library that holds `@` is printed with `[@]`.
13. **The danger screen** is a Python module (`dissectlib/danger.py`), not `rules/danger.toml`, as in the siblings. Stored text is not
    screened; every text is screened when shown. IDs, dates, technique tags and 32, 40 and 64 digit hex are never withheld, and a hex
    digest indicator is not screened. Other indicator values are, so a registry key that starts with a hive name is shown as
    `[withheld: command-shape]`; the shipped example key has no hive prefix.
14. **`by_model`** that is not true or false is read as true with a gap (the cautious reading); absent is false with the defaults row.
    `suggested` is a flag beside the state and a label, never a state.
15. **Export.** A rejected-stated or superseded record is left out and counted in a note (the design's Q7 says export all; a
    rejected record's indicators must not reach DETECT as leads). An accepted record a model drafted is labelled `stated` and keeps
    `by_model: true`. The design's `labels` rows `{label, record_id, state, label}` use `label` twice: the taxonomy label is
    `label_id`. The document has `use` (`leads for rule requests, never rules` for detect) and `generated` equal to `--as-of`.
16. **References.** `references` (any of `<token>:<id>` pointers and tags) and `review_date` are keys of every kind; the checks are
    the one row `{reference, checked, catalogue, item_sha256, reason}`; an entry of the form `<token>:<anything>` has a row, a tag
    (a technique or a taxonomy ID) has none. The gap is prefixed by the reference (`detect:X names no item of the detect catalogue`).
    A `plan_ref` without a version is the highest stored version (defaults row), else read as not stated.
17. **Sample, embedded items, findings.** A `sha256`, `size` or `file_kind` that is not valid is stored as null with a gap
    (`sample sha256 is not a SHA-256, read as not stated`, and likewise for size and file_kind); an embedded item likewise. A finding
    section that is not one of the seven is kept as `other` with a gap. A float, a date or time in TOML, a bool as a size: a float is
    nothing (note), a TOML date is its text.
18. **Gaps that depend on the folder** (`record follows no stored plan`, `record follows superseded plan version`,
    `label <id> used but not stored`, `file_kind of <ANL> names missing plan <id>`, `replaces of <key> names missing <kind> <id>`) are
    derived on every read and never stored; the others are stored on the record as `gap_notes` (at most 20; the rest is a counted cut).
19. **`replaces`** is `<id>@<version>` (that one) or `<id>` (every stored version of it except itself and later ones of its own ID);
    a record names a record by its `ANL` ID. A cycle is refused at `add` (exit 1 or 3); a hand-made cycle reads both as superseded
    with a note. Only `review-due` is a flag here (no authority records, so no `lapsed`).
20. **The overlay** (design: brief): `roles.toml` with `[roles]` and `[accept] by`, `plans/` and `labels/` (private, always drafts) and
    `catalogues/`. See `docs/context.md`.
21. **Not built, on purpose.** `dissect check` and the checker's deliberate breaks wait for the independent checker (the hook returns
    `[]`); `dissect outcome check` and `dissect-outcome/1` are deferred by the design; there is no `hash` command. The scenarios
    live in `tests/` and not in the package, because the package may open no file outside `safefile.py`.
22. **Listing.** `list --kind` is the kind of thing (`plan`, `label`, `record`, `decision`); `--state` takes a state or a trust word;
    `--query` needs every word to be part of the ID, kind, title or any shown line. A file in the data folder whose name is not the
    library's own is named in a note and never read.
23. **MCP.** `dissect_export` takes `audience` (the word `for` is a keyword, and `target` is a banned name); no tool takes `data`,
    `context`, a path, a name or a reason.
24. **Exit 3 for a stale reference** and for a snapshot that cannot be read; staleness is never assumed fresh.
25. **A stored file edited by hand.** The hashes are made of the stored form. After that every value of a wrong type is read as empty (a
    text where a list was, a number where a table was) with the note `<key>: holds a value of a wrong type, read as empty`
    (exit 3); a file nested more than 30 levels deep or holding a number that cannot be hashed is left out as damaged. A key the schema does
    not define is a note and is ignored. A TOML file may begin with a table header: a file that starts with `{` or `[` is tried as JSON
    and then as TOML.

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

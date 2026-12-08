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

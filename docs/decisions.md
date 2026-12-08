# DISSECT: decisions

Date: 2026-12-08. These override the outline where they differ. The design (docs/design.md) is built on them.

- Package `dissectlib`, command `dissect`, token `dissect`. Python standard library only. Apache-2.0. A DEFENSIVE file-analysis library that holds
  analysis plans, a taxonomy and analysis records. The library NEVER runs, opens, reads, unpacks, downloads, uploads or stores a sample: NO command
  takes a path to a sample and no code reads one; a sample exists in the records only as its SHA-256, its size in bytes and a file-kind ID. An
  executor (a person or the host, in an isolated analysis place that the library neither sets up nor checks) does the work and fills in a record.
- These slices are STATIC analysis only. Observing a sample by running it is deferred entirely: no plan section, record field or command for it.
- Records. Versioned content, written once as `<id>@<version>` (integer version; highest live): `dissect-plan/1` (ID `fk.<slug>`, one per FILE
  KIND): sections `identify`, `deconstruct`, `inspect`, `study`, `extract`, `classify`, `handling`; each an ordered list of steps in words; every step
  has an `action_effect` (`read-only`, `changes` or `destructive`; a step that is not read-only is kept and gated, see the owner ruling of 2026-12-08), a stop condition where it takes something
  apart (a depth or count limit in words), and what to record; NO tool names, NO command lines. `dissect-label/1` (IDs `cap.<slug>` a capability,
  `fam.<slug>` a family, `kind.<slug>` a file kind): definition, naming rule, related ATT&CK technique IDs (tags only), how a new label is proposed.
  Written once, numbered: `dissect-record/1` (ID `ANL-NNNN`): `sample` (`sha256`, `size`, `file_kind`), the plan `<id>@<version>` followed, findings
  per section (statements in one-line text), `indicators` (each: `type` from a stated vocabulary: domain, url, address, email, file-hash, file-name,
  path, registry-key, mutex, text; `value` in DEFANGED form; where it was found; `confidence` low/medium/high), `embedded` (files found inside, by
  hash and size only), `classification` (labels, ATT&CK technique IDs, `confidence`, and `would_change`: what evidence would change the judgement),
  `by`, `date`, `by_model` (true makes the record `suggested`). `dissect-decision/1` (`DEC-NNNN`): a person accepts or rejects ONE analysis record or
  ONE plan or label version, bound to its hash.
- Indicators are stored DEFANGED and only defanged. The design states the exact rule (`http` written `hxxp`, every `.` in a host or address written
  `[.]`, `@` written `[@]`); intake applies it deterministically and notes that it did; a stored value that still looks live is a hard problem for
  the checker; no output ever prints a live form and there is NO refang command. Every text taken from a sample is hostile data: one printable line,
  limits, the danger screen, never followed, never executed, never used to build a file name or a path.
- Derived on every read, never stored: state `draft`, `accepted-stated`, `rejected-stated`, `superseded`; `suggested` for a model's record. A plan
  is trust status skeleton or drafted only in these slices.
- Gaps are stated, never errors: a record that follows no stored plan or a superseded plan version; a plan section with no step; a step that takes
  something apart with no stop condition; a classification with no `would_change`; a label used that is not stored; a technique ID of unknown shape;
  an indicator with no confidence (read as low, stated).
- Outputs for the neighbours, printed and never written into another library: `dissect export --for detect|hunt|clear|publish [--as-of D]` prints
  `dissect-findings/1`: indicators (defanged), techniques and labels per analysis record; only `accepted-stated` records are marked as stated claims,
  others are labelled `draft` or `suggested`. For DETECT they are leads for rule requests, never rules.
- Intake: `dissect template plan|label|record` prints a TOML form; `dissect add FILE...` reads TOML or JSON RECORDS as hostile input (a record file,
  never a sample; a file over the size cap, or one that is not text, is unreadable); only an unreadable file is turned away.
- Shipped content is invented: plans for five generic file kinds (a native executable, a script, an office document, a portable document, an
  archive), a small taxonomy, and analysis records whose hashes are of invented text, with indicators in reserved example domains and documentation
  address ranges only. No real samples, families, or live indicators.
- The private overlay (the family's one private repository; only its `dissect/` subfolder): organisation labels, who may accept, snapshots: added
  caution only. Real records live in the owner's data folder.

## Ruling made while reviewing the design draft

- The defanging rule is by indicator type (design 4.3), so a checker can apply it without guessing which part of a value is a host:
  network types have every dot and every at-sign rewritten; other types have schemes and at-signs rewritten and keep their dots; a
  file hash is hexadecimal digits only. A live value is rewritten at intake, never rejected.

## Rulings of the reconciliation

Made by the planner when the library (stages A and B) and the independent checker (`dissectlib/lint.py` with its tests, written from
the design alone by another author) were merged. Built and tested one by one in `tests/test_rulings.py` (class `Reconciliation`).

1. **The checker keeps its own file reading.** Independence matters more than one helper. The never-touches scan has exactly TWO named
   exemptions, `dissectlib/safefile.py` and `dissectlib/lint.py`, and fails for any third. For `lint.py` it asserts instead: every
   open is read-only text mode with a size cap; is reached only from the entry functions (`check_folder`, `derive_states`,
   `derive_gaps`, `check_answer`, `check_findings`, `main`, all of which take the `--data` folder or the `--catalogue` files named on the
   command line); follows no link out of the folder (a link or a non-regular file is a hard problem and is not read); and no write,
   delete, rename, process, network or archive call exists in it.
2. **The word test.** Neither side holds a function, argument, command or tool name that turns a defanged value live. The scan reads
   the NAMES of the whole package (and the names of every command, argument and tool at run time) and every replace of `[.]` by `.`,
   `[@]` by `@` or `hxxx` by `htt`; a plain sentence of documentation that says there is no such thing is allowed. Strict for names and code.
3. **One temporary-folder helper and one code-reading guard** for the whole suite: `tests/support.py: tmp` and `tests/test_tmp_hygiene.py`.
   No test module (the family's contract test and the checker's data included) makes or removes a folder itself.
4. **Hashes follow family ruling 1 over the keys the schema defines.** The builder's extra keys (`version`, `references`, `review_date`,
   `reference_checks`) are kept and are now in the design's field tables; the checker was wrong to leave them out of its hash.
5. **`gaps` exits 0 and a gap is not a note** (the checker's reading stands); the stored `gap_notes` and `defaults` wordings are ONE list
   in the design (2.4.1), used by the library and the checker. Where the two said the same thing differently the wording was fixed
   in one place: `<field> of <holder> names missing <kind> <ID>`; a sentence holds no at-sign, so a version is `fk.x version 2`.
6. **`by_model` gives `suggested`, whatever a decision says.** A person takes a model's record by writing a NEW record (`replaces`) with
   `by_model: false`. Only `superseded` outranks `suggested`. `suggested` is a state, not a flag (the library was wrong).
7. **The `@` of `<id>@<version>`** is exempt from the at-sign rule ONLY in ID-shaped fields and ID columns of outputs, by exact ID
   shape. Everywhere else a bare `@` is live (a note, a text form, an MCP text, a gap sentence, a catalogue title).
8. **Look-alikes.** Only ASCII `[.]` and `[@]` count as defanged. A value is judged as stored AND as its NFKC reading with format
   characters removed, on both sides. (The library was wrong: its rule did not read the value that way first. Found by the two-judges test.)
9. **Export leaves rejected and superseded records out and counts them.**

Further disagreements found by judging, and who was wrong (all built, each with a test):

- The decision word: `accept` (decisions.md says a person accepts); the checker and the design's `approve` were wrong.
- `action_effect` other than `read-only` was a hard problem and the write was refused; REPLACED by the owner ruling of 2026-12-08 below.
- Which step takes something apart: the `takes_apart` flag, else the sections `deconstruct` and `extract`; the checker's word list was wrong.
- A sample or embedded field not stated is null (a gap); the checker called it hard: wrong. A value present with another shape stays hard.
- `reference_checks[].catalogue` is null or `{library, version, content_sha256}` (the sibling libraries' row): the checker was wrong.
- A `labels` entry of an export names the taxonomy label `label_id`: the design's repeated `label` key cannot be written; the checker adapted.
- An export names what was withheld in a note, and a text of the answer withheld by the danger screen stands for what was stored: the
  library was wrong not to say it.
- `gaps` lists every stored item with a gap, a superseded one too, a plan's `references` and a label-shaped `file_kind` that name
  nothing stored, a label used but not stored whatever its shape, and (with `--as-of`) a `review_date` already passed: the library was
  wrong on the first three, the checker on the last.
- A stored list of gap notes is at most 20; a gap the cut left out is still derived on a read.
- Over a damaged folder (a file edited by hand) the two sides read a damaged file differently, so the tests compare only the envelope,
  no live form, no traceback and no machine path there.

## Owner ruling 2026-12-08: steps that are not read-only are kept and gated

This REPLACES the earlier rule that a plan step whose `action_effect` is not `read-only` is a hard problem and the write is refused. The owner
will later run samples in a contained sandbox, where the honest label of a step is `changes`; refusing such plans would only push people to
mislabel steps.

1. A step may carry any `action_effect` of the family vocabulary: `read-only`, `changes`, `destructive`. An unknown word is kept and read as
   `destructive` with a note; a missing one is read as `destructive` with a gap note (unknown is cautious).
2. Nothing is refused for it: the plan is stored.
3. Every step that is not `read-only` is DERIVED on read (never stored) as `gated`: the gate word is `approve` for `changes` and `two-person`
   for `destructive`, with the fixed sentence "not a static step: needs a person's approval and an isolated analysis place that a person has
   confirmed; this library neither sets up nor checks that place". `get` of a plan, the MCP tools and every export show the gate and the
   sentence beside the step; a plan that holds any gated step carries the note "holds <N> step(s) that are not read-only".
4. `gaps` lists each gated step: "<plan> version <N> section <name> step <n>: not read-only (<word>), gate <gate>". The ruling wrote the plan as
   `<plan>@<version>`; a gap is a sentence and a sentence holds no at-sign (ruling 7 of the reconciliation), so the version is said in words.
5. An analysis record that follows a plan with gated steps is not refused; its answer carries the note "the plan it follows holds steps that
   are not read-only".
6. The library still runs nothing and never touches a sample. The checker (`dissectlib/lint.py`, still independent) no longer treats such a
   step as a hard problem (S41); a stored `gate` or `gated` field is hard (S61); an output that shows a non-read-only step without its gate
   word and the fixed sentence is refused (S62). The shipped example plans are read-only except one invented plan, `fk.sealed-package`.

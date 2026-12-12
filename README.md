# DISSECT

DISSECT: Deconstruction, Inspection, Static Study, Extraction, Classification, Taxonomy.

**DISSECT never touches a sample and runs nothing.** It is a record of an analysis a person did elsewhere, in an isolated place it neither sets up nor checks. It never runs, opens, reads, unpacks, downloads, uploads or stores a sample, contacts no system, and no command takes a path to a sample: a sample appears only as its SHA-256, its size in bytes and a file-kind ID. It holds analysis plans (steps in plain words), a taxonomy of labels, and analysis records a person fills in afterwards. Indicators are stored defanged and cannot be turned back here: there is no command that does it, and every output passes the defanging rule once more before it is printed. `accepted-stated` is a claim written in a file by someone who typed a name: it is not an authenticated decision, and nothing is done because of it. This is static analysis only; observing a sample by running it is not here.

**Status: usable for exercises only. It has not been reviewed by a person.** Stages A and B of the design (`docs/design.md`, overridden where `docs/decisions.md` and its family rulings say so) are built.
Built: the four records `dissect-plan/1` (`fk.<slug>@<version>`, seven sections, every step with its `action_effect` and a gate on one that is not read-only, a stop condition where a step takes something apart), `dissect-label/1` (`cap.`, `fam.`, `kind.`), `dissect-record/1` (`ANL-NNNN`: sample by hash, size and file kind only, findings, indicators, embedded items by hash and size, a classification with its confidence and `would_change`) and `dissect-decision/1` (`DEC-NNNN`, bound to the hash of one record); the defanging rule (`dissectlib/defang.py`) applied at intake to every indicator, every where-found text and every finding; the derived states `draft`, `accepted-stated`, `rejected-stated`, `superseded` and `suggested` for a model's record; every gap with its exact wording; intake from TOML or JSON hand-ins as hostile input; `dissect-findings/1` for DETECT, HUNT, CLEAR and publish (leads, never rules); reference checks against catalogue snapshots; the danger screen; the private overlay; the independent checker (`dissectlib/lint.py`, written from the design alone; `dissect check` runs it, and every write is checked before it is kept); the read-only MCP server; the tests that prove the sample is never touched; invented examples made by running the library; invented scenarios; a seeded fuzz of hostile files and arguments.
Not built: authenticated decisions (the host's work, so `approved` and `rejected` do not exist), dynamic analysis of any kind, sandbox management, real indicator feeds, automatic rule generation, outcome records, a web interface. Real records live in your own data folder (`--data DIR`), never in this repository, which ships invented examples only. Python 3.11 or later, standard library only. Package `dissectlib`, command `dissect`, token `dissect`. Licence: Apache-2.0.

## Use

Every command takes `--json` (print the `library-answer/1` document), `--data DIR` (a data folder of stored records; without it the invented examples shipped in `dissectlib/data/examples` are read, and a command that writes only says what it would do; with it the folder must already exist) and `--context DIR` (the private folder, else `FAMILY_PRIVATE_DIR`).

From a checkout there is nothing to install: `dissect` is the launcher `./dissect` in the top folder (put that folder on `PATH`, or run
`./dissect` or `python3 -m dissectlib` in its place). Run the commands below from the top folder, since some name a path in it.

```sh
dissect describe --json
dissect list
dissect list --kind record --state accepted-stated
dissect list --query beacon
dissect get ANL-0001
dissect get ANL-0001 --section indicators
dissect get ANL-0003   # drafted by a model: suggested, and it counts for nothing until a person accepts it
dissect get fk.script@1   # superseded by version 2, served with a note
dissect get fk.script
dissect get ANL-9999   # exit 2: an unknown ID, with the nearest valid IDs
dissect get ANL-0001 --as-of 2026-13-01   # exit 2: not a date
dissect gaps --as-of 2026-12-01
dissect check   # exit 3: the shipped examples are clean but for notes (staleness not known without snapshots, a replaces that names nothing stored, an indicator type outside the vocabulary)
dissect check --catalogue dissectlib/data/catalogues/detect-example.json --catalogue dissectlib/data/catalogues/hunt-example.json --as-of 2026-12-01 --json   # exit 3: two expected notes
dissect catalogue --json
dissect template plan
dissect template label
dissect template record
dissect export --for detect --as-of 2026-12-01
dissect export --for publish --json
dissect add dissectlib/data/inbox/record-held-back.toml --date 2026-01-02   # a dry run: nothing is written without --data
dissect accept ANL-0003 --by "B. Reviewer" --date 2026-03-12   # a dry run: accepted-stated is a claim written in a file
dissect reject ANL-0003 --by "B. Reviewer" --date 2026-03-12 --reason "The finding does not follow from the evidence." --json   # a dry run
dissect refang ANL-0001   # exit 2: there is no such command
```

Exit codes: 0 done; 3 served but incomplete (a damaged or odd data folder, a stale decision or reference, a cut, a file left out); 1 refused (a duplicate version, a replaces cycle, a write the checker refuses); 2 input it does not know or cannot read (an unknown ID, a record file that is not text, a command line that cannot be read). A list of gaps alone is exit 0. A traceback never reaches standard output.

## What it holds

- **Plans** (`fk.<slug>`, one per file kind, versions `fk.script@1`, `fk.script@2`): the sections `identify`, `deconstruct`, `inspect`, `study`, `extract`, `classify`, `handling`, each an ordered list of steps in words. A step names what to do, what to record and, where it takes something apart, a stop condition in words ("stop after three layers"). Every step says its `action_effect`: `read-only`, `changes` or `destructive`. A plan may hold steps that change things (the owner will run samples in a contained sandbox): such a step is kept, never refused, and every answer shows it with its gate (`approve` or `two-person`) and the sentence that it is not a static step and needs a person's approval and an isolated analysis place that a person has confirmed. The library shows the gate and still runs nothing, and neither sets up nor checks that place. A missing or unknown word reads as `destructive`. No tool names, no command lines.
- **Labels** (`cap.<slug>` a capability, `fam.<slug>` a family, `kind.<slug>` a file kind): a definition, a naming rule, ATT&CK technique IDs as tags, and how a new label is proposed.
- **Records** (`ANL-NNNN`): the sample (`sha256`, `size`, `file_kind`), the plan followed, findings by section, indicators, embedded items by hash and size, and a classification with a confidence and what evidence would change it. `by`, `date` and `by_model`.
- **Decisions** (`DEC-NNNN`): `dissect accept` and `dissect reject` write a stated decision on one plan version, label version or record, bound to its hash. A decision written against another version of the record counts for nothing and is said so.

## Indicators are defanged

An indicator's `type` decides the rule (`dissectlib/defang.py`). `domain`, `url`, `address` and `email`: every scheme `http`, `https`, `ftp` before `://` is written `hxxp`, `hxxps`, `fxp`, every `.` is written `[.]` and every `@` is written `[@]`. `file-name`, `path`, `registry-key`, `mutex`, `text` and an unknown type: every such scheme anywhere is rewritten, every `@` is written `[@]`, dots are kept. `file-hash`: hexadecimal digits only (32, 40 or 64), else kept as `text` with a note. The rule is applied once at intake (the gap note says `indicator N was defanged at intake`), is idempotent, and never rejects a value for being live: it rewrites it. The same rule is applied to every where-found text and every finding. An output passes through it once more, so a stored value that was edited by hand to look live is still printed defanged.

## What the answers say

`dissect get` and `dissect list` show a state and a trust word. The state is derived on every read and never stored: `superseded` (a higher version, or another record names it in `replaces`), `accepted-stated` or `rejected-stated` (the winning decision: the non-stale one with the later date, then the higher DEC number), else `draft`. Beside it, `suggested` for a record a model drafted. The trust word is `skeleton` or `drafted`: nothing is above that, whatever a data file says. A record is shown `fresh` against a catalogue only with a snapshot of that library on the read; without one the answer says staleness is not known. Every output that shows a stated decision says in words that it is a claim written in a file.

`dissect export --for detect|hunt|clear|publish [--as-of D]` prints `dissect-findings/1`: the indicators (defanged), techniques and labels of every record, each with its state and a label: `stated` for an accepted-stated record, `suggested` for a model's, `draft` otherwise. For DETECT they are leads for rule requests, never rules. A rejected-stated or superseded record is left out and counted. Nothing is written into another library or into the private folder.

## Gaps

A gap is stated, never an error: a plan section with no step, a step that takes something apart with no stop condition, a record that follows no stored plan or a superseded one, a classification with no `would_change`, a label used that is not stored, a technique ID of unknown shape, an indicator with no confidence, a record with no author or no sample, a title, summary, definition, naming rule or proposal not stated, a reference to a record that is not stored. `dissect gaps` lists them with their exact wording.

## MCP server

`python3 -m dissectlib.mcp [--data DIR]` is a read-only server over stdio with six tools: `dissect_describe`, `dissect_get`, `dissect_list`, `dissect_find`, `dissect_gaps` and `dissect_export`. No tool records anything, takes a person's name or takes a path; the private folder comes from the server's environment. See `docs/context.md` for the private overlay and `docs/testing.md` for how the library is tested, including the tests that prove a sample is never touched. `docs/notes.md` lists the points the design left open and how each was settled.

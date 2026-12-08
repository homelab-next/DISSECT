# Testing DISSECT

`python3 -m unittest discover -t . -s tests` runs everything (Python 3.11 or later, standard library only). Each test that needs a folder makes it with `tests/support.py: tmp`, which removes it by its exact path when the test ends (`tests/test_tmp_hygiene.py` reads the code of every test and runs a slice of the suite with its own temporary place to prove nothing is left). Nothing reads the user's home folder, the clock or the network.

| File | What it proves |
|---|---|
| `test_defang.py` | the defanging rule for every type, its idempotence over thousands of odd values, nothing live afterwards, and that no code anywhere turns a defanged form back |
| `test_never_touches_a_sample.py` | (a) an AST scan of every module: no process, network, archive or loader import, no eval, exec or compile, every call that reaches the file system is in the one module `safefile.py`, which reads only record files named on the command line and files under the data folder or the overlay; (b) no command or MCP tool has an argument that means a sample, and the only FILE arguments are record files and snapshots; (c) a decoy of random bytes beside the data folder, in it and in a record folder is unchanged and its access time is not updated by any command (skipped cleanly where the file system keeps no access time); (d) a record file of random bytes is turned away as unreadable with exit 2 and no byte of it is printed |
| `test_intake.py`, `test_bounds.py` | `add`: every gap with its exact wording, the cuts and their counts, one-line text, no float stored, the defanging of every indicator, where-found and finding, TOML and JSON, unreadable files, the caps and one past each |
| `test_act.py` | accept and reject: bound to the hash, the winning decision, stale decisions, a hand edit cannot raise a state, the overlay's list of who may accept |
| `test_cli_read.py`, `test_contract.py` | the reading commands over the examples; the shared library contract (copied unchanged) with its shapes in `contract_shapes.json` |
| `test_rulings.py` | the family rulings that hold here, one test each |
| `test_snapshot.py`, `test_context.py` | the reference check and the private overlay |
| `test_write.py` | the hook for the independent checker is called once per real write with the folder as it would be; a problem it returns refuses the write; writes are atomic and never over another file |
| `test_mcp.py` | six read-only tools, no crash on any input |
| `test_examples.py` | the shipped examples are made by running the library (`python3 -m tests.make_examples --ship`) and compared byte for byte; the sample hashes are SHA-256 of short invented texts; indicators only in reserved example domains and documentation ranges |
| `test_scenarios.py`, `tests/scenarios/` | ten invented end-to-end scenarios; each answer is held to the envelope and to the scan for a live form; a live-looking value in a scenario file is put together at run time |
| `test_fuzz.py`, `randomrec.py` | a seeded fuzz of hostile record files (live-looking values of every type in odd cases and nestings, mixed-script look-alikes, control characters, huge lists, odd JSON types) and arguments through add, accept, reject and every read |
| `test_docs.py`, `test_privacy.py` | every README command runs; nothing private, no address outside the documentation ranges, no trailer in the history |

## The scan for a live form

`tests/support.py` holds a small independent scan that every answer of every command is held to, in JSON and as text, on standard output and standard error: no `http://`, `https://` or `ftp://` in any case, no bare `@` (the `<id>@<version>` of a plan or label version is the library's own notation and is left alone), and, in an indicator of a network type, no bare `.`. `test_fuzz.py` also runs the library with the defanging taken out and requires the scan to fail: the scan is not a rubber stamp.

## The fuzz

`DISSECT_FUZZ=N` sets how many seeds (default 12, about 15 s) and `DISSECT_FUZZ_START=K` the first. For every seed, in a fresh folder, twice: never a traceback or an internal fault, never exit 1 for honest or odd input, every answer holds the envelope, no live form anywhere, the same seed gives the same bytes and the same folder, and the states shown equal an independent derivation from the raw files. A long run goes in chunks: for example `DISSECT_FUZZ=375 DISSECT_FUZZ_START=100 python3 -m unittest tests.test_fuzz.Fuzz.test_seeds` four times with starts 100, 475, 850 and 1225. The share of each exit code is printed at the end.

## The independent checker

`dissectlib/lint.py` was written by another author from the design alone: standard library only, no `dissectlib` import (its syntax tree is tested in `test_lint_independent.py`). It is wired in three ways. `dissectlib/checkhook.py: check_before_write(folder_view)` calls it once per real write with the folder as it would be after the write, and a hard problem the write would add refuses it (exit 1, the reasons, nothing written). `dissect check [--data DIR] [--catalogue FILE]... [--as-of D] [--json]` runs it over a data folder (0 clean, 3 only notes, 1 a hard problem, 2 folder unreadable). And the tests use it as the judge: `tests/judge.py: verdict(argv, document)` holds every `--json` answer to `lint.check_answer`, every export to `lint.check_findings`, every shown state to `lint.derive_states` and every `gaps` answer to `lint.derive_gaps`. `tests/support.py: inproc` calls it for every answer of every test and of every fuzz step, and `tests/scenarios.py` for every scenario step.

| File | What it proves |
|---|---|
| `test_lint*.py`, `lintdata.py` | the checker on its own: every invariant fires on its wrong folder, a leaf mutation of each key, the answer and findings checks |
| `test_two_judges.py` | `dissectlib.defang` and `lint.is_live` agree over thousands of seeded hostile values per indicator type: defang's output is never live, never trips `scan_text`, is idempotent; a value the checker calls live is always changed |
| `test_scenario_breaks.py`, `breaks.py` | every scenario ends clean for the checker and is broken on a copy more than ten ways, each refused: of the stored folder (a live value of each indicator type, a live scheme in a finding, a `path`, `bytes`, `content` or `base64` key under `sample`, a sample hash of the wrong shape, a stored gate on a step, a hash that does not recompute, a stored computed field, a decision naming a missing record, a record changed after its acceptance, a float, a control character, a cycle) and of a printed findings document or answer, among them a step that is not read-only shown without its gate word or the fixed sentence, or a destructive step shown with `approve` |
| `test_rulings.py` (`Reconciliation`) | one test for each ruling of the reconciliation (docs/decisions.md) |

The shipped examples lint clean: `dissect check` exits 3 with two notes once the two snapshots are given (a `replaces` that names nothing stored, an indicator type outside the vocabulary: both on purpose) and four without them (the staleness of two checked references is not known).

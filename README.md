# DISSECT

DISSECT (Deconstruction, Inspection, Static Study, Extraction, Classification, Taxonomy) holds analysis plans, a taxonomy of
labels and the records a person fills in after studying a file.

Apache-2.0. Python 3.11 or later, standard library only. Package `dissectlib`, command `dissect`.

**DISSECT never touches a sample and runs nothing.** It is a record of an analysis a person did elsewhere, in an isolated place it
neither sets up nor checks. It never runs, opens, reads, unpacks, downloads, uploads or stores a sample, and no command takes a path
to one. A sample appears only as its SHA-256, its size and a file-kind ID.

Indicators are stored defanged and cannot be turned back here: no command does it, and every output defangs them once more.

`accepted-stated` is a claim written in a file by someone who typed a name: it is not an authenticated decision, and nothing is
done because of it. This is static analysis only.

## Status

**Status: usable for exercises only. It has not been reviewed by a person.** Stages A and B of the design (`docs/design.md`,
overridden where `docs/decisions.md` says so) are built.

Built: plans, labels, analysis records and stated decisions; the defanging rule; derived states; gaps with exact wording; intake
from TOML or JSON; `dissect-findings/1` for DETECT, HUNT, CLEAR and publish; the danger screen; the private overlay; an independent
checker that checks every write; the read-only MCP server; tests that prove a sample is never touched.

Not built: authenticated decisions (the host's work), dynamic analysis of any kind, sandbox management, real indicator feeds,
automatic rule generation, outcome records, a web interface. The full list is in `docs/usage.md`.

Real records live in your own data folder (`--data DIR`), never in this repository, which ships invented examples only.

## Try it

From a checkout there is nothing to install: `dissect` is the launcher `./dissect` in the top folder (or run
`python3 -m dissectlib` in its place). Run the commands from there. Without `--data`, the invented examples are read and a command
that writes only says what it would do.

```sh
dissect describe --json
dissect list --kind record --state accepted-stated
dissect get ANL-0001
dissect gaps --as-of 2026-12-01
dissect export --for detect --as-of 2026-12-01
dissect check   # exit 3: notes only, about the invented examples
dissect get ANL-9999   # exit 2: an unknown ID, with the nearest valid IDs
dissect refang ANL-0001   # exit 2: there is no such command
```

Exit codes: 0 done; 3 served but incomplete; 1 refused; 2 input not known or unreadable. A gap is never an error.

## Commands

| Command | What it does |
|---|---|
| `describe`, `catalogue` | the library's commands; what it holds, for other libraries |
| `get`, `list`, `gaps` | read one plan, label or record, search them, list what is missing |
| `template` | a TOML template for a plan, label or record |
| `export` | `dissect-findings/1`: leads for DETECT, HUNT, CLEAR or publish, never rules |
| `check` | the independent checker over the data folder |
| `add` | read TOML or JSON hand-ins into records |
| `accept`, `reject` | record a person's stated decision on one record version |

Every command above `add` only reads. A write goes only into `--data DIR`, and the checker runs over the folder first.

## What it does not do

No network contact, no credentials, no change to any system. It opens no sample, runs no command and sets up no sandbox. A step in
a plan that changes things is kept with its gate and the sentence that it needs a person's approval; DISSECT still runs nothing.

## Where it sits

DISSECT records static file analysis for the family and hands findings on as leads. See
[the family page](https://github.com/homelab-next/HUB/blob/main/docs/family.md).

## Read more

- `docs/usage.md`: every command with its options, what it holds, defanging, states, export, gaps and the MCP server
- `docs/design.md`, `docs/decisions.md`, `docs/outline.md`, `docs/notes.md`: the design, its rulings, the first outline and the settled points
- `docs/context.md`: the private overlay
- `docs/contract.md`: the family's shared library contract
- `docs/testing.md`: the tests, including those that prove a sample is never touched

Tests: `python3 -m unittest discover -t . -s tests`

Before a push: `tools/check` (the privacy scan, the copies, the suite).
Pre-push hook: `tools/install-prepush-hook.sh`.

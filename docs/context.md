# The private overlay

`--context DIR`, else the folder `FAMILY_PRIVATE_DIR` names, is the family's one private folder. DISSECT reads only its `dissect/` subfolder, and only these files, all as hostile data:

| File | What it holds | What it does |
|---|---|---|
| `dissect/roles.toml` `[roles]` | `"role.<slug>" = ["Name", ...]` | who holds a role; read, never used to decide anything |
| `dissect/roles.toml` `[accept]` | `by = ["Name", ...]` | when present, a stated accept written by anyone else counts for nothing (standing `not-listed`) |
| `dissect/plans/`, `dissect/labels/` | plans and labels in the data folder's own file format (`<id>@<version>.json`) | private plans and labels, always drafts |
| `dissect/catalogues/<token>.json` | one library's `catalogue --json` output | a snapshot for the reference check (a snapshot on the command line wins) |

The overlay can only add caution. A private plan or label never replaces or supersedes one of the data folder, is never used in place of one with the same ID and version, has no decision (`accept` refuses it) and its `replaces` is ignored. The list of who may accept can only make an accept count for less: it never makes a record accepted without a person, and a typed name still proves nothing. Nothing in the overlay sets a state, a trust word or a permission.

An answer that read the overlay is `private: true`. A link is never followed, a file larger than its limit is not read, a name that is not a plain token is left out, and what is wrong is a note that names a file inside `dissect/` and never a path of the machine. The overlay is private and stays outside every repository. Real records live in the owner's data folder (`--data DIR`); this repository ships invented examples only.

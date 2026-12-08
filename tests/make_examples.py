"""Make the shipped example folder (dissectlib/data/examples) BY RUNNING THE LIBRARY: nothing in it is hand-written.

    python3 -m tests.make_examples DEST      make the folder at DEST (a new or empty folder)
    python3 -m tests.make_examples --ship    replace the shipped folder with a fresh one

The inputs are the invented hand-in files and catalogue snapshots under dissectlib/data. The sequence is the one a person would
type: add the labels and the plans, a stated accept of the first version of a plan, six analysis records, the second version of
that plan (so the first is superseded and a record follows a superseded version), then the stated decisions. A test makes the
folder again and compares it with the shipped one byte for byte. It covers every indicator type, a model-drafted record, an
accepted one, a rejected one, a superseded plan version and every gap of the design.
"""

import sys
from pathlib import Path

from .support import CATALOGUES, INBOX, REPO, release, replace_tree, run, tmp

SHIPPED = REPO / "dissectlib" / "data" / "examples"
SNAPS = [x for name in ("detect", "hunt") for x in ("--catalogue", CATALOGUES / f"{name}-example.json")]
HELD_BACK = ("record-held-back.toml", "plan-script-v2.toml")


def inbox(prefix):
    return [INBOX / n for n in sorted(p.name for p in INBOX.iterdir()) if n.startswith(prefix) and n not in HELD_BACK]


def steps():
    return [["add", *inbox("label-"), "--date", "2026-01-02"],
            ["add", *inbox("plan-"), "--date", "2026-01-03"],
            ["accept", "fk.script@1", "--by", "A. Lead", "--date", "2026-01-04"],
            ["add", *inbox("record-"), *SNAPS, "--date", "2026-01-05"],
            ["add", INBOX / "plan-script-v2.toml", "--date", "2026-01-06"],
            ["accept", "fk.native-executable", "--by", "A. Lead", "--date", "2026-01-07"],
            ["accept", "ANL-0001", "--by", "A. Lead", "--date", "2026-01-08"],
            ["accept", "ANL-0004", "--by", "A. Lead", "--date", "2026-01-08"],
            ["accept", "ANL-0005", "--by", "A. Lead", "--date", "2026-01-09"],
            ["reject", "ANL-0005", "--by", "B. Reviewer", "--date", "2026-02-05", "--reason",
             "The member sizes were not compared with the index."]]


def build(dest):
    """Make the folder at dest; every command must exit 0 or 3, else RuntimeError names it."""
    dest = Path(dest)
    dest.mkdir(exist_ok=True)
    for argv in steps():
        code, out, err = run([*argv, "--data", dest])
        if code not in (0, 3):
            raise RuntimeError(f"{argv[0]} exited {code}: {out[:400]} {err[:300]}")
    return dest


def main(argv):
    if argv == ["--ship"]:
        work = tmp()
        try:
            made = build(work / "examples")
            for kind in ("plans", "labels", "records", "decisions"):
                replace_tree(made / kind, SHIPPED / kind)
        finally:
            release(work)
        return 0
    if len(argv) == 1 and not argv[0].startswith("-"):
        build(argv[0])
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

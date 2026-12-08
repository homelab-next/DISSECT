"""`dissect check`: the data folder held to the independent checker (`dissectlib/lint.py`, written from the design alone). Read-only.

Exit 0 clean, 3 with only notes, 1 a hard problem (the answer is a refusal that lists each, `ok` false), 2 the folder cannot be read.
It names no path of the machine: a problem names a file inside the data folder (`records/ANL-0001.json`)."""

from . import contract, lint


def run(folder, catalogues, as_of):
    """(the answer, the exit code)."""
    try:
        problems, notes = lint.check_folder(folder, catalogues, as_of)
        gaps = lint.derive_gaps(folder, as_of)
    except lint.FolderUnreadable:
        return contract.failure("check", "bad-input", "the data folder cannot be read"), 2
    if problems:
        document = contract.failure("check", "rejected", f"the checker finds {len(problems)} hard problems", problems=problems[:200],
                                    notes=notes[:200])
        return document, 1
    said = f"{len(problems)} problems, {len(notes)} notes, {len(gaps)} gaps (gaps are stated, never errors)"
    data = {"problems": 0, "notes": len(notes), "gaps": len(gaps), "text": said, "more": 0}
    return contract.answer("check", data, notes=notes[:200], cut=False), 3 if notes else 0

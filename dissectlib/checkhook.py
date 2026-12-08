"""The independent checker's hook: every real write is checked before it is kept (family ruling 9).

`check_before_write(folder_view)` is called ONCE by every writing command that really writes, with the data folder as it WOULD be
after the write, before anything is written: `folder_view` maps each file's path inside the data folder (`records/ANL-0001.json`,
`plans/fk.script@1.json`, `decisions/DEC-0001.json`) to the text of that file, the files about to be written included. It returns
the HARD problems found, one line each; a non-empty list refuses the write (exit 1, the reasons shown, nothing written).

The independent checker is being written by another author from the design alone, in another working copy. It is not here: this
hook returns [] until it is wired in. `write.guard` keeps only the problems the folder did not already have, so a damaged
folder can still be added to.
"""


def check_before_write(folder_view):
    return []

"""The private overlay (design, "The private overlay"): the `dissect/` folder of the private folder, read as HOSTILE data.

The private folder is `--context DIR`, else the folder FAMILY_PRIVATE_DIR names. Only its `dissect/` subfolder is read, and only:

    dissect/catalogues/<token>.json   one library's `catalogue --json` snapshot (a snapshot on the command line wins)
    dissect/roles.toml                `[roles]` then `"role.<slug>" = ["Name", ...]`: who holds a role (shown nowhere but here);
                                      `[accept]` then `by = ["Name", ...]`: when it is there, a stated accept written by anyone
                                      else counts for nothing (standing `not-listed`)
    dissect/plans/, dissect/labels/   private plans and labels (the data folder's own files, by the same names)

The overlay can only add caution: a private plan or label never replaces or supersedes one of the data folder (an ID the data
folder holds is not taken from the overlay, and its `replaces` is ignored), has no decision and is always a draft; the list of
who may accept can only make an accept count for less; nothing in the overlay sets a state, a trust word or a permission. An
answer that read the overlay is `private: true`. A link is never followed, a file larger than its limit is not read, a name that is
not a plain token is left out, and what is wrong is a note that names the file inside `dissect/` and never a path of the machine.
"""

import os
import re
import tomllib

from . import safefile, snapshot, text
from .model import NOTE_CAP

TOKEN = re.compile(r"[a-z][a-z0-9]{1,15}")
FILES_CAP = 100
SMALL_BYTES = 64 * 1024
ROWS_CAP = 500
NAME_CAP = 200
ROLE = re.compile(r"role\.[a-z0-9][a-z0-9-]{0,59}")


class Overlay:
    def __init__(self):
        self.used = False
        self.notes, self.problem = [], False
        self.snapshots = []         # (token, Snapshot) in the order of the names
        self.holders = {}           # role -> [names]
        self.accept_by = None       # None, or the set of names whose stated accept counts
        self.records = None         # the folder holding private plans/ and labels/, or None

    def note(self, said):
        if len(self.notes) < NOTE_CAP:
            self.notes.append(said)
        self.problem = True

    def add_snapshots(self, snaps):
        """Give a Snapshots the overlay's snapshots for the libraries the command line named none for (it wins)."""
        for token, one in self.snapshots:
            label = text.fold(one.library)
            if label in snaps.labels:
                continue
            snaps.labels.add(label)
            snaps.by_library[label] = one
            snaps.supplied = True
            if one.cut:
                snaps.notes.append(f"cut: context catalogues/{token}.json: {one.cut} item IDs were not read")
                snaps.problem = snaps.cut = True
            if one.skipped:
                snaps.notes.append(f"context catalogues/{token}.json: {one.skipped} items not usable and left out")
                snaps.problem = True


def resolve(argument, environ):
    """The private folder to read: the argument, else FAMILY_PRIVATE_DIR, else None."""
    chosen = argument if argument is not None else environ.get("FAMILY_PRIVATE_DIR")
    return chosen if isinstance(chosen, str) and chosen else None


def load(folder):
    """The Overlay of a private folder (None: none was named). Nothing is refused; what cannot be read is a note."""
    overlay = Overlay()
    if folder is None:
        return overlay
    overlay.used = True
    if not safefile.is_folder(folder):
        overlay.note("context: the private folder cannot be read, so nothing from it is used")
        return overlay
    base = os.path.join(folder, "dissect")
    if not safefile.is_folder(base):
        overlay.note("context: the private folder has no dissect/ folder, so nothing from it is used")
        return overlay
    _catalogues(overlay, folder, base)
    _roles(overlay, folder)
    if any(safefile.names(base, sub) for sub in ("plans", "labels")):
        overlay.records = base
    return overlay


def _catalogues(overlay, folder, base):
    names = safefile.names(base, "catalogues")
    if names is None:
        return
    if len(names) > FILES_CAP:
        overlay.note(f"cut: context: {len(names) - FILES_CAP} files of dissect/catalogues were not read")
    seen = {}
    for name in names[:FILES_CAP]:
        token = name[:-5] if name.endswith(".json") else None
        shown = text.shown(name, 100)[0]
        if token is None or not TOKEN.fullmatch(token):
            overlay.note(f"context: dissect/catalogues/{shown} is not <token>.json, so it is left out")
            continue
        try:
            one = snapshot.read(os.path.join(base, "catalogues", name))
        except safefile.Unreadable as bad:
            overlay.note(f"context: dissect/catalogues/{shown} {bad}")
            continue
        if text.fold(one.library) != token:
            overlay.note(f"context: dissect/catalogues/{shown} is a snapshot of another library than its name says, so it is not used")
            continue
        seen[token] = one
    overlay.snapshots = sorted(seen.items())


def _roles(overlay, folder):
    if not safefile.is_file_here(folder, "dissect/roles.toml"):
        return
    try:
        document = tomllib.loads(safefile.read_stored(folder, "dissect/roles.toml", SMALL_BYTES))
    except (safefile.Unreadable, tomllib.TOMLDecodeError, RecursionError):
        overlay.note("context: dissect/roles.toml cannot be read as TOML, so nothing from it is used")
        return
    roles = document.get("roles")
    if isinstance(roles, dict):
        for key, value in list(roles.items())[:ROWS_CAP]:
            if not ROLE.fullmatch(key):
                overlay.note("context: dissect/roles.toml [roles] holds a name that is not a role id, so it is left out")
                continue
            names = [text.one_line(x, NAME_CAP)[0] for x in value if isinstance(x, str)] if isinstance(value, list) else []
            overlay.holders[key] = sorted({n for n in names if n})
    elif roles is not None:
        overlay.note("context: dissect/roles.toml holds no [roles] table, so no roles are used")
    accept = document.get("accept")
    if isinstance(accept, dict) and isinstance(accept.get("by"), list):
        overlay.accept_by = {text.one_line(x, NAME_CAP)[0] for x in accept["by"] if isinstance(x, str)} - {""}
    elif accept is not None:
        overlay.note("context: dissect/roles.toml [accept] holds no list `by`, so it is not used")

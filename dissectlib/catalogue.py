"""DISSECT's records as a library-catalogue/1 snapshot, for another library to match against: one item per stored plan version, label
version, record and decision (its ID is the one `get` takes), with its title, its sections, its trust word and a hash of what is
shown. Nothing in it comes from the clock or the machine: the same data folder gives the same bytes."""

from . import __version__, contract, defang
from .canon import sha256
from .model import TOKEN


def build(library):
    """(the snapshot, whether the folder held anything odd)."""
    items = []
    for entry in [*library.entries(), *(library.store.entries["decision"][d] for d in sorted(library.store.entries["decision"]))]:
        item = library.item(entry)
        items.append({"id": item.id, "kind": item.kind, "title": item.title, "sections": list(item.sections),
                      "status": item.status, "state": item.state, "action_effect": "read-only", "sha256": item.sha256})
    items = defang.guard(items)       # the hash is of what is printed
    found = {"schema": contract.CATALOGUE, "library": TOKEN, "version": __version__, "items": items, "vocab": {}}
    found["content_sha256"] = sha256(found)
    return found, library.incomplete()

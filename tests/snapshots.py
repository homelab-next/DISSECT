"""Catalogue snapshots made at run time (library-catalogue/1)."""
import hashlib

from dissectlib import canon


def snapshot(library, ids, version="0.1.0", changed=()):
    items = [{"id": i, "sha256": hashlib.sha256((i + ("x" if i in changed else "")).encode()).hexdigest(), "kind": "rule"} for i in ids]
    doc = {"schema": "library-catalogue/1", "library": library, "version": version, "items": items, "vocab": {}}
    doc["content_sha256"] = canon.sha256(doc)
    return doc

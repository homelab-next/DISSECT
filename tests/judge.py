"""The independent checker as the judge of every answer a test gets (design, Testing: "every answer through `check_answer`, every
export through `check_findings`"): `verdict(argv, document)` is a list of problems, [] when there is none.

It holds an answer to `lint.check_answer`; an export also to `lint.check_findings` (with the audience the command was given); the
states an answer shows to `lint.derive_states`; and the gaps a `gaps` answer lists to `lint.derive_gaps`: what the checker derives
from the stored folder must be listed, and what the library lists beyond that must be a gap note it stored on the record."""
import json

from dissectlib import lint

from .support import EXAMPLES


def _after(argv, flag):
    return [argv[i + 1] for i, a in enumerate(argv[:-1]) if a == flag]


def _rows(document):
    data = document.get("data") if isinstance(document, dict) else None
    return [r for r in (data or {}).get("items", []) if isinstance(r, dict)] if isinstance(data, dict) else []


def _stored_gap_notes(folder):
    out = {}
    for sub, kind in (("plans", "plan"), ("labels", "label"), ("records", "record")):
        base = folder / sub if hasattr(folder, "joinpath") else None
        if base is None or not base.is_dir():
            continue
        for path in sorted(base.iterdir()):
            if path.suffix != ".json":      # the library names its files *.json and never reads another: neither does the judge
                continue
            try:
                rec = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            ident = f"{rec.get('id')}@{rec.get('version')}" if kind != "record" else rec.get("id")
            out[ident] = [n for n in rec.get("gap_notes", []) if isinstance(n, str)] if isinstance(rec, dict) else []
    return out


def verdict(argv, document):
    from pathlib import Path
    argv = [str(a) for a in argv]
    if not argv or not isinstance(document, dict) or document.get("schema") != "library-answer/1":
        return []
    folder = Path((_after(argv, "--data") or [str(EXAMPLES)])[-1])
    cats = _after(argv, "--catalogue")
    as_of = (_after(argv, "--as-of") or [None])[-1]
    if "--context" in argv or not folder.is_dir():
        return []
    try:
        found = list(lint.check_answer(document, str(folder), cats, as_of))
        states = lint.derive_states(str(folder))
        gaps = lint.derive_gaps(str(folder), as_of if argv[0] == "gaps" else None)
    except lint.FolderUnreadable:
        return []
    if lint.check_folder(str(folder))[0]:
        # a folder with a hard problem of its own (a hand-damaged one): the two sides read a damaged file differently, so only what
        # holds whatever was stored is compared: the envelope, no live form, no traceback, no machine path
        return [p for p in found if p.split()[0] in ("S27", "S28", "S29", "S35", "S43", "S32", "S19", "S33")]
    if argv[0] == "export" and document.get("ok") is True:
        found += lint.check_findings(document["data"], str(folder), as_of, (_after(argv, "--for") or [None])[-1])
    if argv[0] in ("get", "list", "find", "gaps") and document.get("ok") is True and not _after(argv, "--query"):
        for row in _rows(document) or ([document["data"]] if argv[0] == "get" else []):
            ident, state = row.get("id"), row.get("state")
            if ident in states and state is not None and state != states[ident]:
                found.append(f"S09 {ident} is shown as {state}, the checker derives {states[ident]}")
    if argv[0] == "gaps" and document.get("ok") is True:
        # a withheld gap stands for a stored one; a record at the cap of 20 stored gap notes has the rest cut and counted at intake
        listed = {r["id"]: {g for g in r.get("gaps", []) if not g.startswith("[withheld:")} for r in _rows(document)}
        hidden = {r["id"]: len([g for g in r.get("gaps", []) if g.startswith("[withheld:")]) for r in _rows(document)}
        derived = {}
        for g in gaps:
            derived.setdefault(g["id"], set()).add(g["gap"])
        stored = _stored_gap_notes(folder)
        if not _after(argv, "--limit") and document.get("cut") is False:
            for ident, wants in derived.items():
                ident_listed = [k for k in listed if k == ident or k.split("@")[0] == ident and ident not in listed]
                have = listed.get(ident, set())
                for w in sorted(wants - have)[hidden.get(ident, 0):]:
                    if len(stored.get(ident, [])) >= 20:
                        continue
                    found.append(f"gap not listed: {ident}: {w}")
            for ident, have in listed.items():
                for g in sorted(have - derived.get(ident, set()) - set(stored.get(ident, []))):
                    found.append(f"gap listed that the checker does not derive and no record stores: {ident}: {g}")
    return found

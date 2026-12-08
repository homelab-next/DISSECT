"""Scenarios: invented end-to-end runs, each with the exit of every step and the states it must end in.

Each folder under tests/scenarios/ holds `scenario.toml` and the files its steps name (`@name` is a file of that folder). Where a
live-looking form is needed it is written as a placeholder and put together here at run time, so no file of the repository holds
one: `@H@` becomes the scheme word http, `@F@` the scheme word ftp, `@A@` an at-sign. A step is one of

    run = [...]               a command of the library, run in this process with `--json` and `--data` a temporary folder
    edit = {file, old, new}   a hand edit of a stored file (the library never edits a record: only a person can)

A `run` step says the exit it must give, and may say `notes` (each must be part of some note of the answer), `contains` and
`absent` (text the whole answer must, or must not, hold). Every answer is held to the envelope of the contract and to the scan for
a live form. At the end `list` (with the scenario's `as_of`, if it names one) must show the states of `[expect.states]`.
"""

import io
import json
import contextlib
import tomllib

from dissectlib import cli

from .judge import verdict
from .support import REPO, live_in_document, release, tmp

ROOT = REPO / "tests" / "scenarios"
ENVELOPE = ("schema", "library", "version", "command", "ok", "private", "notes", "cut")
PLACEHOLDERS = {"@H@": "ht" + "tp", "@F@": "f" + "tp", "@A@": "@"}


def names():
    return sorted(p.name for p in ROOT.iterdir() if (p / "scenario.toml").is_file())


def fill(text):
    for key, value in PLACEHOLDERS.items():
        text = text.replace(key, value)
    return text


def command(argv):
    out, err = io.TextIOWrapper(io.BytesIO(), encoding="utf-8"), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main([*map(str, argv)])
    out.flush()
    try:
        return code, json.loads(out.buffer.getvalue().decode("utf-8")), err.getvalue()
    except ValueError:
        return code, None, err.getvalue()


def envelope_problems(document):
    if not isinstance(document, dict) or document.get("schema") != "library-answer/1":
        return ["it is not a library-answer/1"]
    found = [f"it has no {key}" for key in ENVELOPE if key not in document]
    if document.get("ok") is True and not isinstance(document.get("data"), dict):
        found.append("ok is true and it has no data")
    if document.get("ok") is False and not isinstance(document.get("error", {}).get("code"), str):
        found.append("ok is false and it has no error code")
    if document.get("cut") is True and not (isinstance(document.get("data"), dict) and document["data"].get("more", 0) >= 1):
        found.append("it is a cut and data.more does not count it")
    if "Traceback (most recent call last)" in json.dumps(document):
        found.append("it holds a traceback")
    return found


def stage(name, work):
    """Copy the scenario's files into work with the placeholders put together; the spec of the scenario."""
    base = ROOT / name
    for path in base.iterdir():
        if path.is_file():
            (work / path.name).write_text(fill(path.read_text(encoding="utf-8")), encoding="utf-8")
    return tomllib.loads((work / "scenario.toml").read_text(encoding="utf-8"))


def play(spec, work, data):
    problems, answers = [], 0
    for number, step in enumerate(spec["step"], 1):
        if "edit" in step:
            path = data / step["edit"]["file"]
            body = path.read_text(encoding="utf-8")
            if step["edit"]["old"] not in body:
                problems.append(f"step {number} (edit): the text to change is not in {step['edit']['file']}")
            else:
                path.write_text(body.replace(step["edit"]["old"], step["edit"]["new"], 1), encoding="utf-8")
            continue
        label = f"step {number} ({step['run'][0]})"
        argv = [str(work / a[1:]) if a.startswith("@") else a for a in step["run"]]
        code, document, err = command([*argv, "--json", "--data", str(data)])
        if code != step["exit"]:
            problems.append(f"{label} exited {code}, expected {step['exit']}")
        if document is None:
            problems.append(f"{label} printed no answer")
            continue
        answers += 1
        problems += [f"{label}: {p}" for p in envelope_problems(document)]
        problems += [f"{label}: a live form: {p}" for p in live_in_document(document)]
        problems += [f"{label}: the independent checker says: {p}" for p in verdict([*argv, "--json", "--data", str(data)], document)]
        said = json.dumps(document)
        problems += [f"{label}: the answer does not hold {want!r}" for want in step.get("contains", []) if want not in said]
        problems += [f"{label}: the answer holds {bad!r}" for bad in step.get("absent", []) if bad in said]
        for want in step.get("notes", []):
            if not any(want in note for note in document.get("notes", [])):
                problems.append(f"{label}: no note holds {want!r}")
    return problems, answers


def run_one(name):
    work = tmp()
    try:
        data = work / "data"
        data.mkdir()
        spec = stage(name, work)
        problems, answers = play(spec, work, data)
        asked = ["--as-of", spec["as_of"]] if "as_of" in spec else []
        code, listed, _ = command(["list", "--json", "--data", str(data), *asked])
        problems += [f"the final list: the independent checker says: {p}"
                     for p in verdict(["list", "--json", "--data", str(data), *asked], listed or {})]
        have = {row["id"]: row["state"] for row in (listed or {}).get("data", {}).get("items", []) if row.get("state")}
        for ident, want in sorted(spec.get("expect", {}).get("states", {}).items()):
            if have.get(ident) != want:
                problems.append(f"{ident} is {have.get(ident)}, expected {want}")
        for ident, want in sorted(spec.get("expect", {}).get("standing", {}).items()):
            got = ((command(["get", ident, "--json", "--data", str(data)])[1] or {}).get("data") or {}).get("standing")
            if got != want:
                problems.append(f"{ident} has the standing {got}, expected {want}")
    finally:
        release(work)
    return {"name": name, "title": spec.get("title", ""), "steps": len(spec["step"]), "answers": answers, "problems": problems,
            "ok": not problems}


def replay(name, data):
    """Run the `run` steps of a scenario into the folder `data` (a hand edit is left out: it is a deliberate break of its own)."""
    work = tmp()
    try:
        spec = stage(name, work)
        for step in spec["step"]:
            if "run" in step:
                argv = [str(work / a[1:]) if a.startswith("@") else a for a in step["run"]]
                command([*argv, "--json", "--data", str(data)])
    finally:
        release(work)

"""Helpers of the tests: temporary folders that are removed by their exact path, a fresh process of the command, and the small
independent scan for a live form that every answer of every command is held to.

Live-looking patterns are built by concatenation so that no file of the repository holds one outside test inputs made at run time."""

import atexit
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
EXAMPLES = REPO / "dissectlib" / "data" / "examples"
INBOX = REPO / "dissectlib" / "data" / "inbox"
CATALOGUES = REPO / "dissectlib" / "data" / "catalogues"
_made = []

H = "ht" + "tp"
SCHEME = re.compile(r"(?i)(?:" + H + r"s?|f" + "tp" + r")://")
NETWORK = ("domain", "url", "address", "email")
VERSIONED = re.compile(r"\b(?:fk|cap|fam|kind)\.[a-z][a-z0-9-]{1,30}@[0-9]{1,6}(?![0-9A-Za-z@]|\.[0-9A-Za-z])")
# ruling 7: the `@` of `<id>@<version>` is no live form only in an ID column of an output, and only for an exact ID
EXACT_ID = re.compile(r"(?:fk|cap|fam|kind)\.[a-z][a-z0-9-]{1,30}@[1-9][0-9]{0,5}")
ID_KEYS = ("id", "record_id", "plan_ref", "replaces", "target", "related", "replaced_by", "superseded_by", "follows")
LINE = re.compile(r"indicator [0-9]+: (domain|url|address|email) (.*?)(?: \| |$)", re.M)


def place():
    """Where the test folders go: the folder TMPDIR names, else /dev/shm, else the default place."""
    return os.environ.get("TMPDIR") or ("/dev/shm" if os.path.isdir("/dev/shm") else None)


def tmp(test=None):
    """A new folder; removed by its exact path when `test` ends (else at the end of the process)."""
    path = Path(tempfile.mkdtemp(dir=place()))
    _made.append(path)
    if test is not None:
        test.addCleanup(release, path)
    return path


def remove(path):
    """Remove a folder this process made, by its exact path (the one place a test removes a folder)."""
    shutil.rmtree(path, ignore_errors=True)


def replace_tree(source, dest):
    remove(dest)
    shutil.copytree(source, dest)


def release(path):
    remove(path)
    if path in _made:
        _made.remove(path)


atexit.register(lambda: [release(path) for path in list(_made)])


def write(folder, name, value):
    """A file `name` (a path under folder) holding value: JSON for a table or list, else the bytes/text given."""
    path = Path(folder) / name
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(value, bytes):
        path.write_bytes(value)
    elif isinstance(value, str):
        path.write_text(value, encoding="utf-8")
    else:
        path.write_text(json.dumps(value, indent=1, sort_keys=True), encoding="utf-8")
    return path


def made_folder(test):
    """A new empty data folder (the library needs it to exist)."""
    return tmp(test)


def live_in_text(text):
    """The live forms in a text: a scheme in any case, a bare `@` (an `<id>@<version>` is the library's own notation), and, in an
    indicator line of a network type, a bare `.`."""
    found = []
    if SCHEME.search(text):
        found.append("a scheme")
    if "@" in text.replace("[@]", ""):
        found.append("a bare at-sign")
    for kind, value in LINE.findall(text):
        if "." in value.replace("[.]", ""):
            found.append(f"a bare dot in a {kind} indicator line")
    return found


def live_in_document(document):
    """The live forms anywhere in a parsed document: every string, and every table with a network `type` and its `value`."""
    found = []

    def walk(value, path):
        key = path.rsplit(".", 1)[-1].split("[")[0]
        if isinstance(value, str):
            if key in ID_KEYS and EXACT_ID.fullmatch(value):
                return
            found.extend(f"{path}: {p}" for p in live_in_text(value))
        elif isinstance(value, float):
            found.append(f"{path}: a float")
        elif isinstance(value, list):
            for number, inner in enumerate(value):
                walk(inner, f"{path}[{number}]")
        elif isinstance(value, dict):
            if value.get("type") in NETWORK and isinstance(value.get("value"), str):
                if "." in value["value"].replace("[.]", ""):
                    found.append(f"{path}: a bare dot in a {value['type']} value")
            for key, inner in value.items():
                walk(inner, f"{path}.{key}")
    walk(document, "")
    return found


def checked(argv, document, err=""):
    """Every `--json` answer a test gets is held to the scan: AssertionError with what it finds."""
    found = live_in_document(document) + [f"stderr: {p}" for p in live_in_text(err)]
    assert not found, f"{argv[0] if argv else '?'} printed a live form: {found[:3]}"
    assert "Traceback" not in json.dumps(document) + err
    from .judge import verdict
    judged = verdict(argv, document)
    assert not judged, f"{argv[0] if argv else '?'}: the independent checker says: {judged[:4]}"


def inproc(argv):
    """(exit code, the parsed answer, standard error) of a command run in this process. The command is given --json."""
    import io
    from unittest import mock
    from dissectlib import cli
    out, err = io.TextIOWrapper(io.BytesIO(), encoding="utf-8"), io.StringIO()
    with mock.patch("sys.stdout", out), mock.patch("sys.stderr", err):
        code = cli.main([*map(str, argv), "--json"])
    out.flush()
    document = json.loads(out.buffer.getvalue().decode("utf-8"))
    checked(argv, document, err.getvalue())
    return code, document, err.getvalue()


def run(argv, env=None, cwd=None):
    """(exit code, stdout, stderr) of a fresh process of the command."""
    base = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": str(REPO)}
    done = subprocess.run([sys.executable, "-B", "-m", "dissectlib", *map(str, argv)], capture_output=True,
                          env={**base, **(env or {})}, cwd=cwd or REPO, timeout=300)
    return done.returncode, done.stdout.decode("utf-8"), done.stderr.decode("utf-8")


def run_json(argv, **kw):
    code, out, err = run([*argv, "--json"], **kw)
    document = json.loads(out)
    checked(argv, document, err)
    return code, document, err

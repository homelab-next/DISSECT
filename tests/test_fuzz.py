"""A seeded fuzz of hostile and merely odd record files and arguments, driven through add, accept, reject and every read.

For every seed, in a fresh folder: never a traceback or an internal fault; never exit 1 for honest or merely odd input (the design's
own refusals are not driven: a duplicate version, a superseded target); every answer holds the envelope of the contract; NO OUTPUT OF
ANY COMMAND, in JSON or as text, on standard output or standard error, ever holds a scheme in any case, a bare at-sign, or, in an
indicator of a network type, a bare dot (a small independent scan, tests.support); the same seed twice gives the same bytes, the
stored folder reads back, and the states shown equal an independent derivation from the raw files. DISSECT_FUZZ=N sets how many
seeds (default 12, about 15 s), DISSECT_FUZZ_START=K the first. The share of each exit code is printed at the end.
"""
import collections
import contextlib
import io
import json
import os
import random
import sys
import unittest

from . import randomrec
from .scenarios import envelope_problems
from .support import CATALOGUES, REPO, inproc, live_in_text, release, tmp, write
from dissectlib import cli

SEEDS = int(os.environ.get("DISSECT_FUZZ", "12"))
START = int(os.environ.get("DISSECT_FUZZ_START", "0"))
SHARES = collections.Counter()
SNAPS = ["--catalogue", str(CATALOGUES / "detect-example.json")]
SNAPS_TWO = SNAPS + ["--catalogue", str(CATALOGUES / "hunt-example.json")]


def text_run(argv):
    """(exit code, standard output as text, standard error) of a command WITHOUT --json: the text form is scanned too."""
    out, err = io.TextIOWrapper(io.BytesIO(), encoding="utf-8"), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main([*map(str, argv)])
    out.flush()
    return code, out.buffer.getvalue().decode("utf-8"), err.getvalue()


def bytes_of(root):
    return {str(p.relative_to(root)): p.read_bytes() for p in sorted(root.rglob("*")) if p.is_file()}


def derive_states(root):
    """An independent derivation of the states from the raw files: reachability over `replaces`, versions and decisions, written
    again here (it imports nothing of the package)."""
    docs, decisions = {}, []
    for sub in ("plans", "labels", "records"):
        folder = root / sub
        for path in sorted(folder.iterdir()) if folder.is_dir() else []:
            doc = json.loads(path.read_text(encoding="utf-8"))
            key = f"{doc['id']}@{doc['version']}" if "version" in doc else doc["id"]
            docs[key] = doc
    folder = root / "decisions"
    for path in sorted(folder.iterdir()) if folder.is_dir() else []:
        decisions.append(json.loads(path.read_text(encoding="utf-8")))
    import hashlib

    def sha(value):
        return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")).hexdigest()
    replaced = set()
    for key, doc in docs.items():
        if "version" in doc:
            if any(o["id"] == doc["id"] and o["version"] > doc["version"] for o in docs.values()):
                replaced.add(key)
        given = doc.get("replaces")
        if isinstance(given, str):
            for other, odoc in docs.items():
                if other == key or ("version" in odoc) != ("version" in doc):
                    continue
                if other == given or (("@" not in given) and odoc["id"] == given and not (doc["id"] == given and odoc["version"] >= doc.get("version", 0))):
                    replaced.add(other)
    best = {}
    for d in decisions:
        target = docs.get(d["target"])
        if target is None or d["target"] in replaced or d["target_sha256"] != sha(target) or d["decision"] not in ("accept", "reject"):
            continue
        rank = (d["date"], int(d["id"].split("-")[1]))
        if d["target"] not in best or rank > best[d["target"]][0]:
            best[d["target"]] = (rank, d["decision"])
    return {key: ("superseded" if key in replaced else "suggested" if "version" not in docs[key] and docs[key].get("by_model") is True
                  else "accepted-stated" if best.get(key, (0, ""))[1] == "accept"
                  else "rejected-stated" if best.get(key, (0, ""))[1] == "reject" else "draft") for key in docs}


class Run:
    def __init__(self, seed):
        self.seed, self.rng, self.outputs = seed, random.Random(seed), []

    def go(self, argv, ok=(0, 3)):
        code, document, err = inproc(argv)
        SHARES[code] += 1
        said = f"seed {self.seed}: {' '.join(str(a)[:30] for a in argv[:4])}"
        assert "Traceback" not in err, f"{said}: a traceback\n{err}"
        if document.get("ok") is False:
            assert document["error"]["code"] != "internal", f"{said}: internal fault\n{err}"
        found = envelope_problems(document) if argv[0] not in ("catalogue", "describe") else []
        assert not found, f"{said}: {found}"
        assert code in ok, f"{said}: exit {code} not in {ok}: {str(document)[:500]}"
        self.outputs.append((code, json.dumps(document, sort_keys=True), err))
        return code, document

    def make(self, work, count):
        out = []
        for n in range(count):
            pick = self.rng.random()
            row = randomrec.record(self.rng) if pick < 0.6 else randomrec.plan(self.rng, n) if pick < 0.85 else randomrec.label(self.rng, n)
            as_toml = self.rng.random() < 0.3
            out.append(write(work, f"f{n:02d}" + (".toml" if as_toml else ".json"), randomrec.toml_of(row) if as_toml else json.dumps(row)))
        if self.rng.random() < 0.15:
            out.append(write(work, "zz-broken.json", self.rng.choice(["{nope", "[]", '{"schema": "x/1"}', b"\xff\xfe", "", "NaN", '{"a": 1e999}'])))
        return out

    def gated_plan(self, data, work):
        """Steps with every effect word and odd values: nothing is refused for it, and every shown step that is not read-only carries
        its gate word and the fixed sentence (stored: whatever was read as read-only is the only step without a gate)."""
        words = ["read-only", "changes", "destructive", "wobble", "", 5, None, "CHANGES", "[withheld: x]", "x" * 80, ["a"], True]
        steps = []
        for number in range(self.rng.randint(1, 9)):
            step = {"text": f"Step {number}.", "stop_condition": "Stop soon.", "action_effect": self.rng.choice(words)}
            if step["action_effect"] is None:
                del step["action_effect"]
            steps.append(step)
        plan = {"schema": "dissect-plan/1", "id": f"fk.gate-{self.seed % 1000}", "title": "Gated", "summary": "Invented.", "inspect": steps}
        code, document = self.go(["add", write(work, "gate.json", plan), "--date", "2026-01-09", "--data", data], ok=(0, 3))
        assert document["data"]["stored"] == 1, f"seed {self.seed}: a plan was refused for an effect word"
        stored = json.loads((data / "plans" / f"fk.gate-{self.seed % 1000}@1.json").read_text(encoding="utf-8"))
        wanted = sum(1 for step in stored["inspect"] if step["action_effect"] != "read-only")
        code, document = self.go(["get", f"fk.gate-{self.seed % 1000}@1", "--data", data], ok=(0, 3))
        shown = document["data"]["text"]
        assert shown.count("   gate: ") == wanted and shown.count("   gated: not a static step") == wanted, f"seed {self.seed}: a gate is missing"
        assert sum(1 for step in document["data"]["record"]["inspect"] if step.get("gate") in ("approve", "two-person")) == wanted
        assert (f"holds {wanted} step(s) that are not read-only" in document["notes"]) == bool(wanted)

    def drive(self, root):
        data, work = root / "data", root / "in"
        data.mkdir()
        work.mkdir()
        # scaffold so that references resolve sometimes
        scaffold = [write(work, "s0.json", {"schema": "dissect-plan/1", "id": "fk.script", "title": "S", "summary": "s",
                                            "identify": [{"text": "Note the file type."}]}),
                    write(work, "s1.json", {"schema": "dissect-label/1", "id": "cap.obfuscation", "definition": "d"})]
        self.go(["add", *scaffold, "--date", "2026-01-01", "--data", data])
        for round_ in range(self.rng.randint(1, 3)):
            files = self.make(work, self.rng.randint(1, 6))
            snaps = SNAPS if self.rng.random() < 0.4 else []
            code, document = self.go(["add", *files, "--date", "2026-01-0%d" % (round_ + 2), "--data", data, *snaps], ok=(0, 1, 2, 3))
            if code == 1:      # the design's own refusal: nothing new could be stored (a duplicate version or a cycle)
                assert document.get("data", {}).get("stored", 0) == 0 or document.get("ok") is False, document
            code, listed = self.go(["list", "--data", data, "--limit", "200"])
            movable = [r["id"] for r in listed["data"]["items"] if r["kind"] != "decision" and r["state"] != "superseded"]
            for ident in self.rng.sample(movable, min(len(movable), self.rng.randint(0, 3))):
                word = self.rng.choice(["accept", "reject"])
                args = [word, ident, "--by", self.rng.choice(["A. Lead", randomrec.text(self.rng) or "x", "B"]), "--date", self.rng.choice(["2026-02-01", "2026-03-01"]),
                        "--data", data]
                if word == "reject":
                    args += ["--reason", self.rng.choice(["why", randomrec.text(self.rng) or "r"])]
                code, document = self.go(args, ok=(0, 2, 3))
            if self.rng.random() < 0.3 and movable:
                # edit a stored file by hand: the decision becomes stale, nothing computed is trusted
                path = next(iter(sorted((data / "records").glob("*.json"))), None)
                if path is not None:
                    stored = json.loads(path.read_text(encoding="utf-8"))
                    stored["by"] = "Edited"
                    path.write_text(json.dumps(stored), encoding="utf-8")
        self.gated_plan(data, work)
        for argv in [["list", "--data", data], ["gaps", "--data", data, "--as-of", "2026-06-01"], ["catalogue", "--data", data],
                     *[["export", "--for", t, "--data", data] for t in ("detect", "hunt", "clear", "publish")]]:
            self.go(argv, ok=(0, 3))
        code, listed = self.go(["list", "--data", data, "--limit", "200"], ok=(0, 3))
        for row in listed["data"]["items"]:
            self.go(["get", row["id"], "--data", data], ok=(0, 3))
        for row in self.rng.sample(listed["data"]["items"], min(5, len(listed["data"]["items"]))):
            code, out, err = text_run(["get", row["id"], "--data", data])
            SHARES[code] += 1
            assert not live_in_text(out + err), f"seed {self.seed}: text form: {live_in_text(out + err)}"
            assert "Traceback" not in err
        for argv in (["list", "--data", data], ["gaps", "--data", data], ["export", "--for", "detect", "--data", data]):
            code, out, err = text_run(argv)
            SHARES[code] += 1
            assert not live_in_text(out + err), f"seed {self.seed}: text form of {argv[0]}: {live_in_text(out + err)}"
        for _ in range(8):
            argv = randomrec.argv_noise(self.rng)
            code, out, err = text_run([*argv, "--data", data] if argv[0] not in ("describe", "template") else argv)
            SHARES[code] += 1
            assert code in (0, 2, 3), f"seed {self.seed}: {argv}: exit {code}"
            assert not live_in_text(out + err), f"seed {self.seed}: {argv}: {live_in_text(out + err)}"
            assert "Traceback" not in err
            code, document = self.go([*argv, "--data", data] if argv[0] not in ("describe", "template") else argv, ok=(0, 2, 3))
        return data


class Fuzz(unittest.TestCase):
    @classmethod
    def tearDownClass(cls):
        total = sum(SHARES.values()) or 1
        sys.stderr.write("fuzz exit shares: " + ", ".join(f"{k}: {v} ({100 * v // total}%)" for k, v in sorted(SHARES.items())) + f" of {total}\n")

    def test_seeds(self):
        for seed in range(START, START + SEEDS):
            with self.subTest(seed=seed):
                first, second = tmp(), tmp()
                try:
                    a, b = Run(seed), Run(seed)
                    da = a.drive(first)
                    db = b.drive(second)
                    self.assertEqual(a.outputs, b.outputs, f"seed {seed}: not the same bytes")
                    self.assertEqual(bytes_of(da), bytes_of(db), f"seed {seed}: the folders differ")
                    want = derive_states(da)
                    code, listed = a.go(["list", "--data", da, "--limit", "200"], ok=(0, 3))
                    shown = {r["id"]: r["state"] for r in listed["data"]["items"] if r["kind"] != "decision"}
                    for key, state in want.items():
                        if key in shown:
                            self.assertEqual(shown[key], state, f"seed {seed}: {key}")
                finally:
                    release(first)
                    release(second)

    def test_the_scan_can_fail_a_library_with_the_defanging_taken_out(self):
        """The independent scan is not a rubber stamp: with the rule and the output guard disabled, a seed fails it."""
        from unittest import mock
        from dissectlib import contract, defang
        failed = 0
        with mock.patch.object(contract, "final", lambda d: d), mock.patch.object(defang, "apply", lambda kind, value: value), \
                mock.patch.object(defang, "prose", lambda value: value), mock.patch.object(defang, "indicator", lambda kind, value: (kind, value, False)):
            for seed in range(START, START + 6):
                root = tmp()
                try:
                    Run(seed).drive(root)
                except AssertionError:
                    failed += 1
                finally:
                    release(root)
        self.assertGreaterEqual(failed, 4)

    def test_hand_damaged_stored_files_never_give_a_traceback(self):
        """Every key of every shipped example file, set to junk in turn (a person edited a file by hand): every read is served, exit 0 or 3."""
        from .support import EXAMPLES, replace_tree
        rng = random.Random(3)
        work = tmp()
        try:
            junk = [None, 5, True, "x", "", [], {}, [1, "a", None], {"a": [1]}, 2.5, "[withheld: x]", ["a"] * 300, "\u202e" + "x" * 2000]
            targets = [p for sub in ("plans", "labels", "records", "decisions") for p in sorted((EXAMPLES / sub).iterdir())]
            for number in range(int(os.environ.get("DISSECT_FUZZ_DAMAGE", "100"))):
                path = rng.choice(targets)
                data = work / f"d{number % 3}"
                replace_tree(EXAMPLES, data)
                doc = json.loads((data / path.relative_to(EXAMPLES)).read_text(encoding="utf-8"))
                for key in rng.sample(sorted(doc), min(len(doc), rng.randint(1, 3))):
                    doc[key] = rng.choice(junk)
                if rng.random() < 0.2 and isinstance(doc.get("sample"), dict):
                    doc["sample"][rng.choice(["sha256", "size", "file_kind"])] = rng.choice(junk)
                if rng.random() < 0.3 and isinstance(doc.get("indicators"), list) and doc["indicators"]:
                    doc["indicators"][0] = rng.choice(junk + [{"type": rng.choice(junk) if False else "url", "value": rng.choice(junk)}])
                (data / path.relative_to(EXAMPLES)).write_text(json.dumps(doc, allow_nan=False) if all(not isinstance(v, float) for v in doc.values()) else json.dumps(doc), encoding="utf-8")
                for argv in (["list"], ["gaps", "--as-of", "2026-06-01"], ["export", "--for", "detect"], ["get", path.stem.split("@")[0]], ["get", "ANL-0002"]):
                    code, document, err = inproc([*argv, "--data", data, *SNAPS_TWO])
                    self.assertIn(code, (0, 2, 3), (number, argv, str(document)[:300]))
                    self.assertNotIn("Traceback", err, (number, argv))
                    if document.get("ok") is False:
                        self.assertNotEqual(document["error"]["code"], "internal", (number, argv))
                code, out, err = text_run(["catalogue", "--data", data])
                self.assertIn(code, (0, 3))
                self.assertNotIn("Traceback", err)
        finally:
            release(work)

    def test_the_arguments_alone_never_give_a_traceback(self):
        rng = random.Random(99)
        for _ in range(200):
            argv = randomrec.argv_noise(rng)
            code, out, err = text_run(argv)
            self.assertIn(code, (0, 2, 3), argv)
            self.assertNotIn("Traceback", err)
            self.assertEqual(live_in_text(out + err), [], argv)


if __name__ == "__main__":
    unittest.main()

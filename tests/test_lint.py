"""The checker (dissectlib/lint.py) against a hand-built clean folder and one-break mutations of it, one per invariant.

Every live-looking input is built here by concatenation, so this file holds no live form."""
import contextlib
import copy
import io
import json
import os
import unittest

from dissectlib import lint
from . import lintdata as L

H = "ht" + "tp"
HS = "ht" + "tps"
F = "f" + "tp"
SEP = ":" + "//"
AT = "@"
DOT = "."


class Base(unittest.TestCase):
    def setUp(self):
        self.count = 0
        self.root = L.temp_folder(self)

    def folder(self, recs):
        self.count += 1
        path = os.path.join(self.root, f"f{self.count}")
        L.write(path, recs)
        return path

    def lint(self, recs, cats=(), as_of=None):
        return lint.check_folder(self.folder(recs), cats, as_of)

    def snap(self, items):
        self.count += 1
        path = os.path.join(self.root, f"s{self.count}.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(L.snapshot(items), fh)
        return path


def codes(lines):
    return {x.split(" ", 1)[0] for x in lines}


def ed(sub, stem, fn, reseal=True):
    return lambda recs: L.mutated(recs, sub, stem, fn, reseal)


def setk(key, value):
    return lambda r: r.__setitem__(key, value)


def delk(key):
    return lambda r: r.pop(key)


def ind0(fn):
    return lambda r: fn(r["indicators"][0])


class Clean(Base):
    def test_the_clean_folder_has_no_problem_and_the_notes_it_should(self):
        problems, notes = self.lint(L.records())
        self.assertEqual(problems, [])
        self.assertEqual(codes(notes), {"S10", "S53", "S55"})
        self.assertEqual(len(notes), 4, notes)

    def test_states_of_the_clean_folder(self):
        self.assertEqual(lint.derive_states(self.folder(L.records())), L.EXPECTED_STATES)

    def test_gaps_of_the_clean_folder_are_exactly_the_ones_built_in(self):
        got = {(d["id"], d["gap"]) for d in lint.derive_gaps(self.folder(L.records()))}
        self.assertEqual(got, L.EXPECTED_GAPS)

    def test_a_folder_that_is_not_there_cannot_be_read(self):
        for fn in (lint.check_folder, lint.derive_states, lint.derive_gaps):
            with self.assertRaises(lint.FolderUnreadable):
                fn(os.path.join(self.root, "nothing"))

    def test_an_empty_folder_is_noted_not_refused(self):
        os.makedirs(os.path.join(self.root, "empty"))
        problems, notes = lint.check_folder(os.path.join(self.root, "empty"))
        self.assertEqual((problems, len(notes)), ([], 1))


def live_for(t):
    return {"domain": "example" + DOT + "invalid", "url": H + SEP + "x[.]invalid", "address": "198" + DOT + "51[.]100[.]7",
            "email": "u" + AT + "example[.]org", "file-hash": "zz", "file-name": "a" + AT + "b",
            "path": F + SEP + "x", "registry-key": "k" + AT + "x", "mutex": H.upper() + SEP + "y",
            "text": "see " + HS + SEP + "x", "no-such-type": "a" + AT + "b"}[t]


def _cases():
    c = []
    add = lambda name, fn, code, kind="hard": c.append((name, fn, code, kind))
    # S01 to S04: IDs
    add("S01 plan id shape", ed("plans", "fk.script@2", setk("id", "fk.Script")), "S01")
    add("S01 plan id vs file name", ed("plans", "fk.script@2", setk("id", "fk.other")), "S01")
    add("S01 plan id too long", lambda r: _rename(r, "plans", "fk.archive@1", "fk." + "a" * 40), "S01")
    add("S01 duplicate plan version", lambda r: _copy(r, "plans", "fk.script@1", "fk.script"), "S01")
    add("S01 version in the file name is zero", lambda r: _rename_stem(r, "plans", "fk.script@1", "fk.script@0"), "S01")
    add("S01 version key differs from the name", ed("plans", "fk.script@2", setk("version", 3)), "S01")
    add("S01 version key is not an integer", ed("plans", "fk.script@2", setk("version", "2")), "S01")
    add("S02 label id shape", ed("labels", "cap.persistence@1", setk("id", "cap.Persistence")), "S02")
    add("S02 label prefix", ed("labels", "fam.fakefamily@1", setk("id", "xyz.fakefamily")), "S02")
    add("S03 record id shape", ed("records", "ANL-0001", setk("id", "ANL-1")), "S03")
    add("S03 record id vs file name", ed("records", "ANL-0001", setk("id", "ANL-0010")), "S03")
    add("S04 decision id shape", ed("decisions", "DEC-0001", setk("id", "D1")), "S04")
    add("S04 decision id vs file name", ed("decisions", "DEC-0001", setk("id", "DEC-0099")), "S04")
    # S05 to S07: hashes
    add("S05 plan content changed", ed("plans", "fk.archive@1", setk("title", "Another title"), False), "S05")
    add("S05 plan hash zeroed", ed("plans", "fk.archive@1", setk("content_hash", "0" * 64), False), "S05")
    add("S05 plan hash missing", ed("plans", "fk.archive@1", delk("content_hash"), False), "S05")
    add("S05 plan hash upper case", ed("plans", "fk.archive@1", lambda r: r.__setitem__("content_hash", r["content_hash"].upper()), False), "S05")
    add("S05 plan step changed", ed("plans", "fk.archive@1", lambda r: r["inspect"][0].__setitem__("text", "x"), False), "S05")
    add("S06 label content changed", ed("labels", "kind.archive@1", setk("definition", "something else"), False), "S06")
    add("S06 label hash short", ed("labels", "kind.archive@1", setk("content_hash", "ab"), False), "S06")
    add("S07 record content changed", ed("records", "ANL-0001", setk("by", "Someone Else"), False), "S07")
    add("S07 record hash includes a stored gap list only if defined", ed("records", "ANL-0001", lambda r: r["findings"].pop(), False), "S07")
    add("S07 hash over a hand-made rule: content_hash included", lambda r: _hash_with_itself(r), "S07")
    # S08: computed fields
    for sub, stem in (("plans", "fk.archive@1"), ("labels", "kind.archive@1"), ("records", "ANL-0008"),
                      ("decisions", "DEC-0001")):
        for word in ("state", "trust_status", "stale", "suggested", "gaps"):
            add(f"S08 {sub} holds {word}", ed(sub, stem, setk(word, "x")), "S08")
    add("S08 nested computed field", ed("records", "ANL-0001", lambda r: r["indicators"][0].__setitem__("state", 1)), "S08")
    add("S08 in a plan step", ed("plans", "fk.archive@1", lambda r: r["identify"][0].__setitem__("state", "accepted-stated")), "S08")
    # S10, S12, S54: decisions
    add("S10 stale decision", ed("records", "ANL-0008", setk("by", "Analyst Two")), "S10", "note")
    add("S10 decision hash is not hex", ed("decisions", "DEC-0001", setk("target_sha256", "xyz"), False), "SCHEMA")
    add("S12 decision without by", ed("decisions", "DEC-0001", delk("by"), False), "S12")
    add("S12 decision blank by", ed("decisions", "DEC-0001", setk("by", "  "), False), "SCHEMA")
    add("S12 decision without date", ed("decisions", "DEC-0001", delk("date"), False), "S12")
    add("S12 reject without reason", ed("decisions", "DEC-0002", setk("reason", None), False), "S12")
    add("S12 reject blank reason", ed("decisions", "DEC-0002", setk("reason", " "), False), "S12")
    add("S21 decision date shape", ed("decisions", "DEC-0001", setk("date", "01/12/2026"), False), "SCHEMA")
    add("S21 decision date a time", ed("decisions", "DEC-0001", setk("date", "2026-12-01T10:00:00Z"), False), "SCHEMA")
    add("S21 decision impossible date", ed("decisions", "DEC-0001", setk("date", "2026-02-30"), False), "SCHEMA")
    add("S21 created bad", ed("records", "ANL-0001", setk("created", "2026-1-2")), "S21")
    add("S21 plan created a time", ed("plans", "fk.archive@1", setk("created", "2026-11-01T00:00:00Z")), "S21")
    add("S54 decision names a missing record", ed("decisions", "DEC-0001", setk("target", "ANL-0099"), False), "S54")
    add("S54 decision names a missing plan version", ed("decisions", "DEC-0004", setk("target", "fk.native-executable@7"), False), "S54")
    add("S54 decision names a decision", ed("decisions", "DEC-0001", setk("target", "DEC-0002"), False), "S54")
    add("S54 decision names nothing shaped", ed("decisions", "DEC-0001", setk("target", "something"), False), "S54")
    add("S54 decision names a record with a version", ed("decisions", "DEC-0001", setk("target", "ANL-0001@1"), False), "S54")
    add("S54 record replaces itself", ed("records", "ANL-0004", setk("replaces", "ANL-0004")), "S54")
    add("S54 replaces cycle", ed("records", "ANL-0004", setk("replaces", "ANL-0006")), "S54")
    add("S54 plan version replaces a later one", ed("plans", "fk.script@1", setk("replaces", "fk.script@2")), "S54")
    add("S54 plan replaces itself", ed("plans", "fk.archive@1", setk("replaces", "fk.archive@1")), "S54")
    add("S53 replaces a missing record is a note", ed("records", "ANL-0001", setk("replaces", "ANL-0077")), "S53", "note")
    add("S53 plan replaces a missing plan is a note", ed("plans", "fk.archive@1", setk("replaces", "fk.nothing")), "S53", "note")
    # S35, S57, S31, S55, S59
    add("S57 gap note wording", ed("records", "ANL-0001", setk("gap_notes", ["be afraid"])), "S57", "note")
    add("S31 by_model absent without a default row", ed("records", "ANL-0005", setk("defaults", [])), "S31", "note")
    add("S55 unknown indicator type", ed("records", "ANL-0001", ind0(setk("type", "ja3"))), "S55", "note")
    add("S55 unknown confidence word", ed("records", "ANL-0001", ind0(setk("confidence", "certain"))), "S55", "note")
    add("S55 missing confidence", ed("records", "ANL-0001", ind0(delk("confidence"))), "S55", "note")
    add("S55 unknown finding section", ed("records", "ANL-0001", lambda r: r["findings"][0].__setitem__("section", "dance")), "S55", "note")
    add("S55 classification confidence word", ed("records", "ANL-0001", lambda r: r["classification"].__setitem__("confidence", "sure")), "S55", "note")
    add("S55 unknown decision word", ed("decisions", "DEC-0001", setk("decision", "approved"), False), "S55", "note")
    add("S55 plan_ref without a version", ed("records", "ANL-0001", setk("plan_ref", "fk.native-executable")), "S55", "note")
    add("S55 plan_ref of no shape", ed("records", "ANL-0001", setk("plan_ref", "whatever")), "S55", "note")
    add("S55 a label of no shape", ed("records", "ANL-0001", lambda r: r["classification"]["labels"].append("odd")), "S55", "note")
    add("S55 a type known only by another case", ed("records", "ANL-0001", ind0(setk("type", "Domain"))), "S55", "note")
    add("S59 text imitates the placeholder", ed("records", "ANL-0001", lambda r: r["findings"][0].__setitem__("text", "[withheld: nothing in particular]")), "S59", "note")
    add("S59 placeholder inside other text", ed("records", "ANL-0001", lambda r: r["findings"][0].__setitem__("text", "ok [withheld: wipe] ok")), "S59", "note")
    add("NOTE unknown key", ed("records", "ANL-0001", setk("colour", "red")), "NOTE", "note")
    add("NOTE unknown key in a step", ed("plans", "fk.archive@1", lambda r: r["identify"][0].__setitem__("colour", "red")), "NOTE", "note")
    add("NOTE a file that is not a record file", lambda r: _extra_file(r), "NOTE", "note")
    add("S41 a step reads like a command line", ed("plans", "fk.archive@1", lambda r: r["identify"][0].__setitem__("text", "Run it with --verbose and look")), "S41", "note")
    # S17, S32: text
    add("S32 control character", ed("records", "ANL-0001", setk("by", "A.\x07 B")), "S32")
    add("S32 format character", ed("records", "ANL-0001", setk("by", "A.​ B")), "S32")
    add("S32 tab", ed("records", "ANL-0001", lambda r: r["findings"][0].__setitem__("text", "a\tb")), "S32")
    add("S32 line feed", ed("records", "ANL-0001", lambda r: r["findings"][0].__setitem__("text", "a\nb")), "S32")
    add("S32 in a plan step", ed("plans", "fk.archive@1", lambda r: r["identify"][0].__setitem__("text", "a\nb")), "S32")
    add("S32 in a decision reason", ed("decisions", "DEC-0002", setk("reason", "a\tb"), False), "S32")
    add("S17 text not folded", ed("records", "ANL-0001", setk("by", "A   B")), "S17", "note")
    add("S17 text over the cap", ed("records", "ANL-0001", lambda r: r["findings"][0].__setitem__("text", "x" * 1001)), "S17", "note")
    add("S37 a float", ed("records", "ANL-0001", lambda r: r["sample"].__setitem__("size", 4096.5)), "S37")
    add("S37 a float that is whole", ed("records", "ANL-0001", lambda r: r["sample"].__setitem__("size", 4096.0)), "S37")
    add("S37 a float deep in a plan", ed("plans", "fk.archive@1", lambda r: r["identify"][0].__setitem__("record", 0.5)), "SCHEMA")
    # S40: a sample is hash, size and kind only
    for key in ("path", "bytes", "content", "base64", "url", "location", "payload"):
        add(f"S40 sample holds {key}", ed("records", "ANL-0001", lambda r, key=key: r["sample"].__setitem__(key, "x")), "S40")
        add(f"S40 record holds {key}", ed("records", "ANL-0001", lambda r, key=key: r.__setitem__(key, "x")), "S40")
        add(f"S40 an indicator holds {key}", ed("records", "ANL-0001", ind0(lambda i, key=key: i.__setitem__(key, "x"))), "S40")
    add("S40 sample holds any other key", ed("records", "ANL-0001", lambda r: r["sample"].__setitem__("family", "x")), "S40")
    add("S40 sample holds mixed-case Path", ed("records", "ANL-0001", lambda r: r["sample"].__setitem__("Path", "x")), "S40")
    add("S40 embedded holds a path", ed("records", "ANL-0001", lambda r: r["embedded"][0].__setitem__("path", "x")), "S40")
    add("S40 embedded holds any other key", ed("records", "ANL-0001", lambda r: r["embedded"][0].__setitem__("kind", "x")), "S40")
    add("S40 a plan step holds a content key", ed("plans", "fk.archive@1", lambda r: r["identify"][0].__setitem__("content", "x")), "S40")
    add("S40 classification holds bytes", ed("records", "ANL-0001", lambda r: r["classification"].__setitem__("bytes", "x")), "S40")
    # sample and embedded shapes
    add("sample sha256 upper case", ed("records", "ANL-0001", lambda r: r["sample"].__setitem__("sha256", r["sample"]["sha256"].upper())), "SCHEMA")
    add("sample sha256 short", ed("records", "ANL-0001", lambda r: r["sample"].__setitem__("sha256", "ab")), "SCHEMA")
    add("sample size negative", ed("records", "ANL-0001", lambda r: r["sample"].__setitem__("size", -1)), "SCHEMA")
    add("sample size a bool", ed("records", "ANL-0001", lambda r: r["sample"].__setitem__("size", True)), "SCHEMA")
    add("sample size a text", ed("records", "ANL-0001", lambda r: r["sample"].__setitem__("size", "10")), "SCHEMA")
    add("sample file kind of no shape", ed("records", "ANL-0001", lambda r: r["sample"].__setitem__("file_kind", "pe32")), "SCHEMA")
    add("sample file kind is a capability", ed("records", "ANL-0001", lambda r: r["sample"].__setitem__("file_kind", "cap.persistence")), "SCHEMA")
    add("sample hash of no shape", ed("records", "ANL-0001", lambda r: r["sample"].__setitem__("sha256", "zz")), "SCHEMA")
    add("sample is a list", ed("records", "ANL-0001", setk("sample", [])), "SCHEMA")
    add("embedded sha256 bad", ed("records", "ANL-0001", lambda r: r["embedded"][0].__setitem__("sha256", "zz")), "SCHEMA")
    add("embedded size bad", ed("records", "ANL-0001", lambda r: r["embedded"][0].__setitem__("size", -3)), "SCHEMA")
    add("embedded item not a table", ed("records", "ANL-0001", setk("embedded", ["x"])), "SCHEMA")
    # S41 (the owner's ruling of 2026-12-08): a step that is not read-only is no problem; a stored gate is, and so is a dropped one
    for key in ("gate", "gated"):
        add(f"S61 a stored {key} on a step", ed("plans", "fk.archive@1", lambda r, k=key: r["inspect"][0].__setitem__(k, "approve")), "S61")
    add("an action_effect that is not text", ed("plans", "fk.archive@1", lambda r: r["inspect"][0].__setitem__("action_effect", 5)), "SCHEMA")
    add("a section that is not a list", ed("plans", "fk.archive@1", setk("study", "x")), "SCHEMA")
    add("a step that is not a table", ed("plans", "fk.archive@1", setk("study", ["x"])), "SCHEMA")
    add("a step without text", ed("plans", "fk.archive@1", lambda r: r["study"][0].pop("text")), "SCHEMA")
    add("a stop condition that is a number", ed("plans", "fk.archive@1", lambda r: r["study"][0].__setitem__("stop_condition", 3)), "SCHEMA")
    # S42: a live form, one per type, and in free text
    for t in ("domain", "url", "address", "email", "file-hash", "file-name", "path", "registry-key", "mutex", "text",
              "no-such-type"):
        add(f"S42 live {t}", ed("records", "ANL-0001", ind0(lambda i, t=t: i.update(type=t, value=live_for(t)))), "S42")
    add("S42 live value of a type known by another case", ed("records", "ANL-0001", ind0(lambda i: i.update(type="DOMAIN", value="example" + DOT + "invalid"))), "S42")
    add("S42 one bare dot among defanged ones", ed("records", "ANL-0001", ind0(lambda i: i.update(type="domain", value="a[.]b" + DOT + "c"))), "S42")
    add("S42 a dot in a url path", ed("records", "ANL-0001", ind0(lambda i: i.update(type="url", value="hxxps://example[.]invalid/a" + DOT + "b"))), "S42")
    add("S42 a hash of the wrong length", ed("records", "ANL-0001", ind0(lambda i: i.update(type="file-hash", value="ab" * 5))), "S42")
    add("S42 a full-width dot", ed("records", "ANL-0001", ind0(lambda i: i.update(type="domain", value="example．invalid"))), "S42")
    add("S42 live scheme in a finding", ed("records", "ANL-0001", lambda r: r["findings"][0].__setitem__("text", "go to " + H + SEP + "x[.]invalid")), "S42")
    add("S42 upper-case scheme in a finding", ed("records", "ANL-0001", lambda r: r["findings"][0].__setitem__("text", "go " + HS.upper() + SEP + "x")), "S42")
    add("S42 bare at-sign in a finding", ed("records", "ANL-0001", lambda r: r["findings"][0].__setitem__("text", "mail a" + AT + "b")), "S42")
    add("S42 live found_in", ed("records", "ANL-0001", ind0(lambda i: i.__setitem__("found_in", "see " + F + SEP + "x"))), "S42")
    add("S42 bare at-sign in found_in", ed("records", "ANL-0001", ind0(lambda i: i.__setitem__("found_in", "a" + AT + "b"))), "S42")
    add("S42 live scheme in a plan step", ed("plans", "fk.archive@1", lambda r: r["identify"][0].__setitem__("text", "see " + H + SEP + "x")), "S42")
    add("S42 live in a label definition", ed("labels", "kind.archive@1", setk("definition", "a" + AT + "b")), "S42")
    add("S42 live in the author", ed("records", "ANL-0001", setk("by", "a" + AT + "b")), "S42")
    add("S42 live in a decision reason", ed("decisions", "DEC-0002", setk("reason", "see " + H + SEP + "x"), False), "S42")
    # types of values
    add("indicator value not a text", ed("records", "ANL-0001", ind0(setk("value", 7))), "SCHEMA")
    add("indicator type not a text", ed("records", "ANL-0001", ind0(setk("type", 7))), "SCHEMA")
    add("indicator confidence not a text", ed("records", "ANL-0001", ind0(setk("confidence", 3))), "SCHEMA")
    add("indicator not a table", ed("records", "ANL-0001", setk("indicators", ["x"])), "SCHEMA")
    add("finding not a table", ed("records", "ANL-0001", setk("findings", ["x"])), "SCHEMA")
    add("finding without text", ed("records", "ANL-0001", lambda r: r["findings"][0].pop("text")), "SCHEMA")
    add("classification not a table", ed("records", "ANL-0001", setk("classification", "x")), "SCHEMA")
    add("classification labels not a list", ed("records", "ANL-0001", lambda r: r["classification"].__setitem__("labels", "x")), "SCHEMA")
    add("by_model not a bool", ed("records", "ANL-0001", setk("by_model", "yes")), "SCHEMA")
    add("by not a text", ed("records", "ANL-0001", setk("by", 3)), "SCHEMA")
    add("defaults not a list of texts", ed("records", "ANL-0001", setk("defaults", [1])), "SCHEMA")
    add("a wrong schema word", ed("records", "ANL-0001", setk("schema", "dissect-record/2")), "SCHEMA")
    add("a missing schema", ed("records", "ANL-0001", delk("schema")), "SCHEMA")
    add("references not a list", ed("plans", "fk.archive@1", setk("references", "x")), "SCHEMA")
    add("a title that is a list", ed("plans", "fk.archive@1", setk("title", [])), "SCHEMA")
    add("a label techniques not a list", ed("labels", "kind.archive@1", setk("techniques", "T1")), "SCHEMA")
    return c


def _rename(recs, sub, stem, new_id):
    out = copy.deepcopy(recs)
    rec = out[sub].pop(stem)
    rec["id"] = new_id
    L.seal(rec, L.KIND_OF_SUB[sub])
    out[sub][new_id + "@1"] = rec
    return out


def _rename_stem(recs, sub, stem, new_stem):
    out = copy.deepcopy(recs)
    out[sub][new_stem] = out[sub].pop(stem)
    return out


def _copy(recs, sub, stem, new_stem):
    out = copy.deepcopy(recs)
    out[sub][new_stem] = copy.deepcopy(out[sub][stem])
    return out


def _hash_with_itself(recs):
    out = copy.deepcopy(recs)
    rec = out["records"]["ANL-0008"]
    rec["content_hash"] = L.sha({k: v for k, v in rec.items() if k in L.DEFINED["record"] + ("content_hash",)})
    return out


def _extra_file(recs):
    out = copy.deepcopy(recs)
    out["records"]["notes.txt"] = {"a": 1}
    return out


class OneBreak(Base):
    def test_every_invariant_fires_on_its_wrong_folder(self):
        n = 0
        for name, fn, code, kind in _cases():
            with self.subTest(name):
                recs = fn(L.records())
                if name.startswith("NOTE a file"):
                    path = self.folder(L.records())
                    with open(os.path.join(path, "records", "notes.txt"), "w") as fh:
                        fh.write("x")
                    problems, notes = lint.check_folder(path)
                else:
                    problems, notes = self.lint(recs)
                got = problems if kind == "hard" else notes
                self.assertIn(code, codes(got), (problems, notes))
                if kind == "note":
                    self.assertEqual(problems, [], problems)
                n += 1
        self.assertGreater(n, 150)

    def test_a_single_break_does_not_spread(self):
        # the resealed one-break mutations of a record leave the rest of the folder without a problem of their own
        for name, fn, code, kind in _cases():
            if kind != "hard" or code in ("S05", "S06", "S07", "S01", "S02", "S03", "S04"):
                continue
            with self.subTest(name):
                problems, _ = self.lint(fn(L.records()))
                self.assertEqual(codes(problems) - {code, "SCHEMA", "S40", "S08", "S32", "S42", "S37", "S12", "S21", "S10",
                                                    "S54", "S41"}, set(), problems)


class Versions(Base):
    def test_a_file_name_without_a_version_is_version_one(self):
        recs = L.records()
        recs["plans"]["fk.archive"] = recs["plans"].pop("fk.archive@1")
        problems, _ = self.lint(recs)
        self.assertEqual(problems, [])
        self.assertIn("fk.archive@1", lint.derive_states(self.folder(recs)))

    def test_a_version_key_alone_names_the_version(self):
        recs = L.records()
        rec = recs["plans"].pop("fk.archive@1")
        rec["version"] = 4
        L.seal(rec, "plan")
        recs["plans"]["fk.archive"] = rec
        self.assertEqual(self.lint(recs)[0], [])
        self.assertIn("fk.archive@4", lint.derive_states(self.folder(recs)))

    def test_the_highest_version_is_live_and_a_lower_one_superseded(self):
        s = lint.derive_states(self.folder(L.records()))
        self.assertEqual((s["fk.script@1"], s["fk.script@2"]), ("superseded", "draft"))

    def test_a_decision_on_a_bare_id_binds_the_highest_version(self):
        recs = L.records()
        recs["decisions"]["DEC-0012"] = L.decision(12, "fk.script", L.whole_hash(recs["plans"]["fk.script@2"], "plan"),
                                                   "accept")
        s = lint.derive_states(self.folder(recs))
        self.assertEqual(s["fk.script@2"], "accepted-stated")
        problems, notes = self.lint(recs)
        self.assertEqual(problems, [])
        self.assertTrue(any("names no version" in n for n in notes))

    def test_a_plan_that_replaces_another_id_supersedes_it(self):
        recs = L.records()
        recs["plans"]["fk.archive@1"] = L.plan("archive", "Archive", "A file that holds other files.",
                                               L.full_sections("archive", "maximum 3 embedded files"),
                                               replaces="fk.script")
        s = lint.derive_states(self.folder(recs))
        self.assertEqual((s["fk.script@1"], s["fk.script@2"]), ("superseded", "superseded"))


class States(Base):
    def states(self, recs):
        return lint.derive_states(self.folder(recs))

    def test_the_later_date_wins_then_the_higher_number(self):
        s = self.states(L.records())
        self.assertEqual(s["ANL-0002"], "accepted-stated")   # same date: DEC-0010 beats DEC-0002
        self.assertEqual(s["ANL-0007"], "rejected-stated")   # a later date beats an earlier one

    def test_a_decision_with_a_lower_number_and_a_later_date_wins(self):
        recs = L.records()
        recs["decisions"]["DEC-0002"]["date"] = "2026-12-09"
        self.assertEqual(self.states(recs)["ANL-0002"], "rejected-stated")

    def test_a_stale_decision_counts_for_nothing(self):
        self.assertEqual(self.states(L.records())["ANL-0008"], "draft")

    def test_a_record_changed_after_its_decision_is_draft_again(self):
        recs = L.mutated(L.records(), "records", "ANL-0001", setk("by", "Analyst Two"))
        self.assertEqual(self.states(recs)["ANL-0001"], "draft")

    def test_a_models_record_is_suggested_whatever_a_decision_says(self):
        s = self.states(L.records())
        self.assertEqual(s["ANL-0003"], "suggested")

    def test_a_hand_added_key_cannot_raise_a_state(self):
        recs = L.records()
        recs["records"]["ANL-0008"]["review"] = "approved"
        self.assertEqual(self.states(recs)["ANL-0008"], "draft")

    def test_a_key_the_schema_does_not_define_changes_neither_hash(self):
        recs = L.records()
        recs["records"]["ANL-0001"]["colour"] = "red"
        problems, _ = self.lint(recs)
        self.assertEqual(problems, [])
        self.assertEqual(self.states(recs)["ANL-0001"], "accepted-stated")

    def test_a_replaced_record_is_superseded(self):
        s = self.states(L.records())
        self.assertEqual((s["ANL-0004"], s["ANL-0006"]), ("superseded", "draft"))

    def test_the_states_are_only_the_words_of_the_decisions(self):
        self.assertTrue(set(self.states(L.records()).values()) <= {"draft", "accepted-stated", "rejected-stated",
                                                                   "superseded", "suggested"})

    def test_a_plan_or_label_is_never_suggested(self):
        for k, v in self.states(L.records()).items():
            if not k.startswith("ANL"):
                self.assertNotEqual(v, "suggested", k)


class Gaps(Base):
    def gaps(self, recs):
        return {(d["id"], d["gap"]) for d in lint.derive_gaps(self.folder(recs))}

    def test_every_gap_of_the_decisions_appears_with_its_exact_wording(self):
        wanted = ["plan section study has no step", "step in section deconstruct has no stop condition",
                  "record follows no stored plan", "record follows superseded plan version",
                  "classification has no would_change", "label cap.unknown-thing used but not stored",
                  "technique T12 has unknown shape", "indicator confidence not stated, read as low"]
        have = {g for _, g in self.gaps(L.records())}
        for w in wanted:
            self.assertIn(w, have)

    def test_a_gap_goes_away_when_the_thing_is_given(self):
        recs = L.mutated(L.records(), "plans", "fk.script@2", lambda r: r.__setitem__("study", [L.step("Read it in words.")]))
        self.assertNotIn(("fk.script@2", "plan section study has no step"), self.gaps(recs))
        recs = L.mutated(L.records(), "plans", "fk.script@2",
                         lambda r: r["deconstruct"][0].__setitem__("stop_condition", "maximum nesting depth of 3"))
        self.assertNotIn(("fk.script@2", "step in section deconstruct has no stop condition"), self.gaps(recs))

    def test_a_blank_stop_condition_is_a_gap(self):
        recs = L.mutated(L.records(), "plans", "fk.archive@1", lambda r: r["deconstruct"][0].__setitem__("stop_condition", " "))
        self.assertIn(("fk.archive@1", "step in section deconstruct has no stop condition"), self.gaps(recs))

    def test_a_step_that_says_it_takes_something_apart_in_another_section_needs_a_stop_condition(self):
        recs = L.mutated(L.records(), "plans", "fk.archive@1", lambda r: r["study"][0].__setitem__("takes_apart", True))
        self.assertIn(("fk.archive@1", "step in section study has no stop condition"), self.gaps(recs))

    def test_a_gap_is_never_a_problem_and_never_a_note_of_the_check(self):
        problems, notes = self.lint(L.records())
        for line in problems + notes:
            self.assertNotIn("has no stop condition", line)
            self.assertNotIn("used but not stored", line)

    def test_a_record_naming_a_stored_current_plan_has_no_plan_gap(self):
        self.assertNotIn(("ANL-0001", "record follows no stored plan"), self.gaps(L.records()))
        self.assertNotIn(("ANL-0001", "record follows superseded plan version"), self.gaps(L.records()))

    def test_a_record_that_names_a_plan_not_stored_follows_no_stored_plan(self):
        recs = L.mutated(L.records(), "records", "ANL-0001", setk("plan_ref", "fk.nothing@1"))
        self.assertIn(("ANL-0001", "record follows no stored plan"), self.gaps(recs))

    def test_a_missing_confidence_and_would_change_and_label_gaps_clear(self):
        recs = L.mutated(L.records(), "records", "ANL-0002", lambda r: (
            r["indicators"][0].__setitem__("confidence", "low"),
            r["classification"].update(would_change="one thing", labels=["cap.persistence"], techniques=["T1547"])))
        have = {g for i, g in self.gaps(recs) if i == "ANL-0002"}
        self.assertEqual(have, {"record follows superseded plan version"})

    def test_a_label_in_the_taxonomy_is_not_a_gap(self):
        self.assertNotIn(("ANL-0001", "label cap.persistence used but not stored"), self.gaps(L.records()))

    def test_title_and_proposal_and_definition_gaps(self):
        recs = L.mutated(L.records(), "plans", "fk.archive@1", delk("title"))
        self.assertIn(("fk.archive@1", "title not stated"), self.gaps(recs))
        recs = L.mutated(L.records(), "labels", "kind.archive@1", lambda r: (r.pop("definition"), r.pop("proposal")))
        got = self.gaps(recs)
        self.assertIn(("kind.archive@1", "definition not stated"), got)
        self.assertIn(("kind.archive@1", "proposal not stated"), got)

    def test_a_reference_to_a_record_not_stored_is_a_gap_and_not_a_problem(self):
        recs = L.mutated(L.records(), "plans", "fk.archive@1", setk("references", ["cap.nowhere", "fk.nothing"]))
        got = self.gaps(recs)
        self.assertIn(("fk.archive@1", "references of fk.archive version 1 names missing label cap.nowhere"), got)
        self.assertIn(("fk.archive@1", "references of fk.archive version 1 names missing plan fk.nothing"), got)
        self.assertEqual(self.lint(recs)[0], [])

    def test_a_file_kind_that_is_not_stored_is_a_gap(self):
        recs = L.mutated(L.records(), "records", "ANL-0001", lambda r: r["sample"].__setitem__("file_kind", "kind.nowhere"))
        self.assertIn(("ANL-0001", "file_kind of ANL-0001 names missing label kind.nowhere"), self.gaps(recs))


class ReferenceChecks(Base):
    def rows(self, checked, sha):
        return {"reference": "hunt:T1053.005", "checked": checked, "catalogue": L.CATALOGUE if checked else None,
                "item_sha256": sha if checked else None, "reason": None if checked else "references: not checked (no catalogue for hunt)"}

    def recs(self, row):
        return L.mutated(L.records(), "plans", "fk.portable-document@1", setk("reference_checks", [row]))

    def test_a_checked_row_with_its_snapshot_is_clean(self):
        s = L.sha("item")
        problems, notes = self.lint(self.recs(self.rows(True, s)), [self.snap({"T1053.005": s})])
        self.assertEqual(problems, [])
        self.assertFalse([n for n in notes if "stale: the item" in n])

    def test_a_changed_item_is_a_stale_note(self):
        s = L.sha("item")
        problems, notes = self.lint(self.recs(self.rows(True, s)), [self.snap({"T1053.005": L.sha("other")})])
        self.assertEqual(problems, [])
        self.assertTrue([n for n in notes if "stale" in n])

    def test_an_item_gone_from_the_snapshot_is_a_stale_note(self):
        problems, notes = self.lint(self.recs(self.rows(True, L.sha("item"))), [self.snap({"T1": L.sha("x")})])
        self.assertEqual(problems, [])
        self.assertTrue([n for n in notes if "no longer in the hunt catalogue" in n])

    def test_with_no_snapshot_staleness_is_not_known_and_is_said(self):
        problems, notes = self.lint(self.recs(self.rows(True, L.sha("item"))))
        self.assertEqual(problems, [])
        self.assertTrue([n for n in notes if "not known" in n])

    def test_an_unreadable_snapshot_is_a_note_and_counts_as_not_supplied(self):
        bad = os.path.join(self.root, "bad.json")
        with open(bad, "w") as fh:
            fh.write("{")
        problems, notes = self.lint(self.recs(self.rows(True, L.sha("item"))), [bad, os.path.join(self.root, "none.json")])
        self.assertEqual(problems, [])
        self.assertTrue([n for n in notes if "not readable" in n])

    def test_an_unchecked_row_is_clean(self):
        self.assertEqual(self.lint(self.recs(self.rows(False, None)))[0], [])

    def test_a_malformed_row_is_hard(self):
        for row in ({"reference": "hunt:T1"}, dict(self.rows(True, L.sha("i")), item_sha256=None),
                    dict(self.rows(False, None), item_sha256=L.sha("i")), dict(self.rows(True, L.sha("i")), checked="yes"),
                    dict(self.rows(True, L.sha("i")), extra=1), dict(self.rows(True, "zz"))):
            with self.subTest(row):
                self.assertTrue(self.lint(self.recs(row))[0])

    def test_a_row_of_a_record_and_a_label_is_read_too(self):
        recs = L.mutated(L.records(), "records", "ANL-0008", setk("reference_checks", [self.rows(True, "zz")]))
        self.assertTrue(self.lint(recs)[0])
        recs = L.mutated(L.records(), "labels", "kind.archive@1", setk("reference_checks", [self.rows(False, None)]))
        self.assertEqual(self.lint(recs)[0], [])

    def test_a_reference_check_key_is_part_of_the_hash(self):
        recs = L.mutated(L.records(), "plans", "fk.portable-document@1", lambda r: r["reference_checks"][0].__setitem__("reason", "x"), False)
        self.assertIn("S05", codes(self.lint(recs)[0]))


class Files(Base):
    def put(self, sub, name, text):
        path = self.folder(L.records())
        with open(os.path.join(path, sub, name), "w", encoding="utf-8") as fh:
            fh.write(text)
        return path

    def test_a_file_that_is_not_json_is_hard(self):
        problems, _ = lint.check_folder(self.put("records", "ANL-0020.json", "{not json"))
        self.assertIn("FILE", codes(problems))

    def test_a_file_that_is_not_an_object_is_hard(self):
        problems, _ = lint.check_folder(self.put("records", "ANL-0020.json", "[1]"))
        self.assertIn("FILE", codes(problems))

    def test_a_file_that_is_not_text_is_hard(self):
        path = self.folder(L.records())
        with open(os.path.join(path, "records", "ANL-0020.json"), "wb") as fh:
            fh.write(b"\xff\xfe\x00")
        self.assertIn("FILE", codes(lint.check_folder(path)[0]))

    def test_a_key_twice_is_hard(self):
        problems, _ = lint.check_folder(self.put("records", "ANL-0020.json", '{"a": 1, "a": 2}'))
        self.assertIn("FILE", codes(problems))

    def test_nan_is_hard(self):
        problems, _ = lint.check_folder(self.put("records", "ANL-0020.json", '{"a": NaN}'))
        self.assertIn("FILE", codes(problems))

    def test_a_file_over_the_size_cap_is_hard(self):
        problems, _ = lint.check_folder(self.put("records", "ANL-0020.json", " " * 1100000))
        self.assertIn("FILE", codes(problems))

    def test_a_record_folder_that_is_a_file_is_hard(self):
        path = self.folder({"plans": L.records()["plans"]})
        with open(os.path.join(path, "records"), "w") as fh:
            fh.write("x")
        self.assertIn("FILE", codes(lint.check_folder(path)[0]))

    def test_a_symbolic_link_is_not_followed(self):
        path = self.folder(L.records())
        os.symlink(os.path.join(path, "records", "ANL-0001.json"), os.path.join(path, "records", "ANL-0030.json"))
        self.assertIn("FILE", codes(lint.check_folder(path)[0]))

    def test_a_record_in_the_wrong_folder_has_the_wrong_schema(self):
        recs = L.records()
        recs["labels"]["ANL-0001"] = recs["records"]["ANL-0001"]
        self.assertIn("SCHEMA", codes(self.lint(recs)[0]))

    def test_the_folder_is_never_written(self):
        path = self.folder(L.records())
        before = sorted((dp, sorted(fn)) for dp, _, fn in os.walk(path))
        stat = {f: os.stat(f).st_mtime_ns for dp, _, fn in os.walk(path) for f in [os.path.join(dp, x) for x in fn]}
        lint.check_folder(path)
        lint.derive_states(path)
        lint.derive_gaps(path)
        self.assertEqual(before, sorted((dp, sorted(fn)) for dp, _, fn in os.walk(path)))
        self.assertEqual(stat, {f: os.stat(f).st_mtime_ns for f in stat})

    def test_as_of_judges_dates_and_a_bad_one_is_a_problem(self):
        problems, notes = self.lint(L.records(), as_of="2026-01-01")
        self.assertEqual(problems, [])
        self.assertTrue([n for n in notes if "after --as-of" in n])
        self.assertIn("S21", codes(self.lint(L.records(), as_of="soon")[0]))
        self.assertFalse([n for n in self.lint(L.records(), as_of="2027-01-01")[1] if "after --as-of" in n])


class Main(Base):
    def run_main(self, argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = lint.main(argv)
        return code, out.getvalue()

    def quiet(self):
        recs = L.records()
        return {"plans": {"fk.archive@1": recs["plans"]["fk.archive@1"]}, "records": {"ANL-0008": L.record(
            8, "fk.archive", "fk.archive@1")}, "labels": {}, "decisions": {}}

    def test_exit_0_when_clean(self):
        code, out = self.run_main(["--data", self.folder(self.quiet())])
        self.assertEqual(code, 0, out)

    def test_gaps_never_change_the_exit_code(self):
        recs = self.quiet()
        recs["records"]["ANL-0008"] = L.record(8, "fk.archive", None)
        code, out = self.run_main(["--data", self.folder(recs), "--json"])
        self.assertEqual(code, 0, out)
        self.assertTrue(json.loads(out)["gaps"])

    def test_exit_3_with_only_notes(self):
        code, _ = self.run_main(["--data", self.folder(L.records())])
        self.assertEqual(code, 3)

    def test_exit_1_with_a_problem(self):
        recs = L.mutated(L.records(), "records", "ANL-0001", lambda r: r["sample"].__setitem__("path", "x"))
        code, out = self.run_main(["--data", self.folder(recs), "--json"])
        self.assertEqual(code, 1)
        self.assertFalse(json.loads(out)["ok"])

    def test_exit_2_when_the_folder_cannot_be_read(self):
        code, out = self.run_main(["--data", os.path.join(self.root, "none"), "--json"])
        self.assertEqual(code, 2)
        self.assertFalse(json.loads(out)["ok"])

    def test_exit_2_for_a_bad_argument(self):
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(self.run_main(["--nonsense"])[0], 2)
            self.assertEqual(self.run_main(["--data", self.folder(self.quiet()), "--as-of", "tomorrow"])[0], 2)

    def test_the_catalogue_and_as_of_flags_are_read(self):
        s = L.sha("item")
        recs = L.mutated(L.records(), "plans", "fk.portable-document@1",
                         setk("reference_checks", [{"reference": "hunt:T1053.005", "checked": True, "catalogue": L.CATALOGUE,
                                                    "item_sha256": s, "reason": None}]))
        code, out = self.run_main(["--data", self.folder(recs), "--catalogue", self.snap({"T1053.005": L.sha("o")}),
                                   "--as-of", "2026-12-08", "--json"])
        self.assertEqual(code, 3)
        self.assertTrue([n for n in json.loads(out)["notes"] if "stale" in n])

    def test_the_output_is_the_same_twice(self):
        path = self.folder(L.records())
        self.assertEqual(self.run_main(["--data", path, "--json"]), self.run_main(["--data", path, "--json"]))

    def test_it_runs_as_a_module(self):
        import subprocess
        import sys
        here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        done = subprocess.run([sys.executable, "-B", "-m", "dissectlib.lint", "--data", self.folder(self.quiet())],
                              cwd=here, capture_output=True, timeout=60,
                              env={"PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": here})
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)


# ---- answers ----------------------------------------------------------------------------------------------------------

def good_answer(states):
    notes = ["stated: this decision is a claim written in a file, not an authenticated record",
             "stale: the decision was written against a different version of the record",
             "dates were not checked: no --as-of"]
    return {"schema": "library-answer/1", "library": "dissect", "version": "0.1.0", "command": "list", "ok": True,
            "private": False, "trust": None, "notes": notes, "cut": False,
            "data": {"items": [{"id": k, "kind": "record", "title": "t", "state": v, "gaps": []}
                               for k, v in sorted(states.items())]}}


class Answer(Base):
    def setUp(self):
        super().setUp()
        self.path = self.folder(L.records())
        self.states = L.EXPECTED_STATES

    def ans(self, change=None):
        a = good_answer(self.states)
        if change:
            change(a)
        return lint.check_answer(a, self.path)

    def test_a_good_answer_is_clean(self):
        self.assertEqual(self.ans(), [])

    def test_a_good_answer_as_text_is_clean_and_bad_text_is_refused(self):
        self.assertEqual(lint.check_answer(json.dumps(good_answer(self.states)), self.path), [])
        self.assertIn("S27", codes(lint.check_answer("{nope", self.path)))
        self.assertIn("S27", codes(lint.check_answer("[1]", self.path)))

    def test_each_envelope_key_is_needed(self):
        for key in ("schema", "library", "version", "command", "ok", "private", "notes", "cut"):
            with self.subTest(key):
                self.assertIn("S27", codes(self.ans(lambda a, key=key: a.pop(key))))

    def test_envelope_types(self):
        for key, bad in (("schema", "library-answer/2"), ("ok", "yes"), ("private", 0), ("notes", "x"), ("cut", "no"),
                         ("library", ""), ("version", 1), ("command", None)):
            with self.subTest(key):
                self.assertIn("S27", codes(self.ans(lambda a, key=key, bad=bad: a.__setitem__(key, bad))))

    def test_ok_true_needs_data_and_no_error_and_ok_false_needs_an_error(self):
        self.assertIn("S27", codes(self.ans(lambda a: a.pop("data"))))
        self.assertIn("S27", codes(self.ans(lambda a: a.__setitem__("error", {"code": "x", "message": "m"}))))
        self.assertIn("S28", codes(self.ans(lambda a: (a.pop("data"), a.__setitem__("ok", False)))))
        ok = lambda a: (a.pop("data"), a.__setitem__("ok", False),
                        a.__setitem__("error", {"code": "unknown-id", "message": "no such id"}))
        self.assertEqual(self.ans(ok), [])
        bad = lambda a: (a.pop("data"), a.__setitem__("ok", False),
                         a.__setitem__("error", {"code": "weird", "message": "m"}))
        self.assertIn("S28", codes(self.ans(bad)))

    def test_a_state_shown_is_the_derived_state(self):
        def wrong(a):
            a["data"]["items"][0]["state"] = "rejected-stated" if a["data"]["items"][0]["state"] != "rejected-stated" else "draft"
        self.assertIn("S09", codes(self.ans(wrong)))

    def test_every_derived_state_is_judged(self):
        for i in range(len(self.states)):
            with self.subTest(i):
                def wrong(a, i=i):
                    cur = a["data"]["items"][i]["state"]
                    a["data"]["items"][i]["state"] = "draft" if cur != "draft" else "superseded"
                self.assertIn("S09", codes(self.ans(wrong)))

    def test_a_suggested_state_on_a_person_record_is_wrong(self):
        def wrong(a):
            for it in a["data"]["items"]:
                if it["id"] == "ANL-0001":
                    it["state"] = "suggested"
        self.assertIn("S09", codes(self.ans(wrong)))

    def test_the_reserved_words_are_not_states(self):
        for word in ("approved", "rejected", "accepted"):
            with self.subTest(word):
                self.assertIn("S11", codes(self.ans(lambda a, w=word: a["data"]["items"][0].__setitem__("state", w))))

    def test_a_stated_decision_needs_the_word_stated_and_the_sentence(self):
        no_word = lambda a: a.__setitem__("notes", ["stale: the decision was written against a different version of the record",
                                                    "a claim written in a file"])
        self.assertIn("S11", codes(self.ans(no_word)))
        no_sentence = lambda a: a.__setitem__("notes", ["stated"])
        self.assertIn("S60", codes(self.ans(no_sentence)))

    def test_a_decision_shown_with_the_wrong_hash_needs_a_stale_note(self):
        def dec(a):
            a["data"]["decision"] = {"id": "DEC-0006", "target": "ANL-0008", "target_sha256": "0" * 64, "decision": "accept"}
            a["notes"] = [n for n in a["notes"] if "stale" not in n]
        self.assertIn("S25", codes(self.ans(dec)))

    def test_a_trust_word_beyond_drafted_is_refused(self):
        for word in ("reviewed", "tested"):
            self.assertIn("S13", codes(self.ans(lambda a, w=word: a["data"].__setitem__("trust_status", w))))
        self.assertIn("S13", codes(self.ans(lambda a: a["data"].__setitem__("trust_status", "trusted"))))
        self.assertEqual(self.ans(lambda a: a["data"].__setitem__("trust_status", "drafted")), [])

    def test_no_path_host_user_or_clock_time(self):
        home = os.path.expanduser("~")
        for text in (self.path, os.path.join(self.path, "records"), os.getcwd() + os.sep + "x", home + "/notes"):
            if len(text) > 2:
                with self.subTest(text):
                    self.assertIn("S33", codes(self.ans(lambda a, t=text: a["notes"].append("read " + t))))
        host = os.uname().nodename
        if len(host) >= 4:
            self.assertIn("S33", codes(self.ans(lambda a: a["notes"].append("on " + host))))
        for t in ("at 2026-12-08T10:11:12Z", "at 10:11:12", "on 2026-12-08 10:11"):
            self.assertIn("S33", codes(self.ans(lambda a, t=t: a["notes"].append(t))))
        self.assertEqual(self.ans(lambda a: a["notes"].append("dated 2026-12-08 only")), [])

    def test_a_cut_is_counted(self):
        self.assertIn("S29", codes(self.ans(lambda a: a.__setitem__("cut", True))))
        self.assertEqual(self.ans(lambda a: (a.__setitem__("cut", True), a["data"].__setitem__("more", 3))), [])
        self.assertIn("S35", codes(self.ans(lambda a: a["data"].__setitem__("more", 3))))
        self.assertIn("S35", codes(self.ans(lambda a: a["notes"].append("cut: 2 indicators not stored"))))

    def test_a_traceback_is_refused(self):
        self.assertIn("S19", codes(self.ans(lambda a: a["notes"].append("Traceback (most recent call last)"))))

    def test_a_refang_command_is_refused(self):
        self.assertIn("S44", codes(self.ans(lambda a: a["data"].__setitem__("commands", [{"name": "refang", "args": []}]))))

    def test_control_characters_and_the_one_place_for_line_feeds(self):
        self.assertIn("S32", codes(self.ans(lambda a: a["notes"].append("a\x07b"))))
        self.assertIn("S32", codes(self.ans(lambda a: a["notes"].append("a\nb"))))
        self.assertIn("S32", codes(self.ans(lambda a: a["notes"].append("a​b"))))
        self.assertEqual(self.ans(lambda a: a["data"].__setitem__("text", "line one\nline two")), [])
        self.assertIn("S32", codes(self.ans(lambda a: a["data"].__setitem__("text", "line\tone"))))
        self.assertIn("S32", codes(self.ans(lambda a: a["data"].__setitem__("body", "line one\nline two"))))

    def test_a_placeholder_needs_a_class_and_a_note(self):
        put = lambda a: a["data"]["items"][0].__setitem__("title", "[withheld: instruction]")
        self.assertIn("S18", codes(self.ans(put)))
        both = lambda a: (put(a), a["notes"].append("withheld: title of ANL-0001, class instruction"))
        self.assertEqual(self.ans(both), [])
        bad = lambda a: (a["data"]["items"][0].__setitem__("title", "[withheld: boredom]"), a["notes"].append("withheld"))
        self.assertIn("S18", codes(self.ans(bad)))

    def test_no_string_anywhere_is_live(self):
        spots = {
            "a note": lambda a, v: a["notes"].append(v),
            "a title": lambda a, v: a["data"]["items"][0].__setitem__("title", v),
            "a key": lambda a, v: a["data"].__setitem__(v, 1),
            "a deep list": lambda a, v: a["data"].__setitem__("x", {"y": [["z", v]]}),
            "the text body": lambda a, v: a["data"].__setitem__("text", v),
            "the command": lambda a, v: a.__setitem__("command", v),
            "an error message": lambda a, v: (a.pop("data"), a.__setitem__("ok", False), a.__setitem__("error", {"code": "unknown-id", "message": v})),
        }
        values = ["see " + H + SEP + "x[.]invalid", HS.upper() + SEP + "x", "go " + F + SEP + "y", "a" + AT + "b",
                  "ht​tp" + SEP + "x"]
        for where, put in spots.items():
            for v in values:
                with self.subTest(where=where, v=v[:6]):
                    self.assertIn("S43", codes(self.ans(lambda a, put=put, v=v: put(a, v))))

    def test_a_defanged_text_is_fine_anywhere(self):
        self.assertEqual(self.ans(lambda a: a["notes"].append("see hxxps://x[.]invalid and a[@]b")), [])

    def test_no_indicator_value_is_live_for_its_type(self):
        for t in ("domain", "url", "address", "email", "file-hash", "file-name", "path", "registry-key", "mutex", "text"):
            with self.subTest(t):
                def put(a, t=t):
                    a["data"]["indicators"] = [{"type": t, "value": live_for(t), "found_in": "x", "confidence": "low"}]
                self.assertIn("S43", codes(self.ans(put)))

    def test_a_live_dotted_domain_is_caught_by_type_even_with_no_scheme_or_at(self):
        put = lambda a: a["data"].__setitem__("indicators", [{"type": "domain", "value": "example" + DOT + "invalid"}])
        self.assertEqual(codes(self.ans(put)), {"S43"})

    def test_a_dotted_file_name_is_not_live(self):
        put = lambda a: a["data"].__setitem__("indicators", [{"type": "file-name", "value": "update.tmp"}])
        self.assertEqual(self.ans(put), [])

    def test_a_folder_that_cannot_be_read_raises(self):
        with self.assertRaises(lint.FolderUnreadable):
            lint.check_answer(good_answer({}), os.path.join(self.root, "none"))


# ---- findings ---------------------------------------------------------------------------------------------------------

def findings_doc(recs, target="hunt", as_of="2026-12-08", also=()):
    rs = copy.deepcopy(recs["records"])
    out = {"schema": "dissect-findings/1", "library": target, "version": "0.1.0", "generated": as_of, "as_of": as_of,
           "records": [], "indicators": [], "techniques": [], "labels": []}
    states = {"ANL-0001": ("accepted-stated", "stated"), "ANL-0002": ("accepted-stated", "stated"),
              "ANL-0003": ("suggested", "suggested"), "ANL-0008": ("draft", "draft")}
    states.update({rid: ("rejected-stated", "draft") for rid in also})       # an export leaves a rejected record out
    for rid, (state, mark) in states.items():
        r = rs[rid]
        out["records"].append({"id": rid, "sample": r["sample"], "plan_ref": r["plan_ref"], "indicators": r["indicators"],
                               "classification": r["classification"], "state": state, "label": mark})
        for i in r["indicators"]:
            out["indicators"].append(dict(i, record_id=rid, state=state, label=mark))
        c = r["classification"]
        if c:
            for t in c["techniques"]:
                out["techniques"].append({"technique": t, "record_id": rid, "confidence": c["confidence"], "state": state,
                                          "label": mark})
            for lab in c["labels"]:
                out["labels"].append({"label_id": lab, "record_id": rid, "state": state, "label": mark})
    return out


class Findings(Base):
    def setUp(self):
        super().setUp()
        self.recs = L.records()
        self.path = self.folder(self.recs)

    def chk(self, change=None, **kw):
        d = findings_doc(self.recs, kw.pop("target", "hunt"))
        if change:
            change(d)
        return lint.check_findings(d, self.path, **kw)

    def test_a_rejected_or_superseded_record_in_an_export_is_refused(self):
        d = findings_doc(self.recs, also=("ANL-0007",))
        self.assertTrue([p for p in lint.check_findings(d, self.path, as_of="2026-12-08") if "leaves rejected and superseded" in p])
        d = findings_doc(self.recs, also=("ANL-0004",))      # superseded
        self.assertTrue([p for p in lint.check_findings(d, self.path, as_of="2026-12-08") if "leaves rejected and superseded" in p])

    def test_a_good_document_is_clean_for_every_neighbour(self):
        for target in ("detect", "hunt", "clear", "publish"):
            self.assertEqual(self.chk(target=target, as_of="2026-12-08"), [], target)

    def test_it_reads_a_document_in_an_answer_and_as_text(self):
        d = findings_doc(self.recs)
        ans = {"schema": "library-answer/1", "data": d}
        self.assertEqual(lint.check_findings(ans, self.path, "2026-12-08"), [])
        self.assertEqual(lint.check_findings(json.dumps(d), self.path, "2026-12-08"), [])
        self.assertTrue(lint.check_findings("{x", self.path))
        self.assertTrue(lint.check_findings([1], self.path))

    def test_the_as_of_date_is_the_one_given(self):
        self.assertTrue(self.chk(as_of="2026-12-09"))
        self.assertTrue(self.chk(lambda d: d.__setitem__("generated", None)))
        self.assertEqual(self.chk(lambda d: (d.__setitem__("generated", None), d.__setitem__("as_of", None))), [])

    def test_an_indicator_from_no_stored_record_is_refused(self):
        def put(d):
            d["indicators"].append({"type": "domain", "value": "new[.]example[.]com", "found_in": "x", "confidence": "low",
                                    "record_id": "ANL-0001", "state": "accepted-stated", "label": "stated"})
        self.assertIn("S38", codes(self.chk(put)))

    def test_an_indicator_of_a_record_not_in_the_folder(self):
        self.assertIn("S38", codes(self.chk(lambda d: d["indicators"][0].__setitem__("record_id", "ANL-0099"))))
        self.assertIn("S38", codes(self.chk(lambda d: d["records"][0].__setitem__("id", "ANL-0099"))))

    def test_a_changed_value_or_confidence_is_refused(self):
        self.assertIn("S38", codes(self.chk(lambda d: d["indicators"][0].__setitem__("value", "other[.]example[.]com"))))
        self.assertIn("S38", codes(self.chk(lambda d: d["indicators"][0].__setitem__("confidence", "high"))))
        self.assertIn("S38", codes(self.chk(lambda d: d["records"][0]["indicators"][0].__setitem__("found_in", "elsewhere"))))

    def test_a_missing_confidence_reads_as_low(self):
        def put(d):
            for e in d["indicators"]:
                if e["record_id"] == "ANL-0002":
                    e.pop("confidence", None)
        self.assertEqual(self.chk(put), [])

    def test_a_technique_or_label_from_no_classification_is_refused(self):
        self.assertIn("S38", codes(self.chk(lambda d: d["techniques"].append(
            {"technique": "T1059", "record_id": "ANL-0001", "confidence": "medium", "state": "accepted-stated", "label": "stated"}))))
        self.assertIn("S38", codes(self.chk(lambda d: d["labels"].append(
            {"label": "cap.persistence", "record_id": "ANL-0008", "state": "draft", "marking": "draft"}))))
        self.assertIn("S38", codes(self.chk(lambda d: d["techniques"][0].__setitem__("confidence", "high"))))

    def test_only_an_accepted_stated_record_is_marked_stated(self):
        for rid in ("ANL-0003", "ANL-0008"):
            with self.subTest(rid):
                def put(d, rid=rid):
                    for sec in ("records", "indicators"):
                        for e in d[sec]:
                            if e.get("id", e.get("record_id")) == rid:
                                e["label"] = "stated"
                self.assertIn("S38", codes(self.chk(put)))

    def test_an_accepted_record_marked_draft_is_refused_and_so_is_an_odd_word(self):
        self.assertIn("S38", codes(self.chk(lambda d: d["records"][0].__setitem__("label", "draft"))))
        self.assertIn("S38", codes(self.chk(lambda d: d["records"][-1].__setitem__("label", "reviewed"))))

    def test_a_models_record_is_labelled_suggested(self):
        self.assertIn("S38", codes(self.chk(lambda d: d["records"][2].__setitem__("label", "draft"))))

    def test_a_state_that_is_not_the_derived_one_is_refused(self):
        self.assertIn("S09", codes(self.chk(lambda d: d["records"][-1].__setitem__("state", "accepted-stated"))))
        self.assertIn("S09", codes(self.chk(lambda d: d["techniques"][0].__setitem__("state", "draft"))))

    def test_a_sample_is_hash_size_and_kind_only(self):
        self.assertIn("S40", codes(self.chk(lambda d: d["records"][0]["sample"].__setitem__("path", "x"))))
        self.assertIn("S40", codes(self.chk(lambda d: d["records"][0]["sample"].__setitem__("bytes", "x"))))
        self.assertIn("S40", codes(self.chk(lambda d: d["records"][0].__setitem__("content", "x"))))
        self.assertIn("S38", codes(self.chk(lambda d: d["records"][0]["sample"].__setitem__("size", 1))))
        self.assertIn("S40", codes(self.chk(lambda d: d["records"][0].__setitem__("sample", {"sha256": "x", "size": 1, "file_kind": "fk.script", "family": "x"}))))

    def test_nothing_live_anywhere(self):
        spots = {"an indicator": lambda d, v: d["indicators"][0].__setitem__("value", v),
                 "a record's indicator": lambda d, v: d["records"][0]["indicators"][0].__setitem__("value", v),
                 "found_in": lambda d, v: d["indicators"][0].__setitem__("found_in", v),
                 "version": lambda d, v: d.__setitem__("version", v),
                 "a label": lambda d, v: d["labels"][0].__setitem__("label", v),
                 "a key": lambda d, v: d.__setitem__(v, 1)}
        for where, put in spots.items():
            for v in ("a" + AT + "b", H + SEP + "x", F.upper() + SEP + "q"):
                with self.subTest(where=where, v=v[:4]):
                    self.assertIn("S43", codes(self.chk(lambda d, p=put, v=v: p(d, v))))

    def test_a_live_value_for_its_type_is_refused_even_when_it_matches_nothing_stored(self):
        def put(d):
            d["indicators"][0]["type"] = "domain"
            d["indicators"][0]["value"] = "example" + DOT + "invalid"
        self.assertIn("S43", codes(self.chk(put)))

    def test_for_detect_nothing_is_shaped_like_a_rule(self):
        shapes = ["rule x { condition: true }", "alert tcp any any -> any any (sid:1;)", "logsource:\n  product: x",
                  "detection: selection", "strings: $a = x", "meta: author"]
        for s in shapes:
            with self.subTest(s):
                put = lambda d, s=s: d["records"][-1]["classification"].__setitem__("would_change", s) if d["records"][-1]["classification"] \
                    else d.__setitem__("note", s)
                self.assertIn("S39", codes(self.chk(put, target="detect")))
                self.assertNotIn("S39", codes(self.chk(put, target="hunt")))
        self.assertIn("S39", codes(self.chk(lambda d: d.__setitem__("rule", "x"), target="detect")))
        self.assertIn("S39", codes(self.chk(lambda d: d["records"][0].__setitem__("yara", "x"), target="detect")))

    def test_the_envelope_of_the_document(self):
        for key in ("schema", "library", "version", "records", "indicators", "techniques", "labels"):
            with self.subTest(key):
                self.assertIn("S27", codes(self.chk(lambda d, key=key: d.pop(key))))
        self.assertIn("S21", codes(self.chk(lambda d: d.__setitem__("as_of", "soon"))))

    def test_no_machine_path_or_clock_in_a_findings_document(self):
        self.assertIn("S33", codes(self.chk(lambda d: d.__setitem__("note", self.path))))
        self.assertIn("S33", codes(self.chk(lambda d: d.__setitem__("note", "at 2026-12-08T10:11:12Z"))))

    def test_a_folder_that_cannot_be_read_raises(self):
        with self.assertRaises(lint.FolderUnreadable):
            lint.check_findings(findings_doc(self.recs), os.path.join(self.root, "none"))


if __name__ == "__main__":
    unittest.main()

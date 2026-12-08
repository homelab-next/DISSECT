"""The private overlay (`--context` / FAMILY_PRIVATE_DIR, only `dissect/`): added caution only; answers that used it are private."""
import json
import os
import unittest
from unittest import mock

from .records import label, plan, record
from .snapshots import snapshot
from .support import inproc, tmp, write


class Overlay(unittest.TestCase):
    def setUp(self):
        self.root = tmp(self)
        self.data = self.root / "data"
        self.data.mkdir()
        self.private = self.root / "private"
        inproc(["add", write(self.root, "p.json", plan()), write(self.root, "r.json", record()), "--date", "2026-01-02", "--data", self.data])

    def test_without_a_context_nothing_is_private_beyond_the_data_folder(self):
        code, document, _ = inproc(["list"])
        self.assertFalse(document["private"])
        code, document, _ = inproc(["list", "--data", self.data])
        self.assertTrue(document["private"])

    def test_a_private_plan_is_a_draft_and_never_supersedes_or_replaces_a_public_one(self):
        # a private file is the data folder's own format: it needs its id, schema and hash fields
        body = plan(version=2, replaces="fk.script@1", title="Private two")
        body.update({"references": [], "reference_checks": [], "defaults": [], "gap_notes": [], "created": "2026-01-01", "review_date": None})
        for key in ("identify", "deconstruct", "inspect", "study", "extract", "classify", "handling"):
            body[key] = [{"text": "t", "stop_condition": None, "record": None, "action_effect": "read-only", "takes_apart": False}]
        from dissectlib import store
        body["content_hash"] = store.content_hash("plan", body)
        write(self.private, "dissect/plans/fk.script@2.json", body)
        code, document, _ = inproc(["list", "--kind", "plan", "--data", self.data, "--context", self.private])
        rows = {r["id"]: r["state"] for r in document["data"]["items"]}
        self.assertEqual(rows, {"fk.script@1": "draft", "fk.script@2": "draft"})
        self.assertTrue(document["private"])
        code, document, _ = inproc(["accept", "fk.script@2", "--by", "A", "--date", "2026-01-03", "--data", self.data, "--context", self.private])
        self.assertEqual(code, 1)

    def test_snapshots_in_the_overlay_are_used_and_the_command_line_wins(self):
        write(self.private, "dissect/catalogues/detect.json", snapshot("detect", ["DET-0001"]))
        path = write(self.root, "r2.json", record(references=["detect:DET-0001"]))
        inproc(["add", path, "--date", "2026-01-02", "--data", self.data, "--context", self.private])
        rows = json.loads((self.data / "records" / "ANL-0002.json").read_text(encoding="utf-8"))["reference_checks"]
        self.assertTrue(rows[0]["checked"])
        mine = write(self.root, "mine.json", snapshot("detect", ["DET-0099"]))
        inproc(["add", write(self.root, "r3.json", record(references=["detect:DET-0001"])), "--date", "2026-01-02", "--data", self.data,
                "--context", self.private, "--catalogue", mine])
        rows = json.loads((self.data / "records" / "ANL-0003.json").read_text(encoding="utf-8"))["reference_checks"]
        self.assertFalse(rows[0]["checked"])

    def test_the_environment_names_the_private_folder_and_only_dissect_is_read(self):
        write(self.private, "other/roles.toml", "[accept]\nby = []\n")
        with mock.patch.dict(os.environ, {"FAMILY_PRIVATE_DIR": str(self.private)}):
            code, document, _ = inproc(["list", "--data", self.data])
        self.assertEqual(code, 3)                                  # no dissect/ folder: a note, nothing used
        self.assertTrue(any("no dissect/ folder" in n for n in document["notes"]))

    def test_a_folder_that_cannot_be_read_and_a_bad_file_are_notes_never_paths(self):
        code, document, _ = inproc(["list", "--data", self.data, "--context", self.root / "nowhere"])
        self.assertEqual(code, 3)
        self.assertNotIn(str(self.root), json.dumps(document))
        write(self.private, "dissect/roles.toml", "not = [valid")
        write(self.private, "dissect/catalogues/zz.txt", "x")
        code, document, _ = inproc(["list", "--data", self.data, "--context", self.private])
        self.assertEqual(code, 3)
        self.assertNotIn(str(self.root), json.dumps(document))


if __name__ == "__main__":
    unittest.main()

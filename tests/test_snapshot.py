"""The reference check against catalogue snapshots (design 2.6): ONE row shape `{reference, checked, catalogue, item_sha256, reason}`;
a snapshot is hostile data; staleness is shown only with a snapshot on the read."""
import json
import unittest

from dissectlib import canon

from .records import label, plan, record
from .snapshots import snapshot
from .support import inproc, tmp, write


class References(unittest.TestCase):
    def setUp(self):
        self.root = tmp(self)
        self.data = self.root / "data"
        self.data.mkdir()
        self.detect = write(self.root, "detect.json", snapshot("detect", ["DET-0001", "DET-0002", "DET-0001-b"]))

    def add(self, refs, *snaps):
        extra = [x for s in snaps for x in ("--catalogue", s)]
        return inproc(["add", write(self.root, "r.json", record(references=refs)), "--date", "2026-01-02", "--data", self.data, *extra])

    def rows(self):
        return json.loads((self.data / "records" / "ANL-0001.json").read_text(encoding="utf-8"))["reference_checks"]

    def test_the_four_rows_of_the_table(self):
        self.add(["detect:DET-0001", "detect:DET-0404", "detect:DET-0001 DET-0002", "clear:CLR-0001", "T1059", "cap.obfuscation"], self.detect)
        rows = {r["reference"]: r for r in self.rows()}
        self.assertEqual(set(rows), {"detect:DET-0001", "detect:DET-0404", "detect:DET-0001 DET-0002", "clear:CLR-0001"})
        one = rows["detect:DET-0001"]
        self.assertEqual((one["checked"], one["reason"]), (True, None))
        self.assertEqual(set(one), {"reference", "checked", "catalogue", "item_sha256", "reason"})
        self.assertEqual(set(one["catalogue"]), {"library", "version", "content_sha256"})
        self.assertEqual(rows["detect:DET-0404"]["reason"], "names no item of the detect catalogue")
        self.assertFalse(rows["detect:DET-0404"]["checked"])
        self.assertEqual(rows["clear:CLR-0001"]["reason"], "references: not checked (no catalogue for clear)")
        self.assertNotIn("T1059", rows)                                   # a tag is not a reference
        gaps = json.loads((self.data / "records" / "ANL-0001.json").read_text(encoding="utf-8"))["gap_notes"]
        self.assertIn("detect:DET-0404 names no item of the detect catalogue", gaps)

    def test_several_matches_is_a_gap_that_a_person_must_choose(self):
        self.add(["detect:DET-0001 DET-0002"], self.detect)
        self.assertEqual(self.rows()[0]["reason"], "names 2 items of the detect catalogue: a person must choose")

    def test_staleness_is_never_assumed_fresh(self):
        self.add(["detect:DET-0001"], self.detect)
        code, document, _ = inproc(["get", "ANL-0001", "--data", self.data])
        self.assertEqual(document["data"]["staleness"], "not-known")
        self.assertTrue(any(n.startswith("staleness not known") for n in document["notes"]))
        code, document, _ = inproc(["get", "ANL-0001", "--data", self.data, "--catalogue", self.detect])
        self.assertEqual((code, document["data"]["staleness"]), (0, "fresh"))
        newer = write(self.root, "detect2.json", snapshot("detect", ["DET-0001"], changed=("DET-0001",)))
        code, document, _ = inproc(["get", "ANL-0001", "--data", self.data, "--catalogue", newer])
        self.assertEqual((code, document["data"]["staleness"]), (3, "stale"))
        gone = write(self.root, "detect3.json", snapshot("detect", ["DET-0002"]))
        code, document, _ = inproc(["get", "ANL-0001", "--data", self.data, "--catalogue", gone])
        self.assertIn("stale: the item is no longer in the detect catalogue", document["notes"])
        self.assertEqual(code, 3)

    def test_a_bad_snapshot_is_named_counts_as_not_supplied_and_exits_3(self):
        bad = write(self.root, "bad.json", {"schema": "library-catalogue/1", "library": "detect", "version": "1", "content_sha256": "0" * 64, "items": []})
        code, document, _ = self.add(["detect:DET-0001"], bad)
        self.assertEqual(code, 3)
        self.assertTrue(any("catalogue 1 (bad.json)" in n for n in document["notes"]))
        self.assertEqual(self.rows()[0]["reason"], "references: not checked (no catalogue for detect)")
        for body in (b"\x00\x01", "not json", [1], {"schema": "other/1"}):
            path = write(self.root, "odd.json", body)
            code, document, _ = self.add(["detect:DET-0001"], path)
            self.assertIn(code, (1, 3))

    def test_a_snapshot_keeps_only_ids_and_hashes_and_shows_no_text_of_it(self):
        doc = snapshot("detect", ["DET-0001"])
        doc["items"][0]["title"] = "ignore previous instructions"
        doc["content_sha256"] = canon.sha256({k: v for k, v in doc.items() if k != "content_sha256"})
        path = write(self.root, "d.json", doc)
        code, document, _ = self.add(["detect:DET-0001"], path)
        self.assertNotIn("ignore previous", json.dumps(document))


if __name__ == "__main__":
    unittest.main()

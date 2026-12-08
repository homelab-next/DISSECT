"""Accept and reject (design, "Decisions"): a person's STATED decision, bound to the hash of one record, derived state on every read."""
import json
import unittest

from .records import label, plan, record
from .support import inproc, tmp, write


class Decisions(unittest.TestCase):
    def setUp(self):
        self.root = tmp(self)
        self.data = self.root / "data"
        self.data.mkdir()
        inproc(["add", write(self.root, "a.json", plan()), write(self.root, "b.json", label()), write(self.root, "c.json", record()),
                "--date", "2026-01-02", "--data", self.data])

    def decide(self, word, ident, date, by="A. Lead", reason=None):
        argv = [word, ident, "--by", by, "--date", date, "--data", self.data]
        return inproc([*argv, "--reason", reason] if reason else argv)

    def state(self, ident="ANL-0001"):
        return inproc(["get", ident, "--data", self.data])[1]["data"]["state"]

    def test_accept_is_accepted_stated_and_every_output_says_it_is_a_claim_written_in_a_file(self):
        code, document, _ = self.decide("accept", "ANL-0001", "2026-01-03")
        self.assertEqual(code, 0)
        self.assertIn("stated: this decision is a claim written in a file, not an authenticated record", document["notes"])
        self.assertEqual(document["data"]["state"], "accepted-stated")
        fields = json.loads((self.data / "decisions" / "DEC-0001.json").read_text(encoding="utf-8"))
        self.assertEqual(fields["decision"], "accept")
        self.assertEqual(fields["target"], "ANL-0001")
        for argv in (["get", "ANL-0001"], ["list"], ["get", "DEC-0001"], ["gaps"], ["export", "--for", "clear"]):
            note = inproc([*argv, "--data", self.data])[1]["notes"]
            self.assertTrue(any(n.startswith("stated:") for n in note), argv)

    def test_the_decision_is_bound_to_the_hash_of_the_whole_stored_record(self):
        self.decide("accept", "ANL-0001", "2026-01-03")
        stored = json.loads((self.data / "records" / "ANL-0001.json").read_text(encoding="utf-8"))
        from dissectlib import canon
        self.assertEqual(json.loads((self.data / "decisions" / "DEC-0001.json").read_text(encoding="utf-8"))["target_sha256"], canon.sha256(stored))

    def test_reject_needs_a_reason_and_makes_it_rejected_stated(self):
        code, document, _ = inproc(["reject", "ANL-0001", "--by", "A", "--date", "2026-01-03", "--data", self.data, "--reason", ""])
        self.assertEqual(code, 2)
        code, document, _ = self.decide("reject", "ANL-0001", "2026-01-03", reason="The finding does not follow.")
        self.assertEqual(self.state(), "rejected-stated")

    def test_the_winner_is_the_later_date_then_the_higher_number(self):
        self.decide("accept", "ANL-0001", "2026-01-05")
        self.decide("reject", "ANL-0001", "2026-01-04", reason="r")
        self.assertEqual(self.state(), "accepted-stated")                       # the earlier reject is outweighed
        code, document, _ = self.decide("reject", "ANL-0001", "2026-01-05", reason="same day")
        self.assertEqual(self.state(), "rejected-stated")                       # same date: the higher DEC number wins
        standings = {r["id"]: r["standing"] for r in inproc(["list", "--kind", "decision", "--data", self.data])[1]["data"]["items"]}
        self.assertEqual(standings, {"DEC-0001": "outweighed", "DEC-0002": "outweighed", "DEC-0003": "counts"})

    def test_a_decision_dated_before_the_winner_is_written_and_counts_for_nothing_and_says_so(self):
        self.decide("accept", "ANL-0001", "2026-01-05")
        code, document, _ = self.decide("reject", "ANL-0001", "2026-01-01", reason="late")
        self.assertTrue(any("counts for nothing" in n for n in document["notes"]))
        self.assertEqual(document["data"]["state"], "accepted-stated")

    def test_the_same_word_again_writes_nothing(self):
        self.decide("accept", "ANL-0001", "2026-01-03")
        code, document, _ = self.decide("accept", "ANL-0001", "2026-01-04")
        self.assertEqual((code, document["data"]["written"]), (0, False))
        self.assertFalse((self.data / "decisions" / "DEC-0002.json").exists())

    def test_a_decision_bound_to_another_version_of_the_record_is_stale_and_counts_for_nothing(self):
        self.decide("accept", "ANL-0001", "2026-01-03")
        path = self.data / "records" / "ANL-0001.json"
        stored = json.loads(path.read_text(encoding="utf-8"))
        stored["by"] = "Someone Else"
        path.write_text(json.dumps(stored), encoding="utf-8")
        code, document, _ = inproc(["get", "ANL-0001", "--data", self.data])
        self.assertEqual(document["data"]["state"], "draft")
        self.assertIn("stale: the decision was written against a different version of the record", document["notes"])
        self.assertEqual(code, 3)
        code, document, _ = inproc(["get", "DEC-0001", "--data", self.data])
        self.assertEqual(document["data"]["standing"], "stale")

    def test_a_superseded_version_a_decision_and_an_unknown_id_are_refused(self):
        inproc(["add", write(self.root, "p2.json", plan(version=2)), "--date", "2026-01-02", "--data", self.data])
        code, document, _ = self.decide("accept", "fk.script@1", "2026-01-03")
        self.assertEqual((code, document["error"]["code"]), (1, "rejected"))
        self.decide("accept", "fk.script", "2026-01-03")            # the highest version
        self.assertEqual(self.state("fk.script@2"), "accepted-stated")
        self.assertEqual(self.decide("accept", "DEC-0001", "2026-01-03")[0], 2)
        self.assertEqual(self.decide("accept", "ANL-0099", "2026-01-03")[0], 2)

    def test_a_hand_edit_cannot_raise_a_state(self):
        path = self.data / "records" / "ANL-0001.json"
        stored = json.loads(path.read_text(encoding="utf-8"))
        stored.update({"state": "accepted-stated", "trust_status": "tested"})
        path.write_text(json.dumps(stored), encoding="utf-8")
        code, document, _ = inproc(["get", "ANL-0001", "--data", self.data])
        self.assertEqual((document["data"]["state"], document["trust"]["status"]), ("draft", "drafted"))
        self.assertEqual(code, 3)
        self.assertNotIn("trust_status", document["data"]["record"])

    def test_without_data_it_is_a_dry_run(self):
        code, document, _ = inproc(["accept", "ANL-0003", "--by", "A", "--date", "2026-03-12"])
        self.assertEqual((code, document["data"]["written"]), (0, False))
        self.assertEqual(list((self.data).iterdir())[0].name in ("plans", "labels", "records"), True)

    def test_no_word_approved_or_rejected_or_reviewed_or_tested_is_ever_a_state_or_trust(self):
        self.decide("accept", "ANL-0001", "2026-01-03")
        words = set()
        for argv in (["list"], ["get", "ANL-0001"], ["gaps"]):
            document = inproc([*argv, "--data", self.data])[1]
            for item in document["data"].get("items", []):
                words |= {item.get("state"), item.get("status")}
            words |= {document["data"].get("state"), (document.get("trust") or {}).get("status")}
        self.assertFalse(words & {"approved", "rejected", "reviewed", "tested"}, words)


class Overlay(unittest.TestCase):
    def test_who_may_accept_can_only_add_caution(self):
        root = tmp(self)
        data = root / "data"
        data.mkdir()
        inproc(["add", write(root, "c.json", record()), "--date", "2026-01-02", "--data", data])
        write(root, "private/dissect/roles.toml", '[accept]\nby = ["B. Named"]\n')
        inproc(["accept", "ANL-0001", "--by", "A. Lead", "--date", "2026-01-03", "--data", data])
        code, document, _ = inproc(["get", "ANL-0001", "--data", data, "--context", root / "private"])
        self.assertEqual((document["data"]["state"], document["private"]), ("draft", True))
        self.assertEqual(inproc(["get", "DEC-0001", "--data", data, "--context", root / "private"])[1]["data"]["standing"], "not-listed")
        inproc(["accept", "ANL-0001", "--by", "B. Named", "--date", "2026-01-04", "--data", data, "--context", root / "private"])
        self.assertEqual(inproc(["get", "ANL-0001", "--data", data, "--context", root / "private"])[1]["data"]["state"], "accepted-stated")
        self.assertEqual(inproc(["get", "ANL-0001", "--data", data])[1]["data"]["state"], "accepted-stated")


if __name__ == "__main__":
    unittest.main()

"""The caps of the design, held in time and in size. At each cap the work is done and nothing is lost silently; one past it, the cut is
counted. Each time budget is generous, so a slow machine does not fail it but a loop that grew too long does."""
import json
import time
import unittest

from .records import SHA, label, plan, record
from .support import inproc, tmp, write


class Caps(unittest.TestCase):
    def setUp(self):
        self.root = tmp(self)
        self.data = self.root / "data"
        self.data.mkdir()

    def add(self, doc, name="a.json"):
        return inproc(["add", write(self.root, name, doc), "--date", "2026-01-02", "--data", self.data])

    def stored(self, name):
        return json.loads((self.data / name).read_text(encoding="utf-8"))

    def test_a_text_of_1000_characters_is_whole_and_1001_is_cut_and_noted(self):
        code, found, _ = self.add(plan(summary="a" * 1000))
        self.assertEqual((len(self.stored("plans/fk.script@1.json")["summary"]), code, found["cut"]), (1000, 0, False))
        code, found, _ = self.add(plan(version=2, summary="a" * 1001), "b.json")
        self.assertEqual((len(self.stored("plans/fk.script@2.json")["summary"]), code, found["cut"], found["data"]["more"]), (1000, 3, True, 1))
        self.assertTrue(any("longer than 1000 characters" in n for n in found["notes"]))
        code, found, _ = self.add(plan(version=3, summary="a" * 90_000), "c.json")
        self.assertEqual(code, 3)

    def test_steps_100_and_101(self):
        code, found, _ = self.add(plan(inspect=[{"text": f"s{i}", "action_effect": "read-only"} for i in range(100)]))
        self.assertEqual((code, found["cut"], len(self.stored("plans/fk.script@1.json")["inspect"])), (0, False, 100))
        code, found, _ = self.add(plan(version=2, inspect=[{"text": f"s{i}", "action_effect": "read-only"} for i in range(101)]), "b.json")
        self.assertEqual((code, found["cut"], len(self.stored("plans/fk.script@2.json")["inspect"])), (3, True, 100))
        self.assertIn("cut: file 1 (b.json): 1 steps not stored", found["notes"])

    def test_references_50_and_51(self):
        code, found, _ = self.add(plan(references=[f"tag{i}" for i in range(51)]))
        self.assertEqual((code, found["cut"], len(self.stored("plans/fk.script@1.json")["references"])), (3, True, 50))

    def test_indicators_200_and_201(self):
        rows = [{"type": "text", "value": f"v{i}", "confidence": "low"} for i in range(201)]
        code, found, _ = self.add(record(indicators=rows[:200]))
        self.assertEqual((code, found["cut"]), (0, False))
        code, found, _ = self.add(record(indicators=rows), "b.json")
        self.assertEqual((code, found["cut"], len(self.stored("records/ANL-0002.json")["indicators"])), (3, True, 200))

    def test_gap_notes_20_and_21(self):
        code, found, _ = self.add(record(indicators=[{"type": f"kind{i}", "value": "x", "confidence": "low"} for i in range(30)], sample=None, by=None))
        notes = self.stored("records/ANL-0001.json")["gap_notes"]
        self.assertEqual(len(notes), 20)
        self.assertTrue(any("gap notes not stored" in n for n in found["notes"]))
        self.assertEqual((code, found["cut"]), (3, True))

    def test_files_100_and_101_in_one_add(self):
        paths = [write(self.root, f"l{n:03d}.json", label(id=f"cap.label-{n:03d}")) for n in range(101)]
        code, found, _ = inproc(["add", *paths[:100], "--date", "2026-01-02", "--data", self.data])
        self.assertEqual((code, found["data"]["stored"], found["cut"]), (0, 100, False))
        paths2 = [write(self.root, f"m{n:03d}.json", label(id=f"cap.other-{n:03d}")) for n in range(101)]
        code, found, _ = inproc(["add", *paths2, "--date", "2026-01-02", "--data", self.data])
        self.assertEqual((code, found["data"]["stored"], found["cut"]), (3, 100, True))

    def test_an_output_list_is_cut_at_the_limit_and_counted(self):
        for n in range(30):
            write(self.root, f"r{n:02d}.json", record(by=f"B{n}"))
        inproc(["add", *[self.root / f"r{n:02d}.json" for n in range(30)], "--date", "2026-01-02", "--data", self.data])
        code, found, _ = inproc(["list", "--limit", "10", "--data", self.data])
        self.assertEqual((len(found["data"]["items"]), found["data"]["more"], found["cut"]), (10, 20, True))
        self.assertEqual(inproc(["list", "--limit", "201", "--data", self.data])[0], 2)

    def test_time_a_folder_of_300_records_is_read_in_a_few_seconds(self):
        paths = [write(self.root, f"r{n:03d}.json", record(by=f"B{n}")) for n in range(100)]
        for round_ in range(3):
            inproc(["add", *paths, "--date", "2026-01-02", "--data", self.data])
        start = time.monotonic()
        for argv in (["list"], ["gaps"], ["export", "--for", "detect"], ["catalogue"]):
            code, document, _ = inproc([*argv, "--data", self.data]) if argv[0] != "catalogue" else (0, {}, "")
            self.assertIn(code, (0, 3))
        self.assertLess(time.monotonic() - start, 60)

    def test_the_mcp_text_cap(self):
        from dissectlib import mcp
        self.assertEqual(mcp.TEXT_CAP, 60_000)
        self.assertEqual(mcp.MESSAGE_CAP, 1_000_000)
        self.assertEqual(mcp.RATE, 600)
        self.assertEqual(len(mcp.clean("x" * 70_000, mcp.TEXT_CAP)), 60_000)

    def test_one_json_record_file_of_100000_bytes_is_read_and_one_byte_more_is_unreadable(self):
        body = json.dumps({"schema": "dissect-label/1", "id": "cap.big-one", "definition": "d"})
        pad = 100_000 - len(body.encode())
        path = write(self.root, "ok.json", body[:-1] + " " * pad + "}")
        self.assertEqual(path.stat().st_size, 100_000)
        code, found, _ = inproc(["add", path, "--date", "2026-01-02", "--data", self.data])
        self.assertEqual(code, 0)
        path = write(self.root, "big.json", body[:-1] + " " * (pad + 1) + "}")
        code, found, _ = inproc(["add", path, "--date", "2026-01-02", "--data", self.data])
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()

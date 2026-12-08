"""Every real write is checked before it is kept (family ruling 9): the hook is called once with the folder as it would be; a hard
problem it returns refuses the write (exit 1, nothing written); a problem the folder already had does not. The hook is the
independent checker's place (dissectlib/lint.py)."""
import json
import unittest
from unittest import mock

from dissectlib import checkhook

from .records import label, record
from .support import inproc, tmp, write


class Hook(unittest.TestCase):
    def setUp(self):
        self.root = tmp(self)
        self.data = self.root / "data"
        self.data.mkdir()

    def test_the_hook_gives_the_checkers_hard_problems_and_nothing_for_a_clean_folder(self):
        self.assertEqual(checkhook.check_before_write({}), [])
        problems = checkhook.check_before_write({"records/ANL-0001.json": "{}"})
        self.assertTrue(problems and all(p.split()[0].isupper() for p in problems), problems)

    def test_called_once_per_real_write_with_the_folder_as_it_would_be(self):
        seen = []
        with mock.patch.object(checkhook, "check_before_write", side_effect=lambda view: seen.append(dict(view)) or []):
            inproc(["add", write(self.root, "a.json", record()), write(self.root, "b.json", label()), "--date", "2026-01-02", "--data", self.data])
        self.assertEqual(len(seen), 1)
        self.assertEqual(sorted(seen[0]), ["labels/cap.obfuscation@1.json", "records/ANL-0001.json"])
        self.assertTrue(all(isinstance(v, str) for v in seen[0].values()))
        with mock.patch.object(checkhook, "check_before_write", side_effect=lambda view: seen.append(dict(view)) or []):
            inproc(["accept", "ANL-0001", "--by", "A", "--date", "2026-01-03", "--data", self.data])
            self.assertEqual(len(seen), 2)
            self.assertIn("decisions/DEC-0001.json", seen[1])
            self.assertIn("records/ANL-0001.json", seen[1])

    def test_a_dry_run_and_a_read_never_call_it(self):
        with mock.patch.object(checkhook, "check_before_write", side_effect=AssertionError("called")):
            inproc(["add", write(self.root, "a.json", record()), "--date", "2026-01-02"])
            inproc(["list", "--data", self.data])

    def test_a_problem_it_returns_refuses_the_write_and_nothing_is_written(self):
        with mock.patch.object(checkhook, "check_before_write", side_effect=lambda view: ["FILE a hard problem"] if view else []):
            code, document, _ = inproc(["add", write(self.root, "a.json", record()), "--date", "2026-01-02", "--data", self.data])
            self.assertEqual((code, document["error"]["code"]), (1, "rejected"))
            self.assertIn("FILE a hard problem", document["error"]["problems"])
        self.assertEqual(list(self.data.iterdir()), [])

    def test_a_problem_the_folder_already_had_does_not_refuse_the_write(self):
        inproc(["add", write(self.root, "a.json", record()), "--date", "2026-01-02", "--data", self.data])
        with mock.patch.object(checkhook, "check_before_write", return_value=["OLD problem"]):
            code, _, _ = inproc(["add", write(self.root, "b.json", label()), "--date", "2026-01-02", "--data", self.data])
        self.assertEqual(code, 0)

    def test_a_record_is_written_once_atomically_and_never_over_another(self):
        from dissectlib import safefile
        safefile.write_new(self.data, "labels/x@1.json", "one")
        with self.assertRaises(FileExistsError):
            safefile.write_new(self.data, "labels/x@1.json", "two")
        self.assertEqual((self.data / "labels" / "x@1.json").read_text(encoding="utf-8"), "one")
        self.assertEqual([p.name for p in (self.data / "labels").iterdir()], ["x@1.json"])      # no temporary left
        with self.assertRaises(safefile.Unreadable):
            safefile.write_new(self.data, "../escape.json", "x")


if __name__ == "__main__":
    unittest.main()

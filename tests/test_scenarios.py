"""The invented end-to-end scenarios: each runs in a temporary folder; every answer is held to the envelope and the live-form scan."""
import unittest

from . import scenarios


class Scenarios(unittest.TestCase):
    def test_there_are_at_least_six_and_each_passes(self):
        found = scenarios.names()
        self.assertGreaterEqual(len(found), 6)
        for name in found:
            with self.subTest(name):
                result = scenarios.run_one(name)
                self.assertEqual(result["problems"], [])
                self.assertGreater(result["answers"], 0)

    def test_the_scenarios_name_what_they_cover(self):
        for name in ("basic-plan", "basic-record", "hostile-text", "model-content", "stale-decision", "superseded-record",
                     "live-indicator", "mixed-files", "no-stop-condition", "duplicate-intake"):
            self.assertIn(name, scenarios.names())

    def test_the_scenario_files_hold_no_live_form(self):
        import re
        scheme = re.compile(r"(?i)(?:ht" + r"tps?|f" + r"tp)://")
        for path in scenarios.ROOT.rglob("*"):
            if path.is_file():
                body = path.read_text(encoding="utf-8")
                self.assertIsNone(scheme.search(body), path.name)
                self.assertNotRegex(body.replace("@A@", "").replace("@H@", "").replace("@F@", ""), r"[A-Za-z0-9]@[A-Za-z]", path.name)

    def test_a_scenario_that_expects_the_wrong_thing_fails(self):
        self.assertTrue(scenarios.envelope_problems({"schema": "library-answer/1", "ok": True, "cut": True, "data": {}}))
        self.assertEqual(scenarios.envelope_problems({"schema": "library-answer/1", "library": "x", "version": "1", "command": "c", "ok": True,
                                                       "private": False, "notes": [], "cut": False, "data": {}}), [])


if __name__ == "__main__":
    unittest.main()

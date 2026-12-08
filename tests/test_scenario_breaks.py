"""Every scenario, once its steps have run, is judged by the independent checker (no hard problem, every answer through
`lint.check_answer`, every export through `lint.check_findings`) and then broken on a copy more than ten ways: of the stored folder
(one live value per indicator type, a live scheme in a finding, a `path`, `bytes`, `content` or `base64` key under `sample`, a sample
hash of the wrong shape, a stored gate on a step, a hash that does not recompute, a stored computed field, a decision naming
a missing record, a record changed after its acceptance, a float, a control character) and of a printed findings document or
answer (the gate word or the fixed sentence removed from a step that is not read-only, a destructive step shown with approve, one indicator turned live, a draft or suggested record marked as a stated claim, a rejected or superseded record included,
an indicator, label or technique that no stored record holds, anything shaped like sample content). The checker must refuse each."""
import copy
import unittest

from dissectlib import lint

from . import breaks, scenarios
from .support import release, replace_tree, tmp


def folder_of(name):
    work = tmp()
    data = work / "data"
    data.mkdir()
    scenarios.replay(name, data)
    breaks.graft(data)
    return work, data


class Breaks(unittest.TestCase):
    def test_there_are_more_than_ten_breaks_of_each_family(self):
        self.assertGreaterEqual(len(breaks.FOLDER_BREAKS), 20)
        self.assertGreaterEqual(len(breaks.DOCUMENT_BREAKS), 10)
        self.assertGreaterEqual(len(breaks.ANSWER_BREAKS), 5)

    def test_every_scenario_ends_clean_and_every_break_of_its_folder_is_refused(self):
        for name in scenarios.names():
            work, data = folder_of(name)
            try:
                problems, notes = lint.check_folder(str(data))
                self.assertEqual(problems, [], f"{name} does not end clean")
                for label, change, kind, code in breaks.FOLDER_BREAKS:
                    with self.subTest(scenario=name, brk=label):
                        copy_to = work / "broken"
                        replace_tree(data, copy_to)
                        change(copy_to)
                        after = lint.check_folder(str(copy_to))
                        new = set(after[0] if kind == "problem" else after[1]) - set(problems if kind == "problem" else notes)
                        self.assertTrue([n for n in new if n.startswith(code) or code in n.split()[0]], f"not refused: {sorted(new)[:3]}")
                        if kind == "note":
                            self.assertTrue([n for n in new if "stale" in n])
            finally:
                release(work)

    def test_every_printed_findings_document_and_answer_is_judged_and_every_break_is_refused(self):
        for name in scenarios.names():
            work, data = folder_of(name)
            try:
                for target in ("detect", "hunt", "clear", "publish"):
                    code, answer, _ = scenarios.command(["export", "--for", target, "--as-of", "2026-12-08", "--json", "--data", str(data)])
                    self.assertIn(code, (0, 3))
                    doc = answer["data"]
                    self.assertEqual(lint.check_findings(doc, str(data), "2026-12-08", target), [], (name, target))
                    self.assertEqual(lint.check_answer(answer, str(data), (), "2026-12-08"), [], (name, target))
                    if target != "detect":
                        continue
                    for label, change, code_ in breaks.DOCUMENT_BREAKS:
                        with self.subTest(scenario=name, brk=label):
                            broken = copy.deepcopy(doc)
                            change(broken)
                            found = lint.check_findings(broken, str(data), "2026-12-08", target)
                            self.assertTrue([p for p in found if p.startswith(code_)], f"not refused: {found[:3]}")
                code, answer, _ = scenarios.command(["list", "--json", "--data", str(data)])
                self.assertEqual(lint.check_answer(answer, str(data)), [], name)
                for label, change, code_ in breaks.ANSWER_BREAKS:
                    with self.subTest(scenario=name, brk=label):
                        broken = copy.deepcopy(answer)
                        change(broken)
                        found = lint.check_answer(broken, str(data))
                        self.assertTrue([p for p in found if p.startswith(code_)], f"not refused: {found[:3]}")
                answer = breaks.gated_answer(data)
                self.assertEqual(lint.check_answer(answer, str(data)), [], name)
                self.assertIn("gate: approve", answer["data"]["text"])
                for label, change, code_ in breaks.GATE_BREAKS:
                    with self.subTest(scenario=name, brk=label):
                        broken = copy.deepcopy(answer)
                        change(broken)
                        found = lint.check_answer(broken, str(data))
                        self.assertTrue([p for p in found if p.startswith(code_)], f"not refused: {found[:3]}")
            finally:
                release(work)


if __name__ == "__main__":
    unittest.main()

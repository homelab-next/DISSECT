"""The shipped invented examples are made BY RUNNING THE LIBRARY and compared byte for byte; they hold only invented content."""
import hashlib
import json
import re
import unittest

from . import make_examples
from .support import EXAMPLES, INBOX, REPO, release, run, tmp

TEXTS = [f"invented sample {w}" for w in ("one", "two", "three", "four", "five", "six", "seven")]
DOC_V4 = re.compile(r"(?:192\[\.\]0\[\.\]2|198\[\.\]51\[\.\]100|203\[\.\]0\[\.\]113)\[\.\]\d{1,3}")
RESERVED = re.compile(r"(?:example\[\.\](?:com|org|net)|\[\.\](?:invalid|test|example))")


def files(root):
    return {str(p.relative_to(root)): p.read_bytes() for p in sorted(root.rglob("*")) if p.is_file()}


class Examples(unittest.TestCase):
    def test_the_shipped_folder_is_what_the_library_makes_byte_for_byte(self):
        work = tmp(self)
        made = make_examples.build(work / "examples")
        self.assertEqual(files(made), files(EXAMPLES))

    def test_the_sample_hashes_are_sha256_of_short_invented_texts(self):
        known = {hashlib.sha256(t.encode()).hexdigest(): len(t) for t in TEXTS}
        records = [json.loads(p.read_text(encoding="utf-8")) for p in sorted((EXAMPLES / "records").iterdir())]
        self.assertEqual(len(records), 6)
        for r in records:
            sample = r["sample"]
            if sample["sha256"] is None:
                continue
            self.assertIn(sample["sha256"], known)
            self.assertEqual(sample["size"], known[sample["sha256"]])

    def test_every_indicator_is_in_a_reserved_domain_or_a_documentation_range_or_not_a_host(self):
        seen = set()
        for p in sorted((EXAMPLES / "records").iterdir()):
            for i in json.loads(p.read_text(encoding="utf-8"))["indicators"]:
                seen.add(i["type"])
                if i["type"] in ("domain", "url", "email"):
                    self.assertRegex(i["value"], RESERVED, i)
                elif i["type"] == "address":
                    self.assertRegex(i["value"], DOC_V4, i)
        self.assertEqual(seen, {"domain", "url", "address", "email", "file-hash", "file-name", "path", "registry-key", "mutex", "text", "service-name"})

    def test_five_plans_a_small_taxonomy_and_six_records_with_every_state(self):
        names = sorted(p.name for p in (EXAMPLES / "plans").iterdir())
        kinds = {n.split("@")[0] for n in names}
        self.assertEqual(kinds, {"fk.native-executable", "fk.script", "fk.office-document", "fk.portable-document", "fk.archive"})
        self.assertGreaterEqual(len(list((EXAMPLES / "labels").iterdir())), 6)
        code, out, _ = run(["list", "--json"])
        states = {(r["kind"], r["state"]) for r in json.loads(out)["data"]["items"]}
        for want in (("plan", "superseded"), ("record", "accepted-stated"), ("record", "rejected-stated"), ("record", "draft"), ("plan", "accepted-stated")):
            self.assertIn(want, states)

    def test_the_inbox_and_the_data_hold_no_command_line_tool_name_scheme_or_live_form(self):
        tool = re.compile(r"\b(?:curl|wget|powershell|cmd|bash|python|strings|hexdump|objdump|ghidra|ida|yara|virustotal)\b", re.I)
        scheme = re.compile(r"(?i)(?:ht" + r"tps?|f" + r"tp)://")
        for root in (INBOX, EXAMPLES, REPO / "dissectlib" / "data" / "catalogues"):
            for p in sorted(root.rglob("*")):
                if p.is_file():
                    body = p.read_text(encoding="utf-8")
                    self.assertIsNone(tool.search(body), p.name)
                    self.assertIsNone(scheme.search(body), p.name)
                    self.assertNotRegex(body.replace("[@]", ""), r"[A-Za-z0-9]@[A-Za-z]", p.name)

    def test_the_held_back_hand_in_is_not_part_of_the_examples(self):
        self.assertNotIn("held[.]example[.]org", "".join(p.read_text(encoding="utf-8") for p in (EXAMPLES / "records").iterdir()))

    def test_no_text_of_the_examples_is_withheld_by_the_danger_screen_except_what_is_meant(self):
        for ident in ("fk.native-executable", "fk.script@1", "fk.script@2", "fk.office-document", "fk.portable-document", "fk.archive",
                      "ANL-0001", "ANL-0002", "ANL-0003", "ANL-0004", "ANL-0005", "ANL-0006", "cap.persistence", "fam.exampleware"):
            code, out, _ = run(["get", ident, "--json"])
            self.assertNotIn("withheld", json.dumps(json.loads(out)["notes"]), ident)


if __name__ == "__main__":
    unittest.main()

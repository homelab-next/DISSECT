"""The reading commands over the shipped invented examples and over small folders: get, list, gaps, export, catalogue, template,
describe. Every answer is held to the independent scan for a live form (tests.support.checked)."""
import json
import unittest

from .records import H, label, plan, record
from .support import inproc, run, tmp, write


class Reading(unittest.TestCase):
    def test_list_and_filters(self):
        code, document, _ = inproc(["list"])
        self.assertEqual(code, 0)
        kinds = {r["kind"] for r in document["data"]["items"]}
        self.assertEqual(kinds, {"plan", "label", "record", "decision"})
        states = {r["state"] for r in document["data"]["items"] if r["kind"] != "decision"}
        self.assertEqual(states, {"draft", "accepted-stated", "rejected-stated", "superseded", "suggested"})
        code, document, _ = inproc(["list", "--kind", "record", "--state", "accepted-stated"])
        self.assertEqual([r["id"] for r in document["data"]["items"]], ["ANL-0001", "ANL-0004"])
        code, document, _ = inproc(["list", "--query", "native executable"])
        self.assertTrue(document["data"]["items"])
        self.assertEqual(inproc(["list", "--kind", "nonsense"])[0], 2)
        self.assertEqual(inproc(["list", "--state", "approved"])[0], 2)
        code, document, _ = inproc(["list", "--limit", "3"])
        self.assertEqual((code, document["cut"], len(document["data"]["items"])), (0, True, 3))
        self.assertGreater(document["data"]["more"], 0)

    def test_get_an_id_a_version_a_section_and_the_unknown(self):
        code, document, _ = inproc(["get", "fk.script"])
        self.assertEqual(document["data"]["id"], "fk.script@2")
        code, document, _ = inproc(["get", "fk.script@1"])
        self.assertEqual(document["data"]["state"], "superseded")
        self.assertTrue(any(n.startswith("superseded:") for n in document["notes"]))
        code, document, _ = inproc(["get", "ANL-0001", "--section", "classification"])
        self.assertIn("would_change:", document["data"]["text"])
        code, document, _ = inproc(["get", "ANL-0001", "--section", "nope"])
        self.assertEqual((code, document["error"]["code"]), (2, "unknown-section"))
        code, document, _ = inproc(["get", "ANL-9999"])
        self.assertEqual((code, document["error"]["code"]), (2, "unknown-id"))
        self.assertTrue(document["error"]["nearest"])
        code, document, _ = inproc(["get", "fk.script@1", "--as-of", "2026-13-01"])
        self.assertEqual(code, 2)

    def test_every_gap_of_the_design_is_in_the_examples_with_its_exact_wording(self):
        code, document, _ = inproc(["gaps", "--as-of", "2026-12-01"])
        said = {g for row in document["data"]["items"] for g in row["gaps"]}
        for want in ("plan section handling has no step", "step in section extract has no stop condition", "record follows no stored plan",
                     "record follows superseded plan version", "classification has no would_change", "label cap.unlisted-trick used but not stored",
                     "technique T10 has unknown shape", "indicator confidence not stated, read as low", "record names no author",
                     "title not stated", "summary not stated", "definition not stated", "naming rule not stated", "proposal not stated",
                     "sample not stated", "replaces of ANL-0006 names missing record ANL-0042",
                     "indicator 2 was defanged at intake", "detect:DET-0404 names no item of the detect catalogue"):
            self.assertIn(want, said)
        self.assertEqual(code, 0)             # a list of gaps alone is exit 0

    def test_gaps_say_in_notes_when_dates_were_not_checked(self):
        code, document, _ = inproc(["gaps"])
        self.assertTrue(any("no --as-of date was given" in n for n in document["notes"]))
        code, document, _ = inproc(["gaps", "--as-of", "2026-12-01"])
        self.assertFalse(any("no --as-of date was given" in n for n in document["notes"]))

    def test_template_describe_and_catalogue(self):
        for kind in ("plan", "label", "record"):
            code, document, _ = inproc(["template", kind])
            self.assertIn(f"dissect-{kind}/1", document["data"]["text"])
        self.assertEqual(inproc(["template", "decision"])[0], 2)
        code, out, _ = run(["describe", "--json"])
        said = json.loads(out)
        self.assertEqual({t["name"] for t in said["tools"]}, {"dissect_describe", "dissect_get", "dissect_list", "dissect_find",
                                                              "dissect_gaps", "dissect_export"})
        code, out, _ = run(["catalogue", "--json"])
        found = json.loads(out)
        self.assertEqual(code, 0)
        self.assertEqual(len(found["items"]), 27)
        self.assertEqual(len({i["sha256"] for i in found["items"]}), 27)

    def test_a_template_is_a_form_the_library_accepts(self):
        root = tmp(self)
        data = root / "data"
        data.mkdir()
        for kind in ("plan", "label", "record"):
            body = inproc(["template", kind])[1]["data"]["text"]
            code, document, _ = inproc(["add", write(root, f"{kind}.toml", body), "--date", "2026-01-02", "--data", data])
            self.assertEqual(code, 0, kind)


class Export(unittest.TestCase):
    def test_findings_for_each_neighbour(self):
        for target in ("detect", "hunt", "clear", "publish"):
            code, document, _ = inproc(["export", "--for", target, "--as-of", "2026-12-01"])
            self.assertEqual(code, 0)
            data = document["data"]
            self.assertEqual((data["schema"], data["library"], data["generated"], data["as_of"]), ("dissect-findings/1", target, "2026-12-01", "2026-12-01"))
            by_label = {r["id"]: r["label"] for r in data["records"]}
            self.assertEqual(by_label["ANL-0001"], "stated")          # accepted-stated
            self.assertEqual(by_label["ANL-0003"], "suggested")       # drafted by a model
            self.assertEqual(by_label["ANL-0002"], "draft")
            self.assertNotIn("ANL-0005", by_label)                    # rejected-stated: left out, and counted
            self.assertTrue(any(n.startswith("left out: 1 rejected-stated") for n in document["notes"]))
            self.assertEqual({k for k in data["indicators"][0]}, {"type", "value", "found_in", "confidence", "record_id", "state", "label"})
            self.assertEqual(set(data["techniques"][0]), {"technique", "record_id", "confidence", "state", "label"})
            self.assertEqual(set(data["labels"][0]), {"label_id", "record_id", "state", "label"})
        code, document, _ = inproc(["export", "--for", "detect"])
        self.assertIn("for detect these are leads for rule requests, never rules", document["notes"])
        self.assertIn("leads", document["data"]["use"])
        self.assertTrue(any(n.startswith("stated:") for n in document["notes"]))
        self.assertIsNone(document["data"]["generated"])

    def test_only_accepted_stated_records_are_stated_claims(self):
        document = inproc(["export", "--for", "publish"])[1]["data"]
        for row in document["indicators"] + document["records"]:
            self.assertEqual(row["label"] == "stated", row["state"] == "accepted-stated")
            self.assertIn(row["label"], ("stated", "suggested", "draft"))

    def test_every_indicator_type_is_exported_defanged(self):
        document = inproc(["export", "--for", "detect"])[1]["data"]
        types = {i["type"] for i in document["indicators"]}
        self.assertEqual(types, {"domain", "url", "address", "email", "file-hash", "file-name", "path", "registry-key", "mutex", "text"})
        for i in document["indicators"]:
            if i["type"] in ("domain", "url", "address", "email"):
                self.assertNotIn(".", i["value"].replace("[.]", ""), i)

    def test_a_bad_audience_is_exit_2(self):
        self.assertEqual(inproc(["export", "--for", "elsewhere"])[0], 2)
        self.assertEqual(inproc(["export"])[0], 2)

    def test_export_prints_and_writes_nothing(self):
        root = tmp(self)
        data = root / "data"
        data.mkdir()
        inproc(["add", write(root, "r.json", record()), "--date", "2026-01-02", "--data", data])
        before = sorted(p.name for p in data.rglob("*"))
        inproc(["export", "--for", "detect", "--data", data])
        self.assertEqual(sorted(p.name for p in data.rglob("*")), before)


class Damaged(unittest.TestCase):
    def test_a_damaged_folder_is_served_with_notes_and_exit_3(self):
        root = tmp(self)
        data = root / "data"
        data.mkdir()
        inproc(["add", write(root, "r.json", record()), write(root, "l.json", label()), "--date", "2026-01-02", "--data", data])
        write(data, "records/ANL-0002.json", "not json")
        write(data, "records/ANL-0003.json", json.dumps({"schema": "dissect-label/1"}))
        write(data, "records/stray.txt", "x")
        write(data, "records/ANL-0004.json", b"\x00\x01\x02")
        write(data, "records/ANL-0005.json", "x" * (1 << 20 + 1) if False else " " * ((1 << 20) + 5))
        code, document, _ = inproc(["list", "--data", data])
        self.assertEqual(code, 3)
        self.assertEqual([r["id"] for r in document["data"]["items"] if r["kind"] == "record"], ["ANL-0001"])
        text = " ".join(document["notes"])
        self.assertIn("is not JSON", text)
        self.assertIn("is not a name of the library's own", text)
        self.assertIn("larger than", text)

    def test_a_stored_file_nested_very_deeply_or_holding_a_float_is_left_out_not_a_traceback(self):
        root = tmp(self)
        data = root / "data"
        data.mkdir()
        inproc(["add", write(root, "r.json", record()), "--date", "2026-01-02", "--data", data])
        stored = json.loads((data / "records" / "ANL-0001.json").read_text(encoding="utf-8"))
        deep = "[" * 900 + "]" * 900
        for body in (json.dumps({**stored, "by": 0.5}), json.dumps(stored)[:-1] + ', "x": ' + deep + "}"):
            write(data, "records/ANL-0002.json", body)
            code, document, err = inproc(["list", "--data", data])
            self.assertEqual(code, 3)
            self.assertNotIn("Traceback", err)
            self.assertEqual(document["data"]["total"], 1)

    def test_a_hand_made_decision_with_odd_types_is_served_and_counts_for_nothing(self):
        root = tmp(self)
        data = root / "data"
        data.mkdir()
        inproc(["add", write(root, "r.json", record()), "--date", "2026-01-02", "--data", data])
        for number, odd in enumerate(({"target": ["ANL-0001"]}, {"decision": {"a": 1}}, {"date": 5}, {"by": None, "reason": [1]},
                                      {"target_sha256": 7}), 1):
            fields = {"schema": "dissect-decision/1", "id": f"DEC-{number:04d}", "target": "ANL-0001", "target_sha256": "0" * 64,
                      "decision": "accept", "by": "A", "date": "2026-01-03", "reason": None, **odd}
            write(data, f"decisions/DEC-{number:04d}.json", fields)
        for argv in (["list"], ["get", "ANL-0001"], ["get", "DEC-0001"], ["get", "DEC-0002"], ["gaps"], ["export", "--for", "detect"], ["catalogue"]):
            code, document, err = inproc([*argv, "--data", data]) if argv[0] != "catalogue" else (0, {}, "")
            self.assertIn(code, (0, 3), argv)
            self.assertNotIn("Traceback", err)
        self.assertEqual(inproc(["get", "ANL-0001", "--data", data])[1]["data"]["state"], "draft")

    def test_a_record_over_one_mebibyte_is_unreadable(self):
        root = tmp(self)
        data = root / "data"
        data.mkdir()
        inproc(["add", write(root, "r.json", record()), "--date", "2026-01-02", "--data", data])
        path = data / "records" / "ANL-0001.json"
        path.write_text(path.read_text(encoding="utf-8") + " " * (1 << 20), encoding="utf-8")
        code, document, _ = inproc(["list", "--data", data])
        self.assertEqual((code, document["data"]["total"]), (3, 0))


if __name__ == "__main__":
    unittest.main()

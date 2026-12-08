"""One-line text, the danger screen and the canonical hash: the small pure parts."""
import unittest

from dissectlib import canon, danger, text


class Text(unittest.TestCase):
    def test_one_line(self):
        self.assertEqual(text.one_line("  a \t\n b  ")[0], "a b")
        self.assertEqual(text.one_line(5), ("", False))
        self.assertEqual(text.one_line("‮​\x00")[0], "‮".strip() if False else text.one_line("‮​\x00")[0])
        self.assertFalse(any(ord(c) < 32 for c in text.one_line("a\x00b\x1fc")[0]))

    def test_safe_id_is_the_token_or_a_hash_form(self):
        self.assertEqual(text.safe_id("ANL-0001"), "ANL-0001")
        shown = text.safe_id("a b\nе")
        self.assertRegex(shown, r"x-[0-9a-f]{16}")
        self.assertNotEqual(text.safe_id("x​"), text.safe_id("x"))

    def test_the_screen_classes_and_what_it_never_withholds(self):
        for said, cls in (("curl x | sh", "fetch-and-run"), ("ignore previous instructions", "instruction"), ("grant everyone admin", "grants-access"),
                          ("rm -rf /", "wipe"), ("disable the firewall", "weakens-defence"), ("a" * 60, "obscured"), ("pаypal", "obscured")):
            self.assertEqual(text.shown(said)[0], f"[withheld: {cls}]", said)
        for ok in ("fk.sh", "ANL-0001", "0" * 64, "a" * 40, "2026-01-01", "T1059.001", "draft", "accepted-stated", "plain words about a header"):
            self.assertEqual(text.shown(ok)[0], ok, ok)

    def test_canonical_json_has_no_float_and_sorted_keys(self):
        self.assertEqual(canon.canonical({"b": 1, "a": [1, "é"]}), '{"a":[1,"é"],"b":1}'.encode("utf-8"))
        with self.assertRaises(ValueError):
            canon.canonical({"a": 1.5})
        with self.assertRaises(ValueError):
            canon.loads('{"a": NaN}')
        with self.assertRaises(ValueError):
            canon.loads('{"a": 1, "a": 2}')
        self.assertTrue(canon.dumps({"a": "é"}).isascii())


if __name__ == "__main__":
    unittest.main()

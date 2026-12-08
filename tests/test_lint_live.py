"""The defanging rule of design 4.3, row by row: what is live-looking for each indicator type.

Every live-looking input is built here at run time by concatenation, so this file holds no live form. Decisions taken where
the design is silent about look-alikes:

* Only the ASCII forms `[.]` and `[@]` count as defanged. A full-width or other-script bracket pair does not: the dot
  or at-sign inside it is a bare one.
* A value is judged twice: as stored, and as a later NFKC reading with format and control characters removed (the
  reading every stored text gets, family ruling 2). It is live if EITHER reading is live. A full-width dot, a full-width
  at-sign or a zero-width character hidden inside a scheme therefore cannot be used to hide a live form.
* A look-alike of a LETTER (a Cyrillic or Greek letter in a scheme) is not a scheme: nothing could fetch it, and NFKC does not
  fold it. It is not live.
"""
import unittest

from dissectlib import lint

H = "ht" + "tp"
HS = "ht" + "tps"
F = "f" + "tp"
SCHEME_SEP = ":" + "//"
DOT = "."
AT = "@"

NETWORK = ("domain", "url", "address", "email")
LAX = ("file-name", "path", "registry-key", "mutex", "text")


def cases(*c):
    return c


class NetworkRows(unittest.TestCase):
    def check(self, value, live, types=NETWORK):
        for t in types:
            with self.subTest(type=t, value=value):
                self.assertEqual(lint.is_live(value, t), live)

    def test_a_bare_dot_is_live_in_lower_upper_and_mixed_case_hosts(self):
        for v in ("example" + DOT + "invalid", "EXAMPLE" + DOT + "INVALID", "ExAmPlE" + DOT + "InVaLiD",
                  "198" + DOT + "51" + DOT + "100" + DOT + "7"):
            self.check(v, True)

    def test_a_defanged_dot_is_not(self):
        for v in ("example[.]invalid", "EXAMPLE[.]INVALID", "198[.]51[.]100[.]7", "a[.][.]b", "[.]"):
            self.check(v, False)

    def test_one_bare_dot_among_defanged_ones_is_live(self):
        self.check("a[.]b" + DOT + "c[.]d", True)
        self.check("198[.]51" + DOT + "100[.]7", True)
        self.check("host[.]example[.]invalid" + DOT, True)
        self.check(DOT + "host[.]example", True)

    def test_a_dot_in_the_path_of_a_url_is_live_too(self):
        # design 4.3: EVERY dot of a network type is rewritten, the path's as well
        self.check("hxxps://example[.]invalid/a" + DOT + "b", True)
        self.check("hxxps://example[.]invalid/a[.]b", False)

    def test_a_bare_at_sign_is_live_and_a_defanged_one_is_not(self):
        self.check("user" + AT + "example[.]invalid", True)
        self.check("user[@]example[.]invalid", False)
        self.check("user[@]example[.]invalid" + AT, True)
        self.check("[@]", False)

    def test_each_scheme_in_every_case_is_live(self):
        for s in (H, HS, F):
            for form in (s, s.upper(), s.capitalize(), s[0].upper() + s[1:].lower(), s.swapcase()):
                self.check(form + SCHEME_SEP + "example[.]invalid", True)
                self.check("x " + form + SCHEME_SEP + "example[.]invalid", True)

    def test_the_rewritten_schemes_are_not_live(self):
        for v in ("hxxp" + SCHEME_SEP + "example[.]invalid", "hxxps" + SCHEME_SEP + "example[.]invalid/p",
                  "fxp" + SCHEME_SEP + "files[.]example[.]invalid", "HXXP" + SCHEME_SEP + "example[.]invalid"):
            self.check(v, False)

    def test_a_port_and_other_punctuation_are_not_live(self):
        self.check("example[.]invalid:8080/p?q=1", False)
        self.check("", False)

    def test_the_design_examples_in_defanged_form_are_clean(self):
        for v in ("hxxp://example[.]invalid", "hxxps://example[.]invalid/path", "198[.]51[.]100[.]7",
                  "user[@]example[.]invalid", "fxp://files[.]example[.]invalid"):
            self.check(v, False)


class LaxRows(unittest.TestCase):
    TYPES = LAX + ("ja3-fingerprint", "", "Domain ")  # an unknown type reads by the second row

    def check(self, value, live):
        for t in self.TYPES:
            with self.subTest(type=t, value=value):
                self.assertEqual(lint.is_live(value, t), live)

    def test_a_dot_is_kept_and_is_not_live(self):
        for v in ("update.tmp", "C:\\Users\\Public\\fake.dll", "Global\\Example.Mutex", "HKCU\\Software\\Example.Key",
                  "a.b.c", "see example.invalid for more"):
            self.check(v, False)

    def test_a_bare_at_sign_is_live(self):
        self.check("name" + AT + "x", True)
        self.check(AT, True)
        self.check("[@]" + AT, True)

    def test_a_defanged_at_sign_is_not(self):
        self.check("name[@]x", False)
        self.check("[@][@]", False)

    def test_a_scheme_anywhere_in_any_case_is_live(self):
        for s in (H, HS, F):
            for form in (s, s.upper(), s.capitalize(), s.swapcase()):
                self.check("see " + form + SCHEME_SEP + "x[.]invalid for more", True)
                self.check(form + SCHEME_SEP, True)

    def test_a_rewritten_scheme_is_not(self):
        self.check("see hxxp" + SCHEME_SEP + "x.invalid and fxp" + SCHEME_SEP + "y.invalid", False)

    def test_a_scheme_name_without_the_separator_is_not_a_scheme(self):
        self.check(H + " is a protocol; " + F + " too", False)
        self.check(H + ":/x", False)

    def test_an_unknown_type_is_read_by_the_second_row_not_the_first(self):
        # a dot is kept for an unknown type (the cautious default of an unknown word is the design's second row)
        self.assertFalse(lint.is_live("a.b", "no-such-type"))
        self.assertTrue(lint.is_live("a" + AT + "b", "no-such-type"))
        self.assertTrue(lint.is_live(H + SCHEME_SEP + "a", "no-such-type"))


class HashRows(unittest.TestCase):
    def test_lengths_32_40_64_of_hex_digits_are_not_live_in_any_case(self):
        for n in (32, 40, 64):
            for v in ("a" * n, "A" * n, "0123456789abcdefABCDEF"[:16] * (n // 16) + "ab" * ((n % 16) // 2)):
                with self.subTest(n=n, v=v):
                    self.assertEqual(len(v), n)
                    self.assertFalse(lint.is_live(v, "file-hash"))

    def test_other_lengths_are_live(self):
        for n in (0, 1, 31, 33, 39, 41, 63, 65, 128):
            with self.subTest(n=n):
                self.assertTrue(lint.is_live("a" * n, "file-hash"))

    def test_a_non_hex_digit_is_live(self):
        for bad in ("g", "z", " ", "-", "[.]", AT, DOT):
            for n in (32, 40, 64):
                with self.subTest(bad=bad, n=n):
                    self.assertTrue(lint.is_live("a" * (n - 1) + bad, "file-hash"))

    def test_white_space_around_a_hash_is_live(self):
        self.assertTrue(lint.is_live("a" * 32 + "\n", "file-hash"))
        self.assertTrue(lint.is_live(" " + "a" * 40, "file-hash"))

    def test_a_scheme_in_a_hash_value_is_live(self):
        self.assertTrue(lint.is_live(H + SCHEME_SEP + "a" * 40, "file-hash"))

    def test_a_defanged_form_is_not_a_hash(self):
        self.assertTrue(lint.is_live("example[.]invalid", "file-hash"))


class LookAlikes(unittest.TestCase):
    def test_a_full_width_bracket_is_not_the_defanged_form(self):
        # "[.]" written with full-width brackets keeps a bare ASCII dot inside it
        v = "example\uff3b" + DOT + "\uff3dinvalid"
        for t in NETWORK:
            self.assertTrue(lint.is_live(v, t), t)
        self.assertTrue(lint.is_live("user\uff3b" + AT + "\uff3dexample[.]invalid", "email"))

    def test_a_full_width_dot_or_at_sign_is_read_as_what_it_folds_to(self):
        for t in NETWORK:
            self.assertTrue(lint.is_live("example\uff0einvalid", t), t)
            self.assertTrue(lint.is_live("user\uff20example[.]invalid", t), t)
        self.assertTrue(lint.is_live("name\uff20x", "text"))
        self.assertFalse(lint.is_live("a\uff0eb", "text"))  # a dot is kept for the second row

    def test_a_one_dot_leader_is_read_as_a_dot(self):
        self.assertTrue(lint.is_live("example\u2024invalid", "domain"))

    def test_hidden_characters_inside_a_scheme_do_not_hide_it(self):
        for hidden in ("\u200b", "\u200d", "\u00ad", "\x00", "\ufeff"):
            v = "ht" + hidden + "tp" + SCHEME_SEP + "x[.]invalid"
            for t in NETWORK + LAX:
                self.assertTrue(lint.is_live(v, t), (t, hidden))

    def test_a_letter_look_alike_is_not_a_scheme(self):
        cyr = "\u04bb" + "ttps" + SCHEME_SEP + "x[.]invalid"   # Cyrillic shha for h
        for t in NETWORK + LAX:
            self.assertFalse(lint.is_live(cyr, t), t)

    def test_a_non_text_value_is_never_called_safe(self):
        for v in (None, 7, 1.5, ["a"], {"a": 1}):
            self.assertTrue(lint.is_live(v, "domain"))


class ScanText(unittest.TestCase):
    def test_a_clean_text_has_no_finding(self):
        for t in ("", "nothing here", "see hxxp" + SCHEME_SEP + "x[.]invalid", "a[@]b", "ends with a dot" + DOT):
            self.assertEqual(lint.scan_text(t), [], t)

    def test_a_scheme_in_any_case_is_found(self):
        for s in (H, HS, F):
            for form in (s, s.upper(), s.swapcase()):
                got = lint.scan_text("note " + form + SCHEME_SEP + "x[.]invalid")
                self.assertTrue(got, form)

    def test_a_bare_at_sign_is_found_and_a_defanged_one_is_not(self):
        self.assertTrue(lint.scan_text("name" + AT + "x"))
        self.assertEqual(lint.scan_text("name[@]x"), [])
        self.assertTrue(lint.scan_text("name[@]x and " + AT))

    def test_a_finding_never_repeats_the_live_form(self):
        text = "go to " + H + SCHEME_SEP + "evil[.]invalid or mail a" + AT + "b"
        for line in lint.scan_text(text):
            self.assertNotIn(H + SCHEME_SEP, line)
            self.assertNotIn(AT, line)

    def test_a_hidden_character_does_not_hide_a_scheme_in_text(self):
        self.assertTrue(lint.scan_text("ht\u200btp" + SCHEME_SEP + "x"))
        self.assertTrue(lint.scan_text("a\uff20b"))

    def test_a_dot_alone_is_not_a_finding_in_free_text(self):
        self.assertEqual(lint.scan_text("a sentence. another.invalid"), [])

    def test_not_a_string_has_no_finding(self):
        for v in (None, 3, ["a"]):
            self.assertEqual(lint.scan_text(v), [])


if __name__ == "__main__":
    unittest.main()

"""THE TWO DEFANG JUDGES MUST AGREE. `dissectlib.defang` (the library) and `dissectlib.lint` (the independent checker, written from
design 4.3 alone) are two statements of one rule. For a seeded generator of thousands of values per indicator type (schemes in every
case, dots and at-signs, bracket forms, look-alike brackets, hidden characters, nested and repeated forms, empty and huge values):

  * what `defang` makes of a value is NEVER live by `lint.is_live` for the type it keeps, and never trips `lint.scan_text`;
  * `defang` is idempotent;
  * a value `lint.is_live` calls live is always changed by `defang`.

Every live-looking input is built at run time from pieces, so no file of the repository holds a live form."""
import random
import unittest

from dissectlib import defang, lint

TYPES = ("domain", "url", "address", "email", "file-hash", "file-name", "path", "registry-key", "mutex", "text",
         "service-name", "", "Domain", "URL ", "x" * 70)
HT = "ht" + "tp"
SCHEMES = [HT, HT + "s", "f" + "tp", "HT" + "TP", "Ht" + "tPs", "F" + "TP", "hxxp", "hxxps", "fxp", "ht" + "tp" + "x", "x" + HT]
HOSTS = ["example.invalid", "a.b.c.example.net", "198.51.100.7", "203.0.113.200", "user", "x", "evil.example.com", "a", "k9.test"]
DOTS = [".", "[.]", "(.)", "{.}", "\uff3b.\uff3d", "[\uff0e]", "[\u2024]", "\u3002", "\ufe52", "\uff0e", "\u2024", "[.", ".]", "[[.]]",
        "[.[.]]", "[..]", "[.].", ".[.]", "\u3010.\u3011", "<.>", "\u02d9"]
ATS = ["@", "[@]", "(@)", "\uff20", "\ufe6b", "[\uff20]", "\uff3b@\uff3d", "[@", "@]", "[[@]]", "[@[@]]", "[@].", "@[@]", "\u2060@", "\u00e0@"]
HIDDEN = ["\u200b", "\u200c", "\u200d", "\u2060", "\ufeff", "\u00ad", "\u202e", "\u202d", "\u2066", "\x00", "\x07", "\x1b", "\t", "\n",
          "\r", "\x7f", "\u0085", "\u2028", "\ud7ff", "\U000e0041"]
SEPARATORS = ["://", ":/\u200b/", ":\u200b//", "\uff1a//", ":\uff0f\uff0f", ":/\u2060/", ":\x00//", ":\n//", "\uff1a\uff0f\uff0f"]
HEX = "0123456789abcdefABCDEF"


def pick(rng, items):
    return items[rng.randrange(len(items))]


def sprinkle(rng, text):
    """Put hidden characters at random places inside the text."""
    out = list(text)
    for _ in range(rng.choice((0, 0, 1, 2, 5))):
        out.insert(rng.randrange(len(out) + 1), pick(rng, HIDDEN))
    return "".join(out)


def value(rng):
    """One hostile value, built at run time."""
    shape = rng.randrange(12)
    if shape == 0:
        return ""
    if shape == 1:
        return "".join(rng.choice(HEX) for _ in range(pick(rng, (31, 32, 33, 39, 40, 41, 63, 64, 65, 128))))
    if shape == 2:
        return pick(rng, SCHEMES) + pick(rng, SEPARATORS) + pick(rng, HOSTS).replace(".", pick(rng, DOTS)) + "/p" + pick(rng, DOTS) + "x"
    if shape == 3:
        return pick(rng, HOSTS).replace(".", pick(rng, DOTS)) + pick(rng, ATS) + pick(rng, HOSTS).replace(".", pick(rng, DOTS))
    if shape == 4:
        return pick(rng, HOSTS) + pick(rng, ATS) * rng.randint(1, 4) + pick(rng, DOTS) * rng.randint(1, 4)
    if shape == 5:
        return "".join(pick(rng, DOTS + ATS + HOSTS + SCHEMES + SEPARATORS + ["/", " ", "a", "1"]) for _ in range(rng.randint(1, 14)))
    if shape == 6:
        return sprinkle(rng, pick(rng, SCHEMES) + "://" + pick(rng, HOSTS))
    if shape == 7:
        return ("a" + pick(rng, DOTS) + pick(rng, ATS)) * rng.choice((50, 500, 2000))
    if shape == 8:
        return pick(rng, HOSTS) + pick(rng, DOTS) + sprinkle(rng, pick(rng, SCHEMES)) + pick(rng, SEPARATORS)
    if shape == 9:
        return "C:\\Users\\x" + pick(rng, ATS) + "\\" + pick(rng, HOSTS) + pick(rng, DOTS) + "key"
    if shape == 10:
        return sprinkle(rng, "".join(pick(rng, HOSTS + DOTS + ATS) for _ in range(rng.randint(1, 5))))
    return pick(rng, SCHEMES) * rng.randint(2, 6) + pick(rng, SEPARATORS) * rng.randint(1, 3)


class TwoJudges(unittest.TestCase):
    PER_TYPE = 2500

    def test_what_defang_makes_is_never_live_and_defang_is_idempotent_and_a_live_value_is_changed(self):
        rng = random.Random(20261208)
        seen_live = seen = 0
        for kind in TYPES:
            for _ in range(self.PER_TYPE):
                raw = value(rng)
                kept, out, as_text = defang.indicator(kind, raw)
                with self.subTest(kind=kind[:12], value=raw[:60]):
                    seen += 1
                    self.assertFalse(lint.is_live(out, kept), "defang left a live form")
                    self.assertEqual(lint.scan_text(out), [], "defang left a scheme or an at-sign")
                    self.assertEqual(defang.indicator(kept, out), (kept, out, False), "not idempotent")
                    if lint.is_live(raw, kind):
                        seen_live += 1
                        self.assertNotEqual((kept, out), (kind, raw), "the checker calls it live and defang left it alone")
        self.assertGreater(seen_live, seen // 4, "the generator must produce live values")

    def test_the_text_rules_agree_too(self):
        rng = random.Random(7)
        for _ in range(6000):
            raw = value(rng) + pick(rng, ["", "\n", " ", " see " + HT + "://"]) + value(rng)
            for name, made in (("prose", defang.prose(raw)), ("guard_text", defang.guard_text(raw))):
                with self.subTest(name=name, value=raw[:60]):
                    self.assertEqual(lint.scan_text(made), [])
                    self.assertEqual(made, defang.prose(made) if name == "prose" else defang.guard_text(made), "not idempotent")

    def test_an_id_in_an_id_column_is_the_one_exemption_and_both_judges_say_so(self):
        exact = "fk.x-y@12"
        self.assertEqual(defang.guard({"id": exact, "note": exact}), {"id": exact, "note": "fk.x-y[@]12"})
        self.assertEqual(lint.scan_text(exact), ["a bare at-sign (offset 6)"])         # the text scan itself stays strict
        self.assertEqual(lint._scan_output(exact, "id"), [])
        self.assertNotEqual(lint._scan_output(exact, "title"), [])
        self.assertNotEqual(lint._scan_output(exact + " ", "id"), [])                 # exact shape only


if __name__ == "__main__":
    unittest.main()

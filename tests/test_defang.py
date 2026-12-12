"""THE DEFANGING RULE (design 4.3): the table for every type, idempotence, nothing live afterwards, and no way back.

A live-looking value is built here by concatenation so that this file holds no live form of its own."""
import ast
import random
import re
import unittest

from dissectlib import defang

from .support import REPO

H = "ht" + "tp"
S = H + "s"
F = "f" + "tp"


def live(text):
    """A small independent scan for a live form in a value of a network type: a bare `.`, a bare `@`, or a scheme."""
    bare = text.replace("[.]", "").replace("[@]", "")
    return "." in bare or "@" in bare or re.search(r"(?i)(https?|ftp)://", text) is not None


class Table(unittest.TestCase):
    def test_network_types_every_dot_every_at_and_the_scheme(self):
        rows = [
            ("url", f"{H}://example.invalid", "hxxp://example[.]invalid"),
            ("url", f"{S}://example.invalid/path", "hxxps://example[.]invalid/path"),
            ("url", f"{S.upper()}://Example.INVALID/a.b?c=d@e", "hxxps://Example[.]INVALID/a[.]b?c=d[@]e"),
            ("url", f"{F}://files.example.invalid", "fxp://files[.]example[.]invalid"),
            ("url", f"{H.title()}://x.test", "hxxp://x[.]test"),
            ("domain", "www.example.com", "www[.]example[.]com"),
            ("domain", "example.org.", "example[.]org[.]"),
            ("address", "198.51.100.7", "198[.]51[.]100[.]7"),
            ("address", "[2001:db8::1]", "[2001:db8::1]"),
            ("email", "user@example.invalid", "user[@]example[.]invalid"),
            ("email", "a.b@c.d@e", "a[.]b[@]c[.]d[@]e"),
            ("domain", f"before {H}://example.test", "before hxxp://example[.]test"),
        ]
        for kind, given, want in rows:
            with self.subTest(kind=kind, given=given):
                self.assertEqual(defang.apply(kind, given), want)

    def test_other_types_schemes_and_at_signs_but_dots_kept(self):
        rows = [
            ("file-name", "report.final.doc", "report.final.doc"),
            ("file-name", f"see {H}://example.invalid and {S.upper()}://x.test/a", "see hxxp://example.invalid and hxxps://x.test/a"),
            ("path", "C:\\docs\\a@b", "C:\\docs\\a[@]b"),
            ("registry-key", f"HK\\Software\\{F}://x.invalid", "HK\\Software\\fxp://x.invalid"),
            ("mutex", "name@1.2", "name[@]1.2"),
            ("text", f"{H.upper()}://a.b", "hxxp://a.b"),
            ("no-such-type", f"{H}://a.b@c", "hxxp://a.b[@]c"),
        ]
        for kind, given, want in rows:
            with self.subTest(kind=kind, given=given):
                self.assertEqual(defang.apply(kind, given), want)

    def test_a_file_hash_is_hex_only_else_it_is_text(self):
        for digits in (32, 40, 64):
            value = "ab01" * (digits // 4) + "AB" * ((digits % 4) // 2)
            self.assertEqual(defang.indicator("file-hash", value[:digits]), ("file-hash", value[:digits], False))
        for bad in ("a" * 31, "a" * 33, "g" * 32, "a" * 64 + "0", "", f"{H}://x.test/" + "a" * 32, "ab@" + "a" * 32):
            kind, value, note = defang.indicator("file-hash", bad)
            self.assertEqual((kind, note), ("text", True), bad)
            self.assertFalse(live(value.replace(".", "")), bad)

    def test_prose_is_the_other_rule(self):
        self.assertEqual(defang.prose(f"it called {H}://x.test as a@b"), "it called hxxp://x.test as a[@]b")

    def test_other_live_link_forms_are_defanged_in_prose_and_in_every_output(self):
        js = "java" + "script"
        forms = {
            "[x](//evil.com)": "[x]([//]evil.com)",
            f"[x]({js}:alert(1))": f"[x]({js}[:]alert(1))",
            f"click {js.upper()}:void(0)": f"click {js.upper()}[:]void(0)",
            "<img src=//host/a.png>": "<img src=[//]host/a.png>",
            '<a href="//host/x">': '<a href="[//]host/x">',
            "vb" + "script:msgbox": "vb" + "script[:]msgbox",
            "data:text/html;base64,AAAA": "data[:]text/html;base64,AAAA",
        }
        for given, want in forms.items():
            with self.subTest(given=given):
                self.assertEqual(defang.prose(given), want)
                self.assertEqual(defang.guard_text(given), want)
                self.assertEqual(defang.prose(want), want)               # idempotent
                self.assertEqual(defang.guard({"findings": [{"text": given}]}), {"findings": [{"text": want}]})
        for kind in defang.TYPES:
            if kind != "file-hash":
                self.assertIn("[//]", defang.apply(kind, "//evil.com/x"), kind)
        # plain text is left alone: a path, a fraction, a comment mark, a sentence about data
        for plain in ("/usr//bin/x", "and//or", "a // b", "https-less file:///etc/x", "the data: a table", "see java and script"):
            self.assertEqual(defang.prose(plain), plain)

    def test_a_value_is_never_rejected_only_rewritten(self):
        kind, value, _ = defang.indicator("url", f"{H}://example.invalid")
        self.assertEqual((kind, value), ("url", "hxxp://example[.]invalid"))


class Properties(unittest.TestCase):
    ALPHABET = ["a", "B", ".", "@", "[", "]", "[.]", "[@]", H, S, F, "://", ":", "/", " ", "x", "0", "hxxp", "fxp", "..", "@@"]

    def values(self, count=3000):
        rnd = random.Random(7)
        for _ in range(count):
            yield "".join(rnd.choice(self.ALPHABET) for _ in range(rnd.randint(0, 14)))

    def test_idempotent_for_every_type(self):
        for kind in (*defang.TYPES, "odd"):
            for value in self.values(800):
                once = defang.indicator(kind, value)
                twice = defang.indicator(once[0], once[1])
                self.assertEqual(once[:2], twice[:2], (kind, value))
                self.assertFalse(twice[2] and once[0] != "text")

    def test_nothing_live_is_left(self):
        for value in self.values():
            for kind in defang.NETWORK:
                self.assertFalse(live(defang.apply(kind, value)), (kind, value))
            other = defang.apply("text", value)
            self.assertIsNone(re.search(r"(?i)(https?|ftp)://", other), value)
            self.assertNotIn("@", other.replace("[@]", ""), value)

    def test_the_at_of_an_id_and_version_is_left_alone_only_in_an_id_field_by_exact_shape(self):
        """Ruling 7: in a sentence a bare at-sign is live, whatever it sits between."""
        self.assertEqual(defang.guard_text("fk.script@1 and cap.xy@12"), "fk.script[@]1 and cap.xy[@]12")
        self.assertEqual(defang.guard_text("a@b " + H + "://x"), "a[@]b hxxp://x")
        document = {"data": {"id": "fk.script@1", "related": ["cap.xy@12", "fk.script@1.example", "x fk.script@1"],
                             "title": "fk.script@1", "items": [{"id": "fam.a-b@3", "record_id": "fk.a@1 "}]}}
        self.assertEqual(defang.guard(document), {"data": {"id": "fk.script@1", "related": ["cap.xy@12", "fk.script[@]1.example",
                         "x fk.script[@]1"], "title": "fk.script[@]1", "items": [{"id": "fam.a-b@3", "record_id": "fk.a[@]1 "}]}})

    def test_guard_defangs_a_network_table_whatever_it_was_given(self):
        document = {"x": [{"type": "domain", "value": "evil.example.com", "found_in": f"{H}://a.b"}]}
        self.assertEqual(defang.guard(document), {"x": [{"type": "domain", "value": "evil[.]example[.]com",
                                                         "found_in": "hxxp://a.b"}]})


class NoWayBack(unittest.TestCase):
    """There is NO refang function: nothing in the package turns `[.]` back into `.` or `hxxp` back into a scheme."""

    BACK = {".", "@", "http", "https", "ftp", H + "://", S + "://", F + "://"}
    MARKS = ("[.]", "[@]", "hxxp", "fxp", r"\[\.\]", r"\[@\]")

    def trees(self):
        for path in sorted((REPO / "dissectlib").glob("*.py")):
            yield path.name, ast.parse(path.read_text(encoding="utf-8"))

    WORDS = r"(?i)refang|unfang|re_fang|re-fang|unhxxp|undefang|fang_back|to_live|make_live|revive|restore_live"

    def test_no_name_says_refang(self):
        """Ruling 2 of the reconciliation: neither the library nor the checker holds a function, argument or command that turns a
        defanged value live. The NAMES of the whole package are read (functions, classes, arguments, variables, attributes,
        keywords, the strings given to add_parser, add_argument and the like); a plain sentence of documentation or a comment
        that says there is no such thing is allowed."""
        for name, tree in self.trees():
            for node in ast.walk(tree):
                words = [getattr(node, "name", None), getattr(node, "id", None), getattr(node, "attr", None),
                         getattr(node, "arg", None)]
                if isinstance(node, ast.Call) and getattr(node.func, "attr", "") in ("add_parser", "add_argument", "add_subparsers"):
                    words += [a.value for a in node.args if isinstance(a, ast.Constant) and isinstance(a.value, str)]
                for word in words:
                    if isinstance(word, str):
                        self.assertNotRegex(word, self.WORDS, f"{name}: {word}")

    def test_no_command_argument_or_tool_has_such_a_name(self):
        from dissectlib import cli, describe, mcp
        top = cli.parser()
        subs = [a for a in top._actions if a.choices][0].choices
        names = list(subs) + [a.dest for p in subs.values() for a in p._actions] + [c["name"] for c in describe.COMMANDS]
        names += [t["name"] for t in mcp.TOOL_LIST] + [n for t in mcp.TOOL_LIST for n in t["inputSchema"]["properties"]]
        for name in names:
            self.assertNotRegex(str(name), self.WORDS)

    def test_no_call_puts_a_dot_an_at_or_a_scheme_where_a_defanged_mark_was(self):
        for name, tree in self.trees():
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in ("replace", "sub", "subn"):
                    consts = [a.value for a in node.args if isinstance(a, ast.Constant) and isinstance(a.value, str)]
                    if any(any(m in c for m in self.MARKS) for c in consts):
                        for other in consts:
                            self.assertNotIn(other, self.BACK, f"{name} line {node.lineno}")
                            self.assertFalse(other.endswith("://"), f"{name} line {node.lineno}")
                    # the replacement of a substitution that matches a defanged mark is never a live character
                    if node.func.attr in ("sub", "subn") and len(node.args) >= 2 and isinstance(node.args[0], ast.Constant):
                        pattern = str(node.args[0].value)
                        if any(m in pattern for m in self.MARKS) and isinstance(node.args[1], ast.Constant):
                            self.assertNotIn(node.args[1].value, self.BACK)

    def test_the_command_does_not_exist(self):
        from .support import inproc
        for word in ("refang", "unfang"):
            code, document, _ = inproc([word, "x"])
            self.assertEqual(code, 2)
            self.assertEqual(document["error"]["code"], "unknown-argument")


if __name__ == "__main__":
    unittest.main()

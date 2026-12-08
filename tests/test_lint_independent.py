"""The checker shares nothing with the library: it imports the standard library only and no dissectlib module, imports no
network or process library, reads a clock nowhere, writes nothing, and holds no function that turns a defanged value back into
a live one. Checked by reading its syntax tree. (The package `__init__` may hold more than a docstring in the merged
repository: only lint.py is read here.)"""
import ast
import os
import sys
import unittest

LINT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "dissectlib", "lint.py")

NETWORK_OR_PROCESS = {"subprocess", "shutil", "http", "socket", "urllib", "ftplib", "smtplib", "telnetlib", "requests",
                      "ssl", "asyncio", "multiprocessing", "ctypes", "webbrowser", "xmlrpc", "imaplib", "poplib",
                      "socketserver", "signal", "pty", "tempfile", "time", "random", "secrets", "locale", "getpass"}


def imported(tree):
    out = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            out += [(a.name.split(".")[0], 0) for a in node.names]
        elif isinstance(node, ast.ImportFrom):
            out.append(((node.module or "").split(".")[0], node.level))
    return out


def call_name(node):
    fn = node.func
    if isinstance(fn, ast.Name):
        return fn.id
    if isinstance(fn, ast.Attribute):
        return fn.attr
    return ""


def docstring_nodes(tree):
    out = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.ClassDef, ast.AsyncFunctionDef)):
            body = node.body
            if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant) \
                    and isinstance(body[0].value.value, str):
                out.add(id(body[0].value))
    return out


class Independent(unittest.TestCase):
    def setUp(self):
        with open(LINT, encoding="utf-8") as fh:
            self.source = fh.read()
        self.tree = ast.parse(self.source)

    def test_only_the_standard_library_is_imported(self):
        for name, level in imported(self.tree):
            with self.subTest(name):
                self.assertEqual(level, 0, "a relative import")
                self.assertIn(name, sys.stdlib_module_names)
                self.assertNotEqual(name, "dissectlib")

    def test_no_dissectlib_module_is_imported_in_any_form(self):
        for node in ast.walk(self.tree):
            if isinstance(node, ast.ImportFrom):
                self.assertEqual(node.level, 0)
                self.assertNotIn("dissectlib", node.module or "")
            if isinstance(node, ast.Import):
                for a in node.names:
                    self.assertNotIn("dissectlib", a.name)

    def test_no_import_is_hidden_in_a_call(self):
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Call):
                self.assertNotIn(call_name(node), ("__import__", "import_module", "exec", "eval", "system",
                                                   "popen", "run", "Popen", "spawn", "fork"))

    def test_no_network_or_process_library_and_no_clock_or_random(self):
        for name, _ in imported(self.tree):
            with self.subTest(name):
                self.assertNotIn(name, NETWORK_OR_PROCESS)

    def test_it_reads_no_clock(self):
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Call):
                self.assertNotIn(call_name(node), ("now", "today", "utcnow", "time", "monotonic", "perf_counter",
                                                   "gmtime", "localtime", "strftime", "getenv_clock"))

    def test_it_writes_nothing(self):
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Call):
                name = call_name(node)
                self.assertNotIn(name, ("write", "writelines", "remove", "unlink", "rename", "replace_file", "mkdir",
                                        "makedirs", "rmdir", "rmtree", "chmod", "touch", "symlink", "write_text",
                                        "write_bytes", "truncate"))
                if name == "open":
                    mode = node.args[1] if len(node.args) > 1 else None
                    self.assertTrue(isinstance(mode, ast.Constant) and mode.value == "rb", "open only to read bytes")

    def test_it_never_walks_into_a_sample_path(self):
        # it opens only files it lists in the data folder or the catalogue files it is given: no glob, no walk
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Call):
                self.assertNotIn(call_name(node), ("walk", "glob", "rglob", "scandir", "iglob"))

    def test_no_function_turns_a_defanged_value_back_into_a_live_one(self):
        marks = ("[.]", "[@]", "hxxp", "fxp")
        live = ("http", "ftp", ".", "@")
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Call) and call_name(node) in ("replace", "sub", "subn", "translate", "maketrans"):
                args = node.args
                if args and isinstance(args[0], ast.Constant) and isinstance(args[0].value, str) \
                        and any(m in args[0].value or m in args[0].value.replace("\\", "") for m in marks):
                    repl = args[1] if len(args) > 1 else None
                    self.assertTrue(isinstance(repl, ast.Constant) and repl.value == "",
                                    f"line {node.lineno}: a defanged mark may only be deleted, never rewritten")
                for a in args[1:]:
                    if isinstance(a, ast.Constant) and isinstance(a.value, str) and a.value:
                        for m in marks:
                            if args and isinstance(args[0], ast.Constant) and isinstance(args[0].value, str) \
                                    and m in args[0].value:
                                self.assertFalse(any(x in a.value for x in live))

    def test_no_function_is_named_for_undoing_a_defanging(self):
        for node in ast.walk(self.tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.assertNotRegex(node.name.lower(), r"refang|unfang|fang_back|to_live|make_live|restore|revive|undefang")

    def test_no_text_in_code_builds_a_live_scheme(self):
        skip = docstring_nodes(self.tree)
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in skip:
                v = node.value.lower()
                self.assertNotIn("http" + "://", v)
                self.assertNotIn("https" + "://", v)
                self.assertNotIn("ftp" + "://", v)

    def test_the_module_has_no_function_that_returns_a_live_form(self):
        import importlib
        lint = importlib.import_module("dissectlib.lint")
        for text in ("example[.]invalid", "user[@]example[.]invalid", "hxxp" + ":" + "//a[.]b"):
            for t in ("domain", "url", "email", "text"):
                self.assertFalse(lint.is_live(text, t))
            self.assertEqual(lint.scan_text(text), [])
        public = [n for n in dir(lint) if not n.startswith("_") and callable(getattr(lint, n))
                  and getattr(getattr(lint, n), "__module__", "") == "dissectlib.lint"]
        self.assertTrue({"is_live", "scan_text", "check_folder", "derive_states", "derive_gaps", "check_answer",
                         "check_findings", "main"} <= set(public))

    def test_importing_it_runs_nothing(self):
        # a module level statement is a definition, an import, a constant or the main guard
        for node in self.tree.body:
            ok = isinstance(node, (ast.Import, ast.ImportFrom, ast.FunctionDef, ast.ClassDef, ast.Assign, ast.If, ast.Expr))
            self.assertTrue(ok, ast.dump(node)[:60])
            if isinstance(node, ast.Expr):
                self.assertIsInstance(node.value, ast.Constant)  # the docstring
            if isinstance(node, ast.If):
                self.assertIn("__main__", ast.dump(node.test))


if __name__ == "__main__":
    unittest.main()

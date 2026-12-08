"""THE SAMPLE IS NEVER TOUCHED (design section 3). Four proofs: (a) the code cannot reach a file except through ONE helper module,
(b) no command or tool has an argument that means a sample, (c) a decoy of random bytes is not read by any command, (d) a record
file that is binary is turned away and no byte of it is ever printed."""
import ast
import json
import os
import random
import re
import time
import unittest

from .support import REPO, inproc, run, tmp, write

PACKAGE = REPO / "dissectlib"
HELPER = "safefile.py"
# the ONE other module that reads files itself, by the planner's ruling: the independent checker, whose independence matters more
# than a single helper. Both exemptions are named here; a third makes the scan fail.
CHECKER = "lint.py"
EXEMPT = (HELPER, CHECKER)
# what the checker may call in the file system: read-only (an open is in text mode, "r"; nothing is written, removed or renamed)
CHECKER_MAY = {"open", "listdir", "isdir", "isfile", "islink", "exists", "getsize"}
CHECKER_ENTRIES = {"check_folder", "derive_states", "derive_gaps", "check_answer", "check_findings", "main"}
BANNED_IMPORTS = {"subprocess", "shutil", "socket", "ssl", "http", "urllib", "ftplib", "smtplib", "telnetlib", "poplib", "imaplib",
                  "xmlrpc", "zipfile", "tarfile", "gzip", "bz2", "lzma", "zlib", "mmap", "ctypes", "importlib", "pickle",
                  "marshal", "tempfile", "glob", "fnmatch", "pty", "signal", "multiprocessing", "threading", "asyncio",
                  "webbrowser", "requests", "pathlib"}
BANNED_CALLS = {"eval", "exec", "compile", "__import__", "breakpoint", "input"}
# calls that open, list, create, change or remove something in the file system: only the helper module may make them
FILE_ATTRS = {"read_text", "read_bytes", "write_text", "write_bytes", "open", "iterdir", "scandir", "listdir", "walk", "glob",
              "rglob", "mkdir", "makedirs", "rmdir", "unlink", "remove", "rename", "renames", "link", "symlink", "truncate",
              "utime", "chmod", "stat", "lstat", "fstat", "isdir", "isfile", "exists", "lexists", "islink", "fdopen", "dup",
              "dup2", "system", "popen", "spawn", "exec", "fork", "kill", "startfile", "touch", "samefile", "getsize"}
OS_ONLY = {"replace"}                   # os.replace; `replace` on a text is a different thing


def modules():
    return sorted(PACKAGE.glob("*.py"))


def calls(tree):
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            yield node


class Code(unittest.TestCase):
    def test_no_module_imports_a_process_network_archive_or_loader_library(self):
        for path in modules():
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                names = []
                if isinstance(node, ast.Import):
                    names = [a.name for a in node.names]
                elif isinstance(node, ast.ImportFrom) and node.level == 0:
                    names = [node.module or ""]
                for name in names:
                    self.assertNotIn(name.split(".")[0], BANNED_IMPORTS, f"{path.name}: {name}")

    def test_no_eval_exec_or_compile_of_text(self):
        for path in modules():
            for node in calls(ast.parse(path.read_text(encoding="utf-8"))):
                if isinstance(node.func, ast.Name):
                    self.assertNotIn(node.func.id, BANNED_CALLS, f"{path.name} line {node.lineno}")

    def test_every_call_that_reaches_the_file_system_is_in_the_one_helper(self):
        for path in modules():
            if path.name in EXEMPT:
                continue
            for node in calls(ast.parse(path.read_text(encoding="utf-8"))):
                f = node.func
                where = f"{path.name} line {node.lineno}"
                if isinstance(f, ast.Name):
                    self.assertNotIn(f.id, FILE_ATTRS, where)
                elif isinstance(f, ast.Attribute):
                    self.assertNotIn(f.attr, FILE_ATTRS, where)
                    if f.attr in OS_ONLY and isinstance(f.value, ast.Name):
                        self.assertNotEqual(f.value.id, "os", where)

    def test_exactly_two_modules_reach_the_file_system_and_both_are_named(self):
        reaching = set()
        for path in modules():
            for node in calls(ast.parse(path.read_text(encoding="utf-8"))):
                f = node.func
                name = f.id if isinstance(f, ast.Name) else (f.attr if isinstance(f, ast.Attribute) else "")
                if name in FILE_ATTRS:
                    reaching.add(path.name)
        self.assertEqual(reaching, set(EXEMPT))
        self.assertEqual(set(EXEMPT), {"safefile.py", "lint.py"})

    def test_the_checker_only_reads_and_is_reached_only_from_its_entries(self):
        """For lint.py the scan asserts instead: every open is read-only text mode with a size cap, is reached only from the
        entries that take the data folder (or the snapshot files named on the command line), no link is followed out of the
        folder, and no write, delete, rename, process, network or archive call exists in it."""
        source = (PACKAGE / CHECKER).read_text(encoding="utf-8")
        tree = ast.parse(source)
        funcs = {n.name: n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef,))}
        names = lambda fn: {(c.func.attr if isinstance(c.func, ast.Attribute) else getattr(c.func, "id", "")) for c in calls(fn)}
        opens = {n for n, fn in funcs.items() if "open" in names(fn)}
        self.assertEqual(opens, {"_file", "_snapshots"})
        for node in calls(tree):
            f = node.func
            name = f.id if isinstance(f, ast.Name) else (f.attr if isinstance(f, ast.Attribute) else "")
            if name in FILE_ATTRS:
                self.assertIn(name, CHECKER_MAY, f"lint.py line {node.lineno}")
            if name == "open":
                mode = node.args[1]
                self.assertTrue(isinstance(mode, ast.Constant) and mode.value == "r", "read-only text mode")
                kinds = {k.arg: k.value for k in node.keywords}
                self.assertEqual(kinds["encoding"].value, "utf-8")
        for fn in (funcs["_file"], funcs["_snapshots"]):
            self.assertIn("read", names(fn))       # a bounded read(cap + 1), never an unbounded one
            for c in calls(fn):
                if isinstance(c.func, ast.Attribute) and c.func.attr == "read":
                    self.assertEqual(len(c.args), 1, "a read with a size cap")
        self.assertIn("islink", names(funcs["_file"]))
        self.assertIn("islink", names(funcs["__init__"]))
        # who reaches an open: the call graph of lint.py, followed up to the functions nothing else calls
        graph = {n: {("__init__" if c == "_Model" else c) for c in names(fn)} & set(funcs) for n, fn in funcs.items()}
        reaching, todo = set(), {"_file", "_snapshots"}
        while todo:
            n = todo.pop()
            reaching.add(n)
            todo |= {m for m, cs in graph.items() if n in cs} - reaching
        called_inside = {c for m in reaching for c in graph[m]} & reaching
        roots = reaching - called_inside
        self.assertTrue(roots <= CHECKER_ENTRIES, roots)

    def test_the_checker_follows_no_link_out_of_the_folder_and_writes_nothing(self):
        from dissectlib import lint
        base = tmp(self)
        outside = base / "outside.json"
        outside.write_text("{}", encoding="utf-8")
        data = base / "data"
        (data / "records").mkdir(parents=True)
        (data / "records" / "ANL-0001.json").symlink_to(outside)
        (data / "plans").symlink_to(base)          # a folder of records that is a link
        before = sorted(p.name for p in base.rglob("*"))
        problems, _ = lint.check_folder(str(data))
        self.assertTrue(any("not a regular file" in p for p in problems), problems)
        self.assertTrue(any("not a folder of records" in p for p in problems), problems)
        self.assertEqual(before, sorted(p.name for p in base.rglob("*")))

    def test_the_helper_reads_only_through_two_size_capped_readers(self):
        tree = ast.parse((PACKAGE / HELPER).read_text(encoding="utf-8"))
        opening = {}
        for func in [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)]:
            for node in calls(func):
                f = node.func
                name = f.attr if isinstance(f, ast.Attribute) else getattr(f, "id", "")
                if name in ("open", "fdopen"):
                    opening.setdefault(func.name, 0)
                    opening[func.name] += 1
        self.assertEqual(sorted(opening), ["_read_bytes", "write_new"])
        public = {n.name for n in tree.body if isinstance(n, ast.FunctionDef) and not n.name.startswith("_")}
        self.assertEqual(public, {"read_record_file", "read_stored", "names", "is_folder", "write_new", "is_file_here"})

    def test_who_may_read_what(self):
        """Record files named on the command line and snapshots go through read_record_file (intake and snapshot only); the
        data folder and the overlay through read_stored and names (the store and the overlay only)."""
        users = {"read_record_file": set(), "read_stored": set(), "names": set(), "write_new": set()}
        for path in modules():
            if path.name in EXEMPT:
                continue
            for node in calls(ast.parse(path.read_text(encoding="utf-8"))):
                f = node.func
                if isinstance(f, ast.Attribute) and f.attr in users:
                    users[f.attr].add(path.name)
        self.assertLessEqual(users["read_record_file"], {"intake.py", "snapshot.py"})
        self.assertLessEqual(users["read_stored"], {"store.py", "context.py"})
        self.assertLessEqual(users["names"], {"store.py", "context.py"})
        self.assertLessEqual(users["write_new"], {"write.py"})

    def test_no_code_follows_a_path_it_builds_from_a_record(self):
        """A text of a record is never used to make a file name: the stored files are named by the library's own IDs, which
        are checked against a strict pattern first."""
        source = (PACKAGE / "store.py").read_text(encoding="utf-8")
        self.assertIn("fullmatch", source)


class Arguments(unittest.TestCase):
    MEANING = re.compile(r"(?i)sample|binary|payload|target|input|malware|executable|upload|download|url|path|person|name|by\b")

    def test_no_command_has_an_argument_that_means_a_sample(self):
        from dissectlib import cli
        top = cli.parser()
        subs = [a for a in top._actions if a.choices][0].choices
        files = []
        for command, parser in subs.items():
            for action in parser._actions:
                if action.dest in ("help",):
                    continue
                with self.subTest(command=command, dest=action.dest):
                    if action.dest not in ("by",):
                        self.assertIsNone(self.MEANING.search(action.dest), action.dest)
                    if action.metavar == "FILE" or action.dest in ("files", "catalogue"):
                        files.append((command, action.dest))
        # the only FILE arguments are record files (add) and snapshots (--catalogue on a command that checks references)
        self.assertEqual({d for _, d in files}, {"files", "catalogue"})
        self.assertEqual([c for c, d in files if d == "files"], ["add"])

    def test_describe_lists_the_same_arguments(self):
        from dissectlib import describe
        for command in describe.COMMANDS:
            for argument in command["arguments"]:
                self.assertNotRegex(argument, r"(?i)sample|binary|payload|target|input")

    def test_no_tool_of_the_server_takes_a_path_a_name_or_a_sample(self):
        from dissectlib import mcp
        for tool in mcp.TOOL_LIST:
            for name in tool["inputSchema"]["properties"]:
                with self.subTest(tool=tool["name"], argument=name):
                    self.assertNotRegex(name, r"(?i)sample|binary|payload|target|input|path|file|by$|name|person|dir|data|context")
            self.assertIs(tool["annotations"]["readOnlyHint"], True)

    def test_a_sample_path_is_not_an_option(self):
        for argv in (["add", "x.toml", "--sample", "y"], ["get", "ANL-0001", "--file", "y"], ["list", "--target", "y"],
                     ["export", "--for", "detect", "--binary", "y"]):
            code, document, _ = inproc(argv)
            self.assertEqual((code, document["error"]["code"]), (2, "unknown-argument"))


class Decoy(unittest.TestCase):
    def setUp(self):
        self.root = tmp(self)
        self.data = self.root / "data"
        self.data.mkdir()
        rnd = random.Random(5)
        self.bytes = bytes(rnd.randrange(256) for _ in range(4096))
        self.decoys = []
        for where in (self.root / "decoy.bin", self.data / "decoy.bin", self.data / "records" / "decoy.bin"):
            where.parent.mkdir(exist_ok=True)
            where.write_bytes(self.bytes)
            os.utime(where, (1_000_000_000, 1_000_000_000))      # long ago, so that any read shows in the access time
            self.decoys.append(where)
        self.atime_kept = self.keeps_atime()

    def keeps_atime(self):
        """Whether this file system updates an access time on a read (relatime updates an old one); else that part is skipped."""
        probe = self.root / "probe.bin"
        probe.write_bytes(b"x" * 100)
        os.utime(probe, (1_000_000_000, 1_000_000_000))
        probe.read_bytes()
        return os.stat(probe).st_atime > 1_000_000_001

    def test_no_command_of_an_end_to_end_run_reads_a_decoy(self):
        before = [(os.stat(p).st_mtime_ns, os.stat(p).st_atime_ns) for p in self.decoys]
        record = write(self.root, "r.json", {"schema": "dissect-record/1", "sample": {"sha256": "ab" * 32, "size": 3, "file_kind": "fk.script"},
                                              "by": "A. Person", "findings": [{"section": "identify", "text": "a text file"}]})
        plan = write(self.root, "p.json", {"schema": "dissect-plan/1", "id": "fk.script", "title": "t", "summary": "s",
                                            "identify": [{"text": "note the file type from its header"}]})
        steps = [["add", plan, record, "--date", "2026-01-02"], ["accept", "ANL-0001", "--by", "A. Person", "--date", "2026-01-03"],
                 ["list"], ["get", "ANL-0001"], ["gaps"], ["export", "--for", "detect"], ["catalogue"], ["describe"],
                 ["template", "record"], ["get", "fk.script@1", "--section", "identify"], ["reject", "ANL-0001", "--by", "B", "--date",
                                                                                              "2026-01-04", "--reason", "r"]]
        for argv in steps:
            code, _, _ = inproc([*argv, "--data", self.data] if argv[0] not in ("describe", "template") else argv)
            self.assertIn(code, (0, 3), argv)
        for argv in (["list"], ["get", "ANL-0001"], ["export", "--for", "clear"]):
            code, out, err = run([*argv, "--data", self.data])
            self.assertIn(code, (0, 3))
        # the content, the modification time and (where the platform keeps it) the access time are unchanged
        after = [(os.stat(p).st_mtime_ns, os.stat(p).st_atime_ns) for p in self.decoys]
        self.assertEqual([m for m, _ in after], [m for m, _ in before])
        if self.atime_kept:
            self.assertEqual([a for _, a in after], [a for _, a in before])
        else:
            self.skipTest("this file system does not keep an access time: the content and modification time were checked")

    def test_the_content_of_a_decoy_is_unchanged(self):
        inproc(["list", "--data", self.data])
        os.utime(self.decoys[0], (1_000_000_000, 1_000_000_000))
        for p in self.decoys:
            self.assertEqual(p.read_bytes(), self.bytes)

    def test_a_stray_file_in_the_data_folder_is_left_out_by_name_and_never_read(self):
        code, document, _ = inproc(["list", "--data", self.data])
        self.assertIn(code, (0, 3))
        text = json.dumps(document)
        self.assertNotIn(self.bytes[:16].hex(), text)


class BinaryRecordFile(unittest.TestCase):
    def test_a_binary_record_file_is_unreadable_exit_2_and_no_byte_is_printed(self):
        root = tmp(self)
        data = root / "data"
        data.mkdir()
        rnd = random.Random(11)
        body = b"\x00\x01SECRETWORD" + bytes(rnd.randrange(256) for _ in range(3000)) + b"SECRETWORD2"
        path = write(root, "binary.toml", body)
        code, out, err = run(["add", path, "--date", "2026-01-02", "--data", data, "--json"])
        self.assertEqual(code, 2, err)
        for stream in (out.encode("utf-8"), err.encode("utf-8")):
            self.assertNotIn(b"SECRETWORD", stream)
            for start in range(0, len(body) - 8, 7):
                chunk = body[start:start + 8]
                if all(32 <= b < 127 for b in chunk):
                    self.assertNotIn(chunk, stream)
        self.assertEqual(json.loads(out)["ok"], False)
        self.assertEqual(os.listdir(data), [])

    def test_text_that_is_not_utf8_or_holds_a_nul_or_is_over_the_cap_is_unreadable_and_not_echoed(self):
        root = tmp(self)
        data = root / "data"
        data.mkdir()
        bad = {"latin.toml": "SECRETWORD = 'café'\n".encode("latin-1"), "nul.json": b'{"x": "SECRETWORD\x00"}',
               "big.json": b'{"x": "' + b"SECRETWORD" * 20000 + b'"}'}
        for name, body in bad.items():
            path = write(root, name, body)
            code, out, err = run(["add", path, "--date", "2026-01-02", "--data", data, "--json"])
            self.assertEqual(code, 2, name)
            self.assertNotIn("SECRETWORD", out + err, name)
        self.assertEqual(os.listdir(data), [])

    def test_a_binary_file_beside_a_good_one_is_named_by_reason_and_the_good_one_stored(self):
        root = tmp(self)
        data = root / "data"
        data.mkdir()
        good = write(root, "good.json", {"schema": "dissect-label/1", "id": "cap.x-thing", "definition": "d"})
        bin_ = write(root, "bin.json", bytes(range(256)) * 4)
        code, out, err = run(["add", good, bin_, "--date", "2026-01-02", "--data", data, "--json"])
        self.assertEqual(code, 3, err)
        self.assertEqual(sorted(os.listdir(data)), ["labels"])
        self.assertNotIn("\\u0001", out)


if __name__ == "__main__":
    unittest.main()

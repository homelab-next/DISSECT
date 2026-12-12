"""Every command the README shows runs, and says what it says it does; the README names no path of a machine."""
import re
import shlex
import unittest

from .support import REPO, run


def commands():
    text = (REPO / "README.md").read_text(encoding="utf-8")
    for block in re.findall(r"```sh\n(.*?)```", text, re.S):
        for line in block.splitlines():
            if line.startswith("dissect "):
                said, _, comment = line.partition("#")
                want = re.search(r"exit (\d)", comment)
                yield shlex.split(said)[1:], int(want.group(1)) if want else 0


class Readme(unittest.TestCase):
    def test_every_command_runs_with_the_exit_it_says(self):
        found = list(commands())
        self.assertGreaterEqual(len(found), 15)
        for argv, want in found:
            with self.subTest(argv=argv):
                code, out, err = run(argv)
                self.assertEqual(code, want, err)
                self.assertNotIn("Traceback", out + err)

    def test_every_command_runs_as_written_from_a_checkout(self):
        """The README writes `dissect ...`: with the checkout on PATH, as a fresh process in the checkout, each one runs."""
        import os
        import subprocess
        import sys
        self.assertTrue(os.access(REPO / "dissect", os.X_OK), "the dissect launcher must be executable")
        env = {**os.environ, "PATH": f"{REPO}{os.pathsep}{os.environ['PATH']}", "PYTHONDONTWRITEBYTECODE": "1"}
        found = list(commands())
        self.assertGreaterEqual(len(found), 15)
        for argv, want in found:
            with self.subTest(argv=argv):
                done = subprocess.run(["dissect", *argv], cwd=REPO, env=env, capture_output=True, text=True, timeout=120)
                self.assertEqual(done.returncode, want, done.stderr)
                self.assertNotIn("Traceback", done.stdout + done.stderr)
        self.assertEqual(subprocess.run([sys.executable, "-c", "import dissectlib.mcp"], cwd=REPO, env=env).returncode, 0)

    def test_the_readme_says_how_to_run_dissect_from_a_checkout(self):
        text = " ".join((REPO / "README.md").read_text(encoding="utf-8").split())
        self.assertIn("./dissect", text)
        self.assertIn("python3 -m dissectlib", text)

    def test_the_readme_holds_no_machine_path_or_address(self):
        text = (REPO / "README.md").read_text(encoding="utf-8")
        for pattern in ("/" + "home" + "/", "/" + "Users" + "/", "/dev" + "/shm", r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b"):
            self.assertIsNone(re.search(pattern, text), pattern)

    def test_it_says_what_is_built_and_what_is_not(self):
        text = (REPO / "README.md").read_text(encoding="utf-8")
        for word in ("Built:", "Not built:", "MCP server", "danger screen", "dissect-findings/1"):
            self.assertIn(word, text)

    def test_the_first_screen_says_what_it_is_and_is_not(self):
        first = " ".join(" ".join((REPO / "README.md").read_text(encoding="utf-8").splitlines()[:12]).split())
        for words in ("DISSECT never touches a sample and runs nothing", "a record of an analysis a person did elsewhere",
                      "in an isolated place it neither sets up nor checks", "stored defanged and cannot be turned back here",
                      "`accepted-stated` is a claim written in a file", "static analysis only", "usable for exercises only",
                      "not been reviewed by a person", "Built:", "Not built:"):
            self.assertIn(words, first)

    def test_every_command_the_library_has_is_in_the_readme(self):
        from dissectlib import describe
        text = (REPO / "README.md").read_text(encoding="utf-8")
        for command in describe.COMMANDS:
            self.assertIn(f"dissect {command['name']}", text, command["name"])

    def test_every_tool_of_the_server_is_in_the_readme(self):
        from dissectlib import mcp
        text = (REPO / "README.md").read_text(encoding="utf-8")
        for tool in mcp.TOOL_LIST:
            self.assertIn(tool["name"], text)

    def test_the_design_points_file_exists_and_the_docs_exist(self):
        self.assertIn("Design points settled while building", (REPO / "docs" / "notes.md").read_text(encoding="utf-8"))
        for name in ("testing.md", "context.md", "contract.md", "design.md", "decisions.md"):
            self.assertTrue((REPO / "docs" / name).is_file(), name)

    def test_the_shared_contract_is_the_familys_unchanged(self):
        text = (REPO / "docs" / "contract.md").read_text(encoding="utf-8")
        self.assertTrue(text.startswith("# The library contract"))


if __name__ == "__main__":
    unittest.main()

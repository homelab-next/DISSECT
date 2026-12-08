"""The read-only MCP server: six tools, none records anything, takes a person's name or takes a path; no input makes it crash."""
import io
import json
import os
import subprocess
import sys
import unittest

from dissectlib import mcp

from .records import record
from .support import REPO, live_in_document, tmp, write


class Server(unittest.TestCase):
    def ask(self, server, method, params=None, number=1):
        reply = server.answer(json.dumps({"jsonrpc": "2.0", "id": number, "method": method, "params": params or {}}).encode())
        self.assertEqual(live_in_document(reply), [])
        return reply

    def call(self, server, name, arguments=None):
        return self.ask(server, "tools/call", {"name": name, "arguments": arguments or {}})["result"]

    def test_the_tools_are_the_six_and_every_one_is_read_only(self):
        names = [t["name"] for t in mcp.TOOL_LIST]
        self.assertEqual(names, sorted(["dissect_describe", "dissect_get", "dissect_list", "dissect_find", "dissect_gaps", "dissect_export"]))
        for tool in mcp.TOOL_LIST:
            self.assertEqual(tool["annotations"], {"readOnlyHint": True, "openWorldHint": False})
            self.assertFalse({"by", "name", "person", "reason", "date", "path", "file", "data", "context"} & set(tool["inputSchema"]["properties"]))
        self.assertFalse([n for n in names if any(w in n for w in ("add", "accept", "reject", "approve", "decide", "write", "record"))])

    def test_each_tool_answers_over_the_examples(self):
        server = mcp.Server()
        self.assertEqual(self.call(server, "dissect_describe")["structuredContent"]["library"], "dissect")
        got = self.call(server, "dissect_get", {"id": "ANL-0001"})
        self.assertEqual(got["structuredContent"]["data"]["state"], "accepted-stated")
        self.assertFalse(got["isError"])
        self.assertEqual(self.call(server, "dissect_get", {"id": "ANL-0001", "section": "sample"})["structuredContent"]["data"]["section"], "sample")
        self.assertEqual(self.call(server, "dissect_list", {"kind": "record", "state": "draft"})["structuredContent"]["data"]["total"], 2)
        self.assertGreater(self.call(server, "dissect_find", {"query": "beacon"})["structuredContent"]["data"]["total"], 0)
        self.assertGreater(self.call(server, "dissect_gaps", {"as_of": "2026-12-01"})["structuredContent"]["data"]["total"], 0)
        exported = self.call(server, "dissect_export", {"audience": "detect", "as_of": "2026-12-01"})["structuredContent"]["data"]
        self.assertEqual(exported["schema"], "dissect-findings/1")

    def test_bad_arguments_are_errors_never_crashes(self):
        server = mcp.Server()
        for name, args in (("dissect_get", {}), ("dissect_get", {"id": "ANL-9999"}), ("dissect_get", {"id": 5}), ("dissect_list", {"limit": 0}),
                           ("dissect_list", {"by": "x"}), ("dissect_get", {"id": "ANL-0001", "path": "/x"}), ("dissect_export", {"audience": "x"}),
                           ("dissect_gaps", {"as_of": "2026-99-99"}), ("dissect_find", {"query": ""}), ("dissect_sample", {})):
            reply = self.ask(server, "tools/call", {"name": name, "arguments": args})
            self.assertTrue("error" in reply or reply["result"]["isError"], (name, args))
        for line in (b"not json", b"[]", b'{"jsonrpc":"2.0","id":1,"method":5}', b'{"jsonrpc":"2.0","id":1,"method":"nope"}', b"\xff\xfe"):
            self.assertIsNotNone(server.answer(line))

    def test_no_tool_writes_and_the_server_reads_the_data_folder_afresh(self):
        root = tmp(self)
        data = root / "data"
        data.mkdir()
        server = mcp.Server(str(data))
        self.assertEqual(self.call(server, "dissect_list")["structuredContent"]["data"]["total"], 0)
        from .support import inproc
        inproc(["add", write(root, "r.json", record()), "--date", "2026-01-02", "--data", data])
        self.assertEqual(self.call(server, "dissect_list")["structuredContent"]["data"]["total"], 1)
        before = sorted(p.name for p in data.rglob("*"))
        for name in ("dissect_get", "dissect_list", "dissect_gaps", "dissect_find", "dissect_export"):
            self.call(server, name, {"id": "ANL-0001"} if name == "dissect_get" else {"query": "a"} if name == "dissect_find" else {"audience": "clear"} if name == "dissect_export" else {})
        self.assertEqual(sorted(p.name for p in data.rglob("*")), before)

    def test_the_rate_limit_and_the_message_cap(self):
        clock = [0.0]
        server = mcp.Server(clock=lambda: clock[0])
        for _ in range(mcp.RATE):
            self.call(server, "dissect_describe")
        self.assertTrue(self.call(server, "dissect_describe")["isError"])
        clock[0] += 61
        self.assertFalse(self.call(server, "dissect_describe")["isError"])
        out = io.BytesIO()
        mcp.serve_loop(server, io.BytesIO(b"x" * (mcp.MESSAGE_CAP + 10) + b"\n"), out)
        self.assertIn(b"longer than", out.getvalue())

    def test_a_fresh_process_speaks_protocol_only_on_standard_output(self):
        sent = "".join(json.dumps(m) + "\n" for m in [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "dissect_get", "arguments": {"id": "ANL-0004"}}}]).encode()
        done = subprocess.run([sys.executable, "-B", "-m", "dissectlib.mcp"], input=sent, capture_output=True, timeout=60, cwd=REPO,
                              env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": str(REPO)})
        lines = done.stdout.decode().splitlines()
        self.assertEqual(len(lines), 2)
        for line in lines:
            json.loads(line)
        self.assertEqual(done.returncode, 0)


if __name__ == "__main__":
    unittest.main()

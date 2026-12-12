"""safefile.names lists the regular files and folders of a folder: a link is left out, as its text says."""
import os
import unittest

from dissectlib import safefile

from .support import tmp


class Names(unittest.TestCase):
    def test_a_link_is_left_out(self):
        root = tmp(self)
        (root / "plans").mkdir()
        (root / "plans" / "a.json").write_text("{}")
        (root / "plans" / "sub").mkdir()
        os.symlink(root / "plans" / "a.json", root / "plans" / "link-to-file.json")
        os.symlink(root / "plans" / "sub", root / "plans" / "link-to-folder")
        os.symlink(root / "nowhere", root / "plans" / "broken-link")
        self.assertEqual(safefile.names(root, "plans"), ["a.json", "sub"])
        self.assertIsNone(safefile.names(root, "nothing"))


if __name__ == "__main__":
    unittest.main()

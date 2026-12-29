"""The collection runs an engine inside a container: memory limits need delegated groups."""
import errno
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scripts.a5 import raccolta


class NestedGroups(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (self.root/"cgroup.controllers").write_text("cpu memory\n")
        (self.root/"cgroup.procs").write_text("1\n7\n")

    def test_processes_leave_the_root_before_delegation(self):
        original, order = Path.write_text, []

        def write(path, text):
            order.append((path.relative_to(self.root).as_posix(), text))
            return original(path, text)
        with patch.object(Path, "write_text", write):
            raccolta.nested_cgroups(self.root)
        self.assertEqual(order, [("init/cgroup.procs", "1"), ("init/cgroup.procs", "7"),
                                 ("cgroup.subtree_control", "+cpu +memory")])

    def test_a_new_process_is_moved_and_an_ended_one_ignored(self):
        original, busy = Path.write_text, [True]

        def write(path, text):
            if path.name == "cgroup.subtree_control" and busy:
                busy.pop()
                raise OSError(errno.EBUSY, "busy")
            if text == "7":
                raise ProcessLookupError
            return original(path, text)
        with patch.object(Path, "write_text", write), patch("time.sleep"):
            raccolta.nested_cgroups(self.root)
        self.assertEqual((self.root/"cgroup.subtree_control").read_text(), "+cpu +memory")

    def test_the_old_hierarchy_is_untouched(self):
        (self.root/"cgroup.controllers").unlink()
        raccolta.nested_cgroups(self.root)
        self.assertFalse((self.root/"init").exists())


if __name__ == "__main__":
    unittest.main()

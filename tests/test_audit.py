import os
import tempfile
import unittest
from pathlib import Path

from kali_claw.audit import diff_snapshots, render_change_report, snapshot_tree


class AuditTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def test_snapshot_hashes_small_files_and_marks_large_ones(self):
        small = self.root / "small.txt"
        small.write_text("hello\n", encoding="utf-8")
        large = self.root / "large.bin"
        large.write_bytes(b"x" * 32)
        snapshot = snapshot_tree(self.root, max_hash_bytes=16)
        self.assertTrue(snapshot["small.txt"].startswith("sha256:"))
        self.assertTrue(snapshot["large.bin"].startswith("size:32:mtime:"))

    def test_snapshot_records_symlinks_without_following_them(self):
        target = self.root / "outside"
        target.mkdir()
        (target / "secret.txt").write_text("secret\n", encoding="utf-8")
        link = self.root / "link"
        link.symlink_to(target)
        snapshot = snapshot_tree(self.root)
        self.assertEqual(snapshot["link/"], f"symlink:{target}")
        self.assertNotIn("link/secret.txt", snapshot)

    def test_diff_reports_added_changed_and_removed(self):
        (self.root / "keep.txt").write_text("keep\n", encoding="utf-8")
        (self.root / "change.txt").write_text("before\n", encoding="utf-8")
        (self.root / "remove.txt").write_text("remove\n", encoding="utf-8")
        before = snapshot_tree(self.root)

        (self.root / "change.txt").write_text("after\n", encoding="utf-8")
        (self.root / "remove.txt").unlink()
        (self.root / "added.txt").write_text("added\n", encoding="utf-8")
        change = diff_snapshots(before, snapshot_tree(self.root))

        self.assertEqual(change.added, ("added.txt",))
        self.assertEqual(change.changed, ("change.txt",))
        self.assertEqual(change.removed, ("remove.txt",))
        self.assertEqual(change.total, 3)
        self.assertFalse(change.is_empty())

    def test_identical_snapshots_produce_an_empty_change(self):
        (self.root / "file.txt").write_text("same\n", encoding="utf-8")
        before = snapshot_tree(self.root)
        change = diff_snapshots(before, snapshot_tree(self.root))
        self.assertTrue(change.is_empty())
        self.assertIn("no project file changed", render_change_report(change))

    def test_report_marks_each_path_and_truncates(self):
        change = diff_snapshots({}, {f"file-{index}.txt": "sha256:0" for index in range(5)})
        report = render_change_report(change, limit=2)
        self.assertIn("added=5 changed=0 removed=0", report)
        self.assertIn("  + file-0.txt", report)
        self.assertIn("... 3 more", report)

    def test_missing_root_yields_an_empty_snapshot(self):
        self.assertEqual(snapshot_tree(self.root / "missing"), {})

    def test_unreadable_entries_do_not_break_the_snapshot(self):
        path = self.root / "broken-link"
        path.symlink_to(self.root / "does-not-exist")
        snapshot = snapshot_tree(self.root)
        self.assertTrue(snapshot["broken-link"].startswith("symlink:"))
        self.assertEqual(os.path.basename(snapshot["broken-link"].split(":", 1)[1]), "does-not-exist")


if __name__ == "__main__":
    unittest.main()

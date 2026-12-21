import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from kali_claw.cli import run_cli
from kali_claw.project import init_project, load_project
from kali_claw.state import authorization_state, build_status

from tests.authorization_windows import (
    active_authorization_window,
    expired_authorization_window,
    not_started_authorization_window,
)


class AuthorizationLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.authorization = self.root / "authorization.txt"
        self.authorization.write_text("signed authorization\n", encoding="utf-8")

    def tearDown(self):
        self.temp.cleanup()

    def _init_project(self, name: str, start_time: str, end_time: str, mode: str = "external") -> Path:
        return init_project(
            name=name,
            client="Client",
            output=str(self.root / name.lower().replace(" ", "-")),
            target_type="web",
            scope_values=["example.com"],
            scope_file=None,
            authorization_file=str(self.authorization),
            authorization_mode=mode,
            start_time=start_time,
            end_time=end_time,
            emergency_contact="Duty desk",
            prohibited_actions=[],
        )

    def test_active_authorization_is_valid(self):
        start_time, end_time = active_authorization_window()
        project = self._init_project("Active", start_time, end_time)
        status, reason = authorization_state(load_project(project), project)
        self.assertEqual(status, "valid")
        self.assertIsNone(reason)

    def test_not_started_authorization_is_blocked(self):
        start_time, end_time = not_started_authorization_window()
        project = self._init_project("Not Started", start_time, end_time)
        status, reason = authorization_state(load_project(project), project)
        self.assertEqual(status, "not-yet-valid")
        self.assertIn("not started", reason)

    def test_expired_authorization_is_blocked(self):
        start_time, end_time = expired_authorization_window()
        project = self._init_project("Expired", start_time, end_time)
        status, reason = authorization_state(load_project(project), project)
        self.assertEqual(status, "expired")
        self.assertIn("ended", reason)

    def test_authorization_mode_is_persisted(self):
        start_time, end_time = active_authorization_window()
        project = self._init_project("Mode", start_time, end_time, mode="ctf")
        document = load_project(project)
        self.assertEqual(document["authorization"]["mode"], "ctf")
        snapshot = build_status(project)
        self.assertEqual(snapshot.authorization_mode, "ctf")

    def test_active_snapshot_exposes_backend_lifecycle_fields(self):
        start_time, end_time = active_authorization_window()
        project = self._init_project("Lifecycle", start_time, end_time)
        snapshot = build_status(project)
        self.assertEqual(snapshot.authorization_status, "valid")
        self.assertEqual(snapshot.authorization_start_time, start_time)
        self.assertEqual(snapshot.authorization_end_time, end_time)
        self.assertGreater(snapshot.authorization_remaining_seconds or 0, 3600)
        self.assertIsNone(snapshot.authorization_expiry_warning)

    def test_expiring_soon_warning_is_derived_by_backend(self):
        now = datetime.now(timezone.utc)
        start_time = (now - timedelta(minutes=5)).isoformat()
        end_time = (now + timedelta(minutes=30)).isoformat()
        project = self._init_project("Expiring Soon", start_time, end_time)
        snapshot = build_status(project)
        self.assertEqual(snapshot.authorization_status, "valid")
        self.assertEqual(snapshot.authorization_expiry_warning, "expiring-soon")
        self.assertGreaterEqual(snapshot.authorization_remaining_seconds or 0, 0)
        self.assertLessEqual(snapshot.authorization_remaining_seconds or 0, 1800)

    def test_expired_snapshot_has_no_remaining_time_or_warning(self):
        start_time, end_time = expired_authorization_window()
        project = self._init_project("Expired Lifecycle", start_time, end_time)
        snapshot = build_status(project)
        self.assertEqual(snapshot.authorization_status, "expired")
        self.assertEqual(snapshot.authorization_start_time, start_time)
        self.assertEqual(snapshot.authorization_end_time, end_time)
        self.assertIsNone(snapshot.authorization_remaining_seconds)
        self.assertIsNone(snapshot.authorization_expiry_warning)

    def test_ctf_and_lab_projects_use_unique_authorization_files(self):
        previous_cwd = Path.cwd()
        os.chdir(self.root)
        try:
            for name in ("CTF One", "CTF Two"):
                code = run_cli(
                    [
                        "project",
                        "init",
                        "--name",
                        name,
                        "--client",
                        "CTF",
                        "--output",
                        name.lower().replace(" ", "-"),
                        "--target-type",
                        "web",
                        "--scope",
                        "example.com",
                        "--ctf",
                    ]
                )
                self.assertEqual(code, 0)
            documents = [
                load_project(self.root / name.lower().replace(" ", "-"))
                for name in ("ctf-one", "ctf-two")
            ]
            paths = [Path(document["authorization"]["document"]) for document in documents]
            self.assertNotEqual(paths[0], paths[1])
            self.assertTrue(all(path.is_file() for path in paths))
            self.assertNotEqual(
                documents[0]["authorization"]["sha256"],
                documents[1]["authorization"]["sha256"],
            )
        finally:
            os.chdir(previous_cwd)


if __name__ == "__main__":
    unittest.main()

import importlib.util
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "verify_delivery.py"


def _load_script_module():
    spec = importlib.util.spec_from_file_location("verify_delivery", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class VerifyDeliveryTests(unittest.TestCase):
    def test_delivery_acceptance_passes_without_network_or_model(self):
        environment = os.environ.copy()
        source_root = str(ROOT / "src")
        existing_pythonpath = environment.get("PYTHONPATH")
        environment["PYTHONPATH"] = (
            source_root
            if not existing_pythonpath
            else f"{source_root}{os.pathsep}{existing_pythonpath}"
        )
        completed = subprocess.run(
            [sys.executable, str(SCRIPT)],
            cwd=ROOT,
            env=environment,
            capture_output=True,
            text=True,
            timeout=60,
        )

        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        self.assertIn("Delivery acceptance: PASS", completed.stdout)
        self.assertNotIn("Delivery acceptance: FAIL", completed.stdout)
        self.assertIn("Checks: 21/21 passed", completed.stdout)
        self.assertIn("[PASS] stub run recon", completed.stdout)
        self.assertIn("[PASS] artifact submit asset-mapping", completed.stdout)
        self.assertIn("[PASS] report generate", completed.stdout)

    def test_cli_failure_is_reported_as_a_failed_check(self):
        module = _load_script_module()
        with tempfile.TemporaryDirectory() as temporary:
            missing_project = Path(temporary) / "missing-project"
            result = module.run_command(
                "missing project",
                ["project", "status", "--project", str(missing_project)],
                ("Authorization: valid",),
            )

        self.assertIsInstance(result, module.CheckResult)
        self.assertFalse(result.passed)
        self.assertEqual(result.status, "FAIL")
        self.assertEqual(result.exit_code, 2)
        self.assertIn("error:", result.output)


if __name__ == "__main__":
    unittest.main()

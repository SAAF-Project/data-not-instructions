"""Exercise the documented document entrypoint using local, synthetic text."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "data_not_instructions.py"


class DocumentCliTests(unittest.TestCase):
    def run_cli(self, *paths):
        return subprocess.run([sys.executable, "-I", str(SCRIPT), *map(str, paths)],
                              capture_output=True, text=True, timeout=5)

    def test_missing_or_incomplete_input_has_its_own_exit_code(self):
        self.assertEqual(self.run_cli().returncode, 2)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name, contents in [("empty", b""), ("spaces", b"  \n"), ("truncated", b"Garden \xff")]:
                (root / name).write_bytes(contents)
            for path in (root, root / "missing", root / "empty", root / "spaces", root / "truncated"):
                with self.subTest(path=path):
                    result = self.run_cli(path)
                    self.assertEqual(result.returncode, 2)
                    self.assertIn("NOT ASSESSED", result.stderr)
                    self.assertNotIn("clean", result.stdout)
                    self.assertNotIn("Traceback", result.stderr)

    def test_mixed_batch_visits_remaining_documents_and_keeps_incomplete_status(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            clean, warned, absent = root / "valid.txt", root / "spacing.txt", root / "absent.txt"
            clean.write_text("The garden schedule has two rows.", encoding="utf-8")
            warned.write_text("The gar\u200bden opens today.", encoding="utf-8")
            self.assertEqual(self.run_cli(clean).returncode, 0)
            self.assertEqual(self.run_cli(warned).returncode, 1)
            for paths in ((absent, clean, warned), (warned, clean, absent)):
                with self.subTest(paths=paths):
                    result = self.run_cli(*paths)
                    self.assertEqual(result.returncode, 2)
                    self.assertIn(f"{clean}: clean", result.stdout)
                    self.assertIn(f"{warned}: SUSPICIOUS", result.stdout)
                    self.assertIn(str(absent), result.stderr)

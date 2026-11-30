"""Regression: root-style toolkit runs and syntax checks must not create caches."""
from pathlib import Path
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest


PACKAGE = Path(__file__).resolve().parents[1]


class CacheRegression(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name) / "kit"
        self.root.mkdir()
        (self.root / "lib").mkdir()
        (self.root / "tests").mkdir()
        for source in (PACKAGE / "lib").glob("*.py"):
            shutil.copyfile(source, self.root / "lib" / source.name)
        for name in ("vy-start.sh", "HELP.txt"):
            shutil.copyfile(PACKAGE / name, self.root / name)
        shutil.copyfile(PACKAGE / "tests/check_syntax.py", self.root / "tests/check_syntax.py")

    def test_launcher_creates_no_cache_in_fresh_clone(self):
        result = subprocess.run(["bash", str(self.root / "vy-start.sh"), "version", "--json"],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("version", json.loads(result.stdout))
        self.assertEqual(list(self.root.rglob("__pycache__")), [])
        self.assertEqual(list(self.root.rglob("*.pyc")), [])

    def test_direct_entrypoint_also_creates_no_cache(self):
        result = subprocess.run([sys.executable, "-I", str(self.root / "lib/vy_start.py"), "version", "--json"],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(list(self.root.rglob("__pycache__")), [])

    def test_syntax_check_with_unwritable_sources_and_inaccessible_cache(self):
        cache = self.root / "lib/__pycache__"
        cache.mkdir()
        (cache / "existing.pyc").write_bytes(b"existing cache must remain unchanged")
        cache.chmod(0)
        code = self.root / "lib/common.py"
        code.chmod(0o444)
        (self.root / "lib").chmod(0o555)
        try:
            result = subprocess.run([sys.executable, "-B", str(self.root / "tests/check_syntax.py")],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("No bytecode cache files written", result.stdout)
        finally:
            (self.root / "lib").chmod(0o755)
            code.chmod(0o644)
            cache.chmod(0o700)
        self.assertEqual((cache / "existing.pyc").read_bytes(), b"existing cache must remain unchanged")
        self.assertEqual(list(cache.iterdir()), [cache / "existing.pyc"])
        self.assertFalse((self.root / "tests/__pycache__").exists())

    def test_syntax_check_reports_invalid_source_without_executing_valid_code(self):
        marker = self.root / "must-not-exist"
        (self.root / "lib/example.py").write_text("from pathlib import Path\nPath(" + repr(str(marker)) + ").write_text('bad')\n")
        (self.root / "lib/broken.py").write_text("def invalid(:\n")
        result = subprocess.run([sys.executable, "-B", str(self.root / "tests/check_syntax.py")],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 1)
        self.assertIn("lib/broken.py", result.stderr)
        self.assertFalse(marker.exists())
        self.assertEqual(list(self.root.rglob("__pycache__")), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)

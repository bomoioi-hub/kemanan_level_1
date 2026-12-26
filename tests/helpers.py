"""Alat bantu uji. Semua data sintetis; token dirakit saat berjalan agar tidak memicu pemindai rahasia GitHub."""
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))
from core.audit_runner import run_audit  # noqa: E402
from core.common import load_config  # noqa: E402
from core.incremental_audit import Store  # noqa: E402

FAKE_GITHUB = "gh" + "p_" + "A1b2" * 9
FAKE_AWS = "AK" + "IA" + "ABCDEFGH12345678"


class ProjectCase(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="asas-")).resolve()
        self.addCleanup(shutil.rmtree, str(self.root), True)

    def write(self, rel, text):
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
        return p

    def example(self, name):
        shutil.copytree(REPO / "examples" / name, self.root, dirs_exist_ok=True)

    def audit(self, scope="SECURITY", **kw):
        return run_audit(self.root, scope, load_config(), **kw)

    def findings(self, rule=None):
        items = Store(self.root).load("findings", {"findings": []})["findings"]
        return [f for f in items if rule is None or f["rule"] == rule]

    def cli(self, *args, **kw):
        return subprocess.run([sys.executable, str(REPO / "scripts" / "audit.py"), *args, "--path", str(self.root)], capture_output=True, encoding="utf-8", **kw)

    def git(self, *args):
        subprocess.run(["git", "-c", "user.name=uji", "-c", "user.email=uji@contoh.test", "-c", "commit.gpgsign=false", "-C", str(self.root), *args], check=True, capture_output=True)

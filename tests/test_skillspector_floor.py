"""A SkillSpector older than its floor gives NO VERDICT, read from the real report.

Runs the installed SkillSpector statically on a one-file skill, without mocks.
Gated by AGENT_GUARD_INTEGRATION=1 (scripts/run_all_tests.py opens the gate).
"""
import io
import os
from pathlib import Path
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
os.environ.setdefault("AGENT_GUARD_NO_USER_CONFIG", "1")
import _pins
import _skillspector

SKILL = "---\nname: probe\ndescription: probe skill\n---\nSay hello.\n"


@unittest.skipUnless(os.environ.get("AGENT_GUARD_INTEGRATION") == "1",
                     "set AGENT_GUARD_INTEGRATION=1 to run the real SkillSpector")
class SkillSpectorFloorTests(unittest.TestCase):
    def _scan(self):
        with tempfile.TemporaryDirectory(prefix="agent-guard-floor-") as tmp:
            skill = Path(tmp) / "probe"
            skill.mkdir()
            (skill / "SKILL.md").write_text(SKILL, encoding="utf-8")
            buf = io.StringIO()
            with patch.dict(os.environ, {"AGENT_GUARD_STATIC_ONLY": "1"}), redirect_stdout(buf):
                code = _skillspector.run_skillspector(skill)
            return code, buf.getvalue()

    def test_installed_scanner_meets_the_floor(self):
        code, out = self._scan()
        self.assertEqual(code, 0, out)

    def test_scanner_below_the_floor_gives_no_verdict(self):
        floors = dict(_pins.VERSION_FLOORS, skillspector=("99.0.0", "test floor"))
        with patch.object(_pins, "VERSION_FLOORS", floors):
            code, out = self._scan()
        self.assertEqual(code, 2, out)
        self.assertIn("NO VERDICT", out)
        self.assertIn(_pins.SKILLSPECTOR_VERSION, out)


if __name__ == "__main__":
    unittest.main()

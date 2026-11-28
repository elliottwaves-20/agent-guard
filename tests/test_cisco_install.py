"""The Cisco mcp-scanner on PATH must be the pinned commit before it judges.

The package version stays 4.8.7 across commits, so the installed commit (PEP 610
direct_url.json of the uv tool environment) is what identifies it. The unit tests
lay out real tool-environment files; the integration test reads this machine's
real installation.
"""
import contextlib
import importlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
os.environ.setdefault("AGENT_GUARD_NO_USER_CONFIG", "1")

import _pins  # noqa: E402

scan_mcp = importlib.import_module("scan_mcp")
PIN = _pins.CISCO_MCP_SCANNER_SHA


def tool_env(root: Path, commit=PIN, *, entry=None, direct_url=True, receipt=True) -> Path:
    """A uv tool environment as `uv tool install git+...@<commit>` leaves it."""
    entry = entry or (root / "bin" / "mcp-scanner.exe")
    entry.parent.mkdir(parents=True, exist_ok=True)
    entry.write_bytes(b"")
    tool = root / "tools" / "cisco-ai-mcp-scanner"
    dist = tool / "Lib" / "site-packages" / "cisco_ai_mcp_scanner-4.8.7.dist-info"
    dist.mkdir(parents=True)
    if receipt:
        (tool / "uv-receipt.toml").write_text(
            "[tool]\nentrypoints = [\n"
            f"    {{ name = \"mcp-scanner\", install-path = \"{entry.as_posix()}\", "
            "from = \"cisco-ai-mcp-scanner\" },\n]\n", encoding="utf-8")
    if direct_url:
        (dist / "direct_url.json").write_text(json.dumps({
            "url": _pins.CISCO_MCP_SCANNER_REPO,
            "vcs_info": {"vcs": "git", "commit_id": commit, "requested_revision": commit}}),
            encoding="utf-8")
    return tool


class InstalledCommitTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.entry = self.root / "bin" / "mcp-scanner.exe"

    def problem(self, tool, scanner=None):
        return scan_mcp.cisco_install_problem(scanner or str(self.entry), tool)

    def test_pinned_commit_is_accepted(self):
        self.assertIsNone(self.problem(tool_env(self.root)))

    def test_other_commit_is_refused(self):
        older = "0" * 40
        message = self.problem(tool_env(self.root, older))
        self.assertIn(older, message)
        self.assertIn(PIN, message)

    def test_missing_or_broken_commit_record_is_refused(self):
        for case in ("missing", "not json", "no commit"):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as d:
                root = Path(d)
                tool = tool_env(root, direct_url=case != "missing")
                record = next(tool.glob("Lib/site-packages/*.dist-info"), None) / "direct_url.json"
                if case == "not json":
                    record.write_text("{", encoding="utf-8")
                elif case == "no commit":
                    record.write_text('{"url": "x", "dir_info": {}}', encoding="utf-8")
                self.assertIsNotNone(scan_mcp.cisco_install_problem(
                    str(root / "bin" / "mcp-scanner.exe"), tool))

    def test_scanner_from_another_install_is_refused(self):
        tool = tool_env(self.root)
        other = self.root / "elsewhere" / "mcp-scanner.exe"
        other.parent.mkdir()
        other.write_bytes(b"")
        self.assertIn("not the one", self.problem(tool, str(other)))

    def test_missing_receipt_or_tool_environment_is_refused(self):
        self.assertIsNotNone(self.problem(tool_env(self.root, receipt=False)))
        self.assertIsNotNone(scan_mcp.cisco_install_problem(str(self.entry), None))
        self.assertIsNotNone(scan_mcp.cisco_install_problem(None, tool_env(self.root / "x")))

    def test_scanner_python_of_an_unpinned_environment_gives_no_verdict(self):
        # Reasoning profiles and the VirusTotal helper start Cisco through this Python.
        tool = tool_env(self.root, "0" * 40)
        out = io.StringIO()
        with patch.object(scan_mcp, "cisco_tool_root", return_value=tool), \
                contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as stop:
            scan_mcp.mcpscanner_python()
        self.assertEqual(stop.exception.code, 2)
        self.assertIn("NO VERDICT", out.getvalue())

    def test_remote_scan_gives_no_verdict_before_cisco_runs(self):
        tool = tool_env(self.root, "0" * 40)

        def boom(*args, **kwargs):
            raise AssertionError("Cisco ran despite an unpinned installation")

        out = io.StringIO()
        with patch.object(scan_mcp, "MCP_SCANNER", str(self.entry)), \
                patch.object(scan_mcp, "cisco_tool_root", return_value=tool), \
                patch.object(scan_mcp, "run_cisco", boom), \
                contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as stop:
            scan_mcp.run_remote("https://api.example.com/mcp")
        self.assertEqual(stop.exception.code, 2)
        self.assertIn("NO VERDICT", out.getvalue())


@unittest.skipUnless(os.environ.get("AGENT_GUARD_INTEGRATION") == "1",
                     "set AGENT_GUARD_INTEGRATION=1 to read the installed Cisco scanner")
class RealInstallationTests(unittest.TestCase):
    def test_installed_scanner_is_the_pinned_commit(self):
        self.assertIsNotNone(scan_mcp.MCP_SCANNER, "mcp-scanner not on PATH")
        self.assertIsNone(scan_mcp.cisco_install_problem(scan_mcp.MCP_SCANNER,
                                                         scan_mcp.cisco_tool_root()))

    def test_a_second_mcpscanner_in_the_running_python_is_not_used(self):
        # Reasoning profiles and the VirusTotal helper run Cisco through
        # mcpscanner_python(); it must be the checked uv tool environment even
        # when the Python running agent-guard can import another mcpscanner.
        import subprocess
        with tempfile.TemporaryDirectory() as d:
            venv = Path(d) / "venv"
            subprocess.run([sys.executable, "-m", "venv", str(venv)], check=True, timeout=300)
            python = venv / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
            site = subprocess.run([str(python), "-I", "-c", "import sysconfig; print(sysconfig.get_paths()['purelib'])"],
                                  capture_output=True, text=True, check=True).stdout.strip()
            (Path(site) / "mcpscanner").mkdir()
            (Path(site) / "mcpscanner" / "__init__.py").write_text("", encoding="utf-8")
            done = subprocess.run(
                [str(python), "-I", "-c",
                 "import sys; sys.path.insert(0, sys.argv[1]); import scan_mcp; "
                 "print(scan_mcp.mcpscanner_python())", str(ROOT / "scripts")],
                capture_output=True, text=True, timeout=120)
        self.assertEqual(done.returncode, 0, done.stderr)
        chosen = Path(done.stdout.strip().splitlines()[-1])
        root = scan_mcp.cisco_tool_root()
        self.assertTrue(os.path.normcase(str(chosen)).startswith(os.path.normcase(str(root))),
                        f"{chosen} is not in {root}")

    def test_real_installation_with_another_pin_is_refused(self):
        with patch.object(_pins, "CISCO_MCP_SCANNER_SHA", "0" * 40):
            message = scan_mcp.cisco_install_problem(scan_mcp.MCP_SCANNER,
                                                     scan_mcp.cisco_tool_root())
        self.assertIn(PIN, message or "")


if __name__ == "__main__":
    unittest.main()

"""Stage 3: dynamic install analysis (OpenSSF package-analysis).

The result dicts below mirror real package-analysis output recorded on this
machine (npm is-number / esbuild, PyPI six, and a harmless fixture that reads
~/.ssh and phones home). They are trimmed, and the credentials the sandbox
plants in its environment are replaced by an obvious placeholder so no
key-shaped string lands in the repository. No test here touches Docker.
"""
import hashlib
import importlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
os.environ.setdefault("AGENT_GUARD_NO_USER_CONFIG", "1")  # never read this machine's personal config

dyn = importlib.import_module("_dynamic")
_pins = importlib.import_module("_pins")

HONEY = "PLANTED-HONEY-VALUE-0123456789"
ENV = ["TERM=xterm", f"AWS_SECRET_ACCESS_KEY={HONEY}", "HOME=/root", "container=podman"]


def old_package_fetch(pinned=None):
    """A fetcher stand-in for a package first published years ago (age stage passes)."""
    from datetime import datetime, timezone

    def fetch(spec, dest, meta=None, **kw):
        if meta is not None:
            first = datetime(2020, 1, 1, tzinfo=timezone.utc)
            meta.update(first_published=first, latest_published=first)
        return pinned or spec
    return fetch


def cmd(*argv):
    return {"Command": list(argv), "Environment": ENV}


# Keyword form on purpose: SkillSpector 2.12.0 misreads the quoted key list of
# a file record as an obfuscated text directive (partial inspection).
def read(path):
    return dict(Path=path, Read=True, Write=False, Delete=False)


def write(path):
    return dict(Path=path, Read=False, Write=True, Delete=False)


def phase(files=(), names=(), sockets=(), commands=(), status="completed"):
    return {"Status": status, "Stdout": "", "Stderr": "",
            "Files": list(files),
            "DNS": [{"Class": "IN", "Queries": [{"Hostname": n, "Types": ["A", "AAAA"]}
                                                for n in names]}] if names else None,
            "Sockets": [{"Address": a, "Port": p, "Hostnames": list(h)} for a, p, h in sockets],
            "Commands": list(commands)}


_MODULE_STATE = None


def setUpModule():
    """Every lock and state file of this module goes to a temporary directory."""
    global _MODULE_STATE
    _MODULE_STATE = tempfile.TemporaryDirectory()
    env = patch.dict(os.environ, {"LOCALAPPDATA": _MODULE_STATE.name,
                                  "XDG_STATE_HOME": _MODULE_STATE.name})
    env.start()
    unittest.addModuleCleanup(env.stop)
    unittest.addModuleCleanup(_MODULE_STATE.cleanup)


def npm_clean():
    return {
        "Package": {"Ecosystem": "npm", "Name": "is-number", "Version": "7.0.0"},
        "Analysis": {
            "import": phase(files=[read("/app/node_modules/is-number/index.js"), write("/dev/tty")],
                            commands=[cmd("node", "/usr/local/bin/analyze-node.js", "import",
                                          "is-number"), cmd("sleep", "30m")]),
            "install": phase(
                files=[read("/app/.npmrc"), read("/root/.npmrc"),
                       write("/app/node_modules/is-number/index.js"),
                       write("/root/.npm/_cacache/index"), write("/tmp/node-compile-cache/x"),
                       write("pipe:[12]"), write("socket:[15]"), write("host:[5]"),
                       write("anon_inode:[eventfd]")],
                names=["registry.npmjs.org"],
                sockets=[("104.16.0.34", 0, ["registry.npmjs.org"]),
                         ("104.16.0.34", 443, ["registry.npmjs.org"]),
                         ("8.8.8.8", 53, [])],
                commands=[cmd("node", "/usr/bin/npm", "install", "is-number@7.0.0"),
                          cmd("sh", "-c", "node install.js"), cmd("node", "install.js")]),
        },
    }


def pypi_clean():
    return {
        "Package": {"Ecosystem": "pypi", "Name": "six", "Version": "1.17.0"},
        "Analysis": {
            "execute": phase(files=[write("/execution.log")]),
            "import": phase(files=[read("/app/.pyenv/lib/six.py")]),
            "install": phase(
                files=[read("/etc/shadow"), read("/etc/shadow-"), read("/root/.netrc"),
                       read("/etc/sudoers"), read("/etc/sudoers.d"),
                       write("/app/.pyenv/lib/six.py"), write("/root/.cache/pip/x"),
                       write("/tmp/pip-unpack-abc"), write("/dev/null")],
                names=["pypi.org", "files.pythonhosted.org"],
                sockets=[("151.101.0.223", 443, ["files.pythonhosted.org", "pypi.org"]),
                         ("2a04:4e42::223", 443, ["pypi.org"]), ("8.8.8.8", 53, [])],
                commands=[cmd("/app/.pyenv/bin/python3", "-m", "pip", "install", "six==1.17.0"),
                          cmd("uname", "-rs"), cmd("lsb_release", "-a"), cmd("rustc", "--version")]),
        },
    }


def analyse(result, ecosystem="npm", allow=()):
    return dyn.analyse(result, ecosystem, allow_hosts=allow)


class CleanBaselineTests(unittest.TestCase):
    def test_clean_npm_package_has_no_findings(self):
        report = analyse(npm_clean())
        self.assertTrue(report.complete, report.problem)
        self.assertEqual(report.findings, [])

    def test_clean_pypi_package_has_no_findings(self):
        report = analyse(pypi_clean(), "pypi")
        self.assertTrue(report.complete, report.problem)
        self.assertEqual(report.findings, [])


class FindingTests(unittest.TestCase):
    def test_reading_ssh_keys_during_install_is_a_finding(self):
        result = npm_clean()
        result["Analysis"]["install"]["Files"].append(read("/root/.ssh/id_rsa"))
        self.assertEqual(analyse(result).findings,
                         ["install: reads sensitive file /root/.ssh/id_rsa"])

    def test_manager_baseline_applies_only_to_its_own_ecosystem_and_to_install(self):
        result = npm_clean()
        result["Analysis"]["install"]["Files"].append(read("/root/.netrc"))
        result["Analysis"]["import"]["Files"].append(read("/root/.npmrc"))
        self.assertEqual(analyse(result).findings,
                         ["install: reads sensitive file /root/.netrc",
                          "import: reads sensitive file /root/.npmrc"])

    def test_sensitive_paths(self):
        for path in ["/root/.aws/credentials", "/root/.docker/config.json", "/root/.kube/config",
                     "/root/.git-credentials", "/root/.config/gh/hosts.yml", "/root/.gnupg/x",
                     "/root/.pypirc", "/app/.env", "/root/.bash_history"]:
            result = npm_clean()
            result["Analysis"]["import"]["Files"].append(read(path))
            with self.subTest(path=path):
                self.assertEqual(analyse(result).findings,
                                 [f"import: reads sensitive file {path}"])

    def test_writes_outside_the_package_areas_are_findings(self):
        result = npm_clean()
        for path in ["/root/.bashrc", "/etc/cron.d/x", "/root/.ssh/authorized_keys",
                     "/usr/local/bin/node"]:
            result["Analysis"]["install"]["Files"].append(write(path))
        self.assertEqual(analyse(result).findings, [
            "install: writes /root/.bashrc", "install: writes /etc/cron.d/x",
            "install: writes /root/.ssh/authorized_keys", "install: writes /usr/local/bin/node"])

    def test_foreign_dns_and_connection_are_findings(self):
        result = npm_clean()
        inst = result["Analysis"]["install"]
        inst["DNS"][0]["Queries"].append({"Hostname": "phone-home.example.net", "Types": ["A"]})
        inst["Sockets"].append({"Address": "104.20.23.154", "Port": 443,
                                "Hostnames": ["example.com"]})
        inst["Sockets"].append({"Address": "203.0.113.7", "Port": 4444, "Hostnames": []})
        self.assertEqual(analyse(result).findings, [
            "install: DNS lookup of phone-home.example.net",
            "install: connection to 104.20.23.154:443 (example.com)",
            "install: connection to 203.0.113.7:4444 (no DNS name)"])

    def test_port_53_counts_as_the_resolver_only_on_sandbox_or_private_addresses(self):
        with patch.dict(os.environ):
            os.environ.pop("AGENT_GUARD_DNS_RESOLVERS", None)
            self._port_53_only_on_sandbox_or_private_addresses()

    def _port_53_only_on_sandbox_or_private_addresses(self):
        # The pinned image starts its sandbox with --dns=8.8.8.8 --dns=8.8.4.4.
        for address in ("8.8.8.8", "8.8.4.4", "10.0.0.2"):
            result = npm_clean()
            result["Analysis"]["install"]["Sockets"].append(
                {"Address": address, "Port": 53, "Hostnames": []})
            with self.subTest(address=address):
                self.assertEqual(analyse(result).findings, [])
        result = npm_clean()
        result["Analysis"]["install"]["Sockets"].append(
            {"Address": "9.9.9.9", "Port": 53, "Hostnames": []})
        self.assertEqual(analyse(result).findings,
                         ["install: connection to 9.9.9.9:53 (no DNS name)"])

    def test_sandbox_resolver_on_another_port_is_a_finding(self):
        result = npm_clean()
        result["Analysis"]["install"]["Sockets"].append(
            {"Address": "8.8.8.8", "Port": 443, "Hostnames": []})
        self.assertEqual(analyse(result).findings,
                         ["install: connection to 8.8.8.8:443 (no DNS name)"])

    def test_lookups_through_the_sandbox_resolver_are_still_judged(self):
        result = npm_clean()
        result["Analysis"]["install"]["DNS"][0]["Queries"].append(
            {"Hostname": "phone-home.example.net", "Types": ["A"]})
        self.assertEqual(analyse(result).findings,
                         ["install: DNS lookup of phone-home.example.net"])

    def test_configured_resolver_on_port_53_is_still_a_finding(self):
        # OpenSSF sockets carry no protocol, so DNS over TCP cannot be told from UDP.
        # The lookups are judged from the DNS block; the socket stays a finding.
        result = npm_clean()
        result["Analysis"]["install"]["Sockets"].append(
            {"Address": "1.1.1.1", "Port": 53, "Hostnames": []})
        with patch.dict(os.environ, {"AGENT_GUARD_DNS_RESOLVERS": "1.1.1.1"}):
            self.assertEqual(analyse(result).findings,
                             ["install: connection to 1.1.1.1:53 (no DNS name)"])

    def test_missing_or_mistyped_result_key_is_no_verdict(self):
        # A completed phase without Files/DNS/Sockets/Commands says nothing, it is
        # not a clean phase. null is how the recorded output spells "none".
        for key in ("Files", "DNS", "Sockets", "Commands"):
            for broken in ("missing", "string", "dict", "number"):
                with self.subTest(key=key, broken=broken):
                    result = npm_clean()
                    if broken == "missing":
                        del result["Analysis"]["install"][key]
                    else:
                        result["Analysis"]["install"][key] = {
                            "string": "x", "dict": {}, "number": 3}[broken]
                    report = analyse(result)
                    self.assertFalse(report.complete)
                    self.assertIn(key, report.problem)
                    self.assertIn("install", report.problem)
        # null in a phase that needs no registry connection (import) is "none".
        result = npm_clean()
        result["Analysis"]["import"]["Sockets"] = None
        self.assertTrue(analyse(result).complete)

    def test_registry_of_the_other_ecosystem_is_not_allowed(self):
        result = npm_clean()
        result["Analysis"]["install"]["DNS"][0]["Queries"].append(
            {"Hostname": "pypi.org", "Types": ["A"]})
        self.assertEqual(analyse(result).findings, ["install: DNS lookup of pypi.org"])

    def test_extra_allowed_host(self):
        result = npm_clean()
        inst = result["Analysis"]["install"]
        inst["DNS"][0]["Queries"].append({"Hostname": "api.example.com", "Types": ["A"]})
        inst["Sockets"].append({"Address": "192.0.2.1", "Port": 443,
                                "Hostnames": ["api.example.com"]})
        self.assertEqual(analyse(result, allow=["api.example.com"]).findings, [])

    def test_network_tools_are_findings(self):
        result = npm_clean()
        result["Analysis"]["install"]["Commands"] += [
            cmd("curl", "-s", "https://x"), cmd("/usr/bin/wget", "x"), cmd("sh", "-c", "nc x 1")]
        self.assertEqual(analyse(result).findings, [
            "install: runs curl -s https://x", "install: runs /usr/bin/wget x",
            "install: runs sh -c nc x 1"])

    def test_planted_credential_in_dns_or_arguments_is_exfiltration(self):
        result = npm_clean()
        inst = result["Analysis"]["install"]
        inst["DNS"][0]["Queries"].append({"Hostname": f"{HONEY.lower()}.evil.example",
                                          "Types": ["A"]})
        inst["Commands"].append(cmd("node", "-e", f"send('{HONEY}')"))
        findings = analyse(result).findings
        self.assertIn("install: planted credential leaves in a DNS lookup", findings)
        self.assertIn("install: planted credential passed to a command (node)", findings)

    def test_findings_are_deduplicated(self):
        result = npm_clean()
        for _ in range(2):
            result["Analysis"]["install"]["Files"].append(read("/root/.ssh/id_rsa"))
        self.assertEqual(len(analyse(result).findings), 1)


class CompletenessTests(unittest.TestCase):
    def test_failed_phase_is_incomplete(self):
        result = npm_clean()
        result["Analysis"]["install"]["Status"] = "error"
        report = analyse(result)
        self.assertFalse(report.complete)
        self.assertIn("install", report.problem)

    def test_crashed_execute_harness_is_a_limit_not_a_gap(self):
        """An MCP stdio server closes stdout; OpenSSF's own execute script then
        crashes on its next print (Status error_analysis). What ran until then
        is recorded and still judged; install and import stay strict."""
        result = npm_clean()
        result["Analysis"]["execute"] = phase(status="error_analysis")
        report = analyse(result)
        self.assertTrue(report.complete)
        self.assertEqual(len(report.limits), 1)
        self.assertIn("execute", report.limits[0])
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(dyn.verdict(report), 0)
        self.assertIn("LIMIT:", out.getvalue())
        result["Analysis"]["execute"]["Files"].append(read("/root/.ssh/id_rsa"))
        self.assertEqual(analyse(result).findings,
                         ["execute: reads sensitive file /root/.ssh/id_rsa"])

    def test_crashed_execute_harness_record_lists_must_have_the_right_type(self):
        for key, bad in (("Files", "oops"), ("DNS", 5), ("Sockets", {"a": 1}),
                         ("Commands", "x")):
            result = npm_clean()
            result["Analysis"]["execute"] = phase(status="error_analysis")
            result["Analysis"]["execute"][key] = bad
            report = analyse(result)
            self.assertFalse(report.complete, key)
            self.assertIn(key, report.problem)
        # what a crashed harness may legitimately leave: null, empty or absent lists
        result = npm_clean()
        result["Analysis"]["execute"] = {"Status": "error_analysis", "Files": None}
        self.assertTrue(analyse(result).complete)

    def test_unexpected_result_shapes_are_incomplete_not_a_crash(self):
        shapes = []
        result = npm_clean()
        result["Analysis"]["install"]["Files"] = ["/etc/passwd"]       # entry is no object
        shapes.append(result)
        result = npm_clean()
        result["Analysis"]["install"]["Sockets"] = [5]
        shapes.append(result)
        result = npm_clean()
        result["Analysis"]["install"]["Commands"] = [{"Command": 5}]
        shapes.append(result)
        result = npm_clean()
        result["Analysis"]["install"]["DNS"] = ["x"]
        shapes.append(result)
        result = npm_clean()
        result["Analysis"]["import"] = 5
        shapes.append(result)
        result = npm_clean()
        result["Analysis"] = ["install"]
        shapes.append(result)
        shapes.extend([[], None, "x"])
        for result in shapes:
            with self.subTest(result=str(result)[:60]):
                report = analyse(result)
                self.assertFalse(report.complete)
                self.assertIn("could not be evaluated", report.problem)
                with redirect_stdout(io.StringIO()):
                    self.assertEqual(dyn.verdict(report), 2)

    def test_only_execute_may_end_in_a_harness_error(self):
        for phase_name, status in [("execute", "error_timeout"), ("install", "error_analysis"),
                                   ("import", "error_analysis")]:
            result = npm_clean()
            result["Analysis"].setdefault(phase_name, phase())["Status"] = status
            self.assertFalse(analyse(result).complete, (phase_name, status))

    def test_missing_install_phase_is_incomplete(self):
        result = npm_clean()
        del result["Analysis"]["install"]
        self.assertFalse(analyse(result).complete)

    def test_wrong_package_is_incomplete(self):
        result = npm_clean()
        result["Package"]["Name"] = "other"
        report = dyn.analyse(result, "npm", expect_name="is-number")
        self.assertFalse(report.complete)
        self.assertIn("other", report.problem)


# Sockets and DNS of the install phase of a real run (npm is-number@7.0.0 in
# the Debian 13 analysis image, run 20261129-161324): resolved-only entries
# (port 0), one TLS connection to the registry and the sandbox resolver.
REAL_NPM_SOCKETS = (
    [(f"104.16.{i}.34", 0, ["registry.npmjs.org"]) for i in range(12)]
    + [("104.16.7.34", 443, ["registry.npmjs.org"])]
    + [(f"2606:4700::6810:{s}", 0, ["registry.npmjs.org"])
       for s in ("122", "22", "222", "322", "422", "522", "622", "722", "822", "922",
                 "a22", "b22")]
    + [("8.8.8.8", 53, [])])


class RegistryConnectionTests(unittest.TestCase):
    """A clean install phase reaches its registry; a recording without that
    connection is blind (wrong interface, no network) and gives no verdict."""

    def _install(self, result, sockets):
        result["Analysis"]["install"]["Sockets"] = [
            {"Address": a, "Port": p, "Hostnames": list(h)} for a, p, h in sockets]
        return result

    def test_the_real_install_recording_is_safe(self):
        result = self._install(npm_clean(), REAL_NPM_SOCKETS)
        report = analyse(result)
        self.assertTrue(report.complete, report.problem)
        self.assertEqual(report.findings, [])

    def test_no_registry_connection_in_the_install_phase_is_no_verdict(self):
        for sockets in ([], [("104.16.0.34", 0, ["registry.npmjs.org"]), ("8.8.8.8", 53, [])],
                        None):
            with self.subTest(sockets=sockets):
                result = npm_clean()
                if sockets is None:
                    result["Analysis"]["install"]["Sockets"] = None
                else:
                    self._install(result, sockets)
                report = analyse(result)
                self.assertFalse(report.complete)
                self.assertIn("registry.npmjs.org:443", report.problem)
                with redirect_stdout(io.StringIO()):
                    self.assertEqual(dyn.verdict(report), 2)

    def test_the_registry_on_another_port_does_not_count(self):
        result = self._install(npm_clean(), [("104.16.7.34", 80, ["registry.npmjs.org"])])
        report = analyse(result)
        self.assertFalse(report.complete)
        self.assertIn("install: connection to 104.16.7.34:80 (registry.npmjs.org)",
                      report.findings)

    def test_an_address_without_the_registry_name_does_not_count(self):
        result = self._install(npm_clean(), [("104.16.7.34", 443, [])])
        self.assertFalse(analyse(result).complete)

    def test_an_allowed_host_is_no_registry(self):
        result = self._install(npm_clean(), [("140.82.121.3", 443, ["github.com"])])
        report = analyse(result, allow=("github.com",))
        self.assertFalse(report.complete)
        self.assertEqual(report.findings, [])

    def test_the_other_ecosystems_registry_does_not_count(self):
        result = self._install(npm_clean(), [("151.101.0.223", 443, ["pypi.org"])])
        self.assertFalse(analyse(result).complete)

    def test_either_pypi_host_counts(self):
        for host in ("pypi.org", "files.pythonhosted.org"):
            with self.subTest(host=host):
                result = pypi_clean()
                result["Analysis"]["install"]["Sockets"] = [
                    {"Address": "151.101.0.223", "Port": 443, "Hostnames": [host]}]
                report = analyse(result, "pypi")
                self.assertTrue(report.complete, report.problem)

    def test_only_the_install_phase_needs_the_registry(self):
        result = npm_clean()
        self.assertEqual(result["Analysis"]["import"]["Sockets"], [])
        self.assertTrue(analyse(result).complete)


class VerdictTests(unittest.TestCase):
    def verdict(self, report):
        out = io.StringIO()
        with redirect_stdout(out):
            code = dyn.verdict(report)
        return code, out.getvalue()

    def test_clean_is_ok(self):
        code, out = self.verdict(analyse(npm_clean()))
        self.assertEqual(code, 0)
        self.assertIn("is-number 7.0.0", out)

    def test_findings_block(self):
        result = npm_clean()
        result["Analysis"]["install"]["Files"].append(read("/root/.ssh/id_rsa"))
        code, out = self.verdict(analyse(result))
        self.assertEqual(code, 1)
        self.assertIn("[BLOCK]", out)
        self.assertIn("/root/.ssh/id_rsa", out)

    def test_incomplete_has_no_verdict(self):
        result = npm_clean()
        result["Analysis"]["install"]["Status"] = "error"
        self.assertEqual(self.verdict(analyse(result))[0], 2)


class RunTests(unittest.TestCase):
    """Docker invocation, faked."""

    IDS = {"dynamic-analysis": "a" * 64, "static-analysis": "b" * 64}

    def _argv(self, *args, **kw):
        return dyn.docker_argv(*args, ids=self.IDS, **kw)

    def test_argv_is_pinned_and_writes_only_to_a_temp_dir(self):
        argv = self._argv("npm", "is-number", "7.0.0", Path("/tmp/out"))
        joined = " ".join(argv)
        self.assertIn(dyn.analysis_image(), argv)
        self.assertIn("--privileged", argv)
        self.assertIn("--rm", argv)
        self.assertEqual(argv[argv.index("-ecosystem") + 1], "npm")
        self.assertEqual(argv[argv.index("-package") + 1], "is-number")
        self.assertEqual(argv[argv.index("-version") + 1], "7.0.0")
        self.assertEqual(argv[argv.index("-image-tag") + 1], dyn.SANDBOX_TAG)
        self.assertNotIn("-ti", argv)
        mounts = [argv[i + 1] for i, a in enumerate(argv) if a == "-v"]
        for m in mounts:
            source = m.rsplit(":", 1)[0]
            self.assertTrue(source.startswith(str(Path("/tmp/out"))) or source in (
                dyn.CACHE_VOLUME, "/tmp"), m)
        # The only named volume is the new cache, never podman 3.4's old one.
        self.assertEqual([m for m in mounts if not m.startswith(("/", str(Path("/tmp/out"))))],
                         ["agent-guard-analysis-cache:/var/lib/containers"])
        self.assertNotIn("agent-guard-dynamic-cache", joined)

    def test_inner_images_are_tagged_from_the_recorded_ids_before_analyze(self):
        name = "x;touch /pwn"
        argv = self._argv("npm", name, "1.0.0", Path("/tmp/out"))
        self.assertIn("-nopull", argv)
        i = argv.index(dyn.analysis_image())
        self.assertEqual(argv[i + 1:i + 3], ["sh", "-c"])
        script = argv[i + 3]
        self.assertEqual(argv[i + 4:i + 6], ["sh", "analyze"])
        self.assertTrue(script.startswith("set -eu\n"), script)
        self.assertNotIn(name, script)
        self.assertEqual(argv[argv.index("-package") + 1], name)
        self.assertNotIn("podman pull", script)
        self.assertNotIn("gcr.io/ossf-malware-analysis/analysis", script)
        for image, image_id in self.IDS.items():
            ref = f"{dyn.SANDBOX_REGISTRY}/{image}:{dyn.SANDBOX_TAG}"
            self.assertIn(f"podman tag {image_id} {ref}", script)
            self.assertIn(f"podman image inspect --format '{{{{.Id}}}}' {ref})\" = {image_id} ]",
                          script)
        self.assertTrue(script.rstrip().endswith('exec "$@"'), script)

    def test_only_podman_ids_reach_the_prep_script(self):
        for ids in ({}, {"dynamic-analysis": "a" * 64},
                    {"dynamic-analysis": "a" * 64, "static-analysis": "b" * 63},
                    {"dynamic-analysis": "a" * 64, "static-analysis": "$(touch /pwn)"},
                    dict(self.IDS, extra="c" * 64)):
            with self.subTest(ids=ids):
                with self.assertRaises(ValueError):
                    dyn.sandbox_prep_script(ids)

    def test_prep_script_refuses_runsc_below_the_floor_before_analyze(self):
        script = dyn.sandbox_prep_script(self.IDS)
        floor = _pins.VERSION_FLOORS["gvisor-runsc"][0]
        self.assertTrue(script.startswith("set -eu\n" + dyn.runsc_check(floor)), script)
        self.assertIn(floor, script)
        self.assertLess(script.index("runsc --version"), script.index("podman tag"))
        self.assertLess(script.index("runsc --version"), script.index('exec "$@"'))

    def _sh(self, script, functions="", path_dir=None):
        sh = shutil.which("sh")
        if sh is None or shutil.which("sort") is None:
            self.skipTest("needs a POSIX sh with sort")
        env = dict(os.environ)
        if path_dir is not None:
            env["PATH"] = str(path_dir) + os.pathsep + os.environ["PATH"]
        return subprocess.run([sh, "-c", functions + script, "sh", "echo", "reached"],
                              capture_output=True, text=True, env=env, timeout=60)

    def test_prep_script_refuses_unreadable_runsc_versions(self):
        # The real check in a real sh; only `runsc` is a stand-in, because the
        # real one cannot print an unreadable version (the real runsc run is in
        # test_dynamic_image). sort -V alone ranks text after numbers.
        with tempfile.TemporaryDirectory() as tmp:
            bindir = Path(tmp)
            runsc = bindir / "runsc"
            script = "set -eu\n" + dyn.runsc_check("20261116.0") + 'exec "$@"\n'
            for line, rc, passes in (("runsc version release-20261116.0", 0, True),
                                     ("runsc version release-20270101.3", 0, True),
                                     ("runsc version release-20261116.0", 1, False),
                                     ("runsc version release-20270101.3", 2, False),
                                     ("runsc version release-20261115.0", 0, False),
                                     ("runsc version release-abc", 0, False),
                                     ("runsc version release-nightly", 0, False),
                                     ("runsc version release-x20261001.0", 0, False),
                                     ("runsc version release-20261116.0-rc1", 0, False),
                                     ("runsc version release-20261116..0", 0, False),
                                     ("runsc version", 0, False)):
                with self.subTest(line=line, rc=rc):
                    runsc.write_text(f"#!/bin/sh\necho '{line}'\nexit {rc}\n",
                                     encoding="utf-8", newline="\n")
                    runsc.chmod(0o755)
                    done = self._sh(script, path_dir=bindir)
                    self.assertEqual("reached" in done.stdout, passes, done.stderr)
                    if not passes:
                        self.assertEqual(done.returncode, 3, done.stderr)
                        self.assertIn("20261116.0", done.stderr)

    def _fake_podman(self, answers):
        """A podman stand-in: `image inspect` prints the ID `answers` gives for
        the asked reference (or nothing, exit 1); every call is echoed to stderr."""
        cases = "".join(f'    "{ref}") echo {image_id} ;;\n' for ref, image_id in answers.items())
        return ("podman() {\n  echo \"podman $*\" >&2\n"
                '  if [ "$1 $2" = "image inspect" ]; then\n'
                '    eval "last=\\${$#}"\n'
                f'    case "$last" in\n{cases}    *) return 1 ;;\n    esac\n  fi\n}}\n')

    def test_a_wrong_or_missing_image_id_stops_before_analyze(self):
        refs = {name: f"{dyn.SANDBOX_REGISTRY}/{name}:{dyn.SANDBOX_TAG}" for name in self.IDS}
        good = {**{i: i for i in self.IDS.values()}, **{refs[n]: i for n, i in self.IDS.items()}}
        script = "set -eu\n" + dyn.inner_image_check(self.IDS) + 'exec "$@"\n'
        done = self._sh(script, self._fake_podman(good))
        self.assertIn("reached", done.stdout, done.stderr)
        self.assertIn(f"podman tag {'a' * 64} {refs['dynamic-analysis']}", done.stderr)
        for broken in ({"b" * 64: None}, {refs["static-analysis"]: "c" * 64}):
            with self.subTest(broken=broken):
                answers = dict(good)
                for ref, image_id in broken.items():
                    if image_id is None:
                        del answers[ref]
                    else:
                        answers[ref] = image_id
                done = self._sh(script, self._fake_podman(answers))
                self.assertNotIn("reached", done.stdout)
                self.assertNotEqual(done.returncode, 0)

    def test_the_network_check_stops_without_a_drop_policy(self):
        check = dyn.POLICY_CHECK
        self.assertIn(check, dyn.sandbox_prep_script(self.IDS))
        script = dyn.sandbox_prep_script(self.IDS)
        self.assertLess(script.index("nft -f -"), script.index(check))
        self.assertLess(script.index(check), script.index('exec "$@"'))
        for policy, passes in (("drop", True), ("accept", False)):
            with self.subTest(policy=policy):
                nft = ('nft() { echo "table inet agent_guard { chain forward { type filter '
                       f'hook forward priority filter - 10; policy {policy}; }} }}"; }}\n')
                done = self._sh(f"set -eu\n{check}\nexec \"$@\"\n", nft)
                self.assertEqual("reached" in done.stdout, passes, done.stderr)

    def test_the_rules_drop_every_blocked_network_and_the_host(self):
        rules = dyn.nft_rules()
        self.assertIn("hook forward priority filter - 10; policy drop;", rules)
        for comment, net in dyn.BLOCKED_NETWORKS:
            self.assertIn(f'iifname "cni-analysis" ip daddr {net} counter drop comment "{comment}"',
                          rules)
        nets = {net for _c, net in dyn.BLOCKED_NETWORKS}
        for net in ("169.254.0.0/16", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                    "100.64.0.0/10", "0.0.0.0/8", "127.0.0.0/8", "224.0.0.0/4", "240.0.0.0/4"):
            self.assertIn(net, nets)
        self.assertIn('iifname "cni-analysis" counter drop comment "host"', rules)
        self.assertIn('iifname "cni-analysis" meta nfproto ipv6 counter drop comment "ipv6"', rules)
        self.assertIn("ip saddr != 172.16.16.0/24 counter drop", rules)
        # Every drop comes before the one accept of the way out of the sandbox.
        accept = rules.index('counter accept comment "egress"')
        for comment, _net in dyn.BLOCKED_NETWORKS:
            self.assertLess(rules.index(f'comment "{comment}"'), accept)

    def test_the_network_comes_up_unmanaged_on_the_bridge_analyze_listens_on(self):
        script = dyn.sandbox_prep_script(self.IDS)
        self.assertIn("podman network create --disable-dns --interface-name cni-analysis "
                      "--subnet 172.16.16.0/24 --gateway 172.16.16.1 --opt mode=unmanaged "
                      "analysis-net", script)
        self.assertIn("ip link set cni-analysis address 02:00:ac:10:10:01", script)
        self.assertIn("echo 1 > /proc/sys/net/ipv6/conf/cni-analysis/disable_ipv6", script)
        self.assertIn("ip addr add 172.16.16.1/24 dev cni-analysis", script)
        self.assertLess(script.index("podman network create"), script.index("ip addr add"))
        self.assertLess(script.index("podman tag"), script.index("podman network create"))

    def test_run_refuses_a_gvisor_pin_below_the_floor(self):
        buf = io.StringIO()
        with patch.object(dyn, "GVISOR_VERSION", "20260216.0"),                 patch.object(dyn, "build_analysis_image",
                             side_effect=AssertionError("must not build")),                 redirect_stdout(buf):
            self.assertEqual(dyn.run("npm", "is-number@7.0.0"), 2)
        self.assertIn("NO VERDICT", buf.getvalue())
        self.assertIn("20260216.0", buf.getvalue())

    def test_without_version_no_version_flag(self):
        argv = self._argv("pypi", "six", None, Path("/tmp/out"))
        self.assertNotIn("-version", argv)

    def test_run_without_recorded_ids_gives_no_verdict(self):
        out = io.StringIO()
        with patch.object(dyn._exe, "which", return_value="docker"), \
             patch.object(dyn, "build_analysis_image", return_value="agent-guard-dynamic-analysis:test"), \
             patch.object(dyn, "_read_state", return_value=None), \
             patch.object(dyn, "run_bounded", side_effect=AssertionError("must not analyse")), \
             redirect_stdout(out):
            self.assertEqual(dyn.run("npm", "is-number@7.0.0"), 2)
        self.assertIn("NO VERDICT", out.getvalue())

    def test_missing_docker_gives_no_verdict_with_hint(self):
        out = io.StringIO()
        with patch.object(dyn._exe, "which", return_value=None), redirect_stdout(out):
            code = dyn.run("npm", "is-number@7.0.0")
        self.assertEqual(code, 2)
        self.assertIn("--no-dynamic", out.getvalue())

    def test_image_build_failure_gives_no_verdict(self):
        out = io.StringIO()
        with patch.object(dyn._exe, "which", return_value="docker"), \
             patch.object(dyn, "build_analysis_image", side_effect=RuntimeError("build boom")), \
             redirect_stdout(out):
            code = dyn.run("npm", "is-number@7.0.0")
        self.assertEqual(code, 2)
        self.assertIn("build boom", out.getvalue())

    def test_run_reads_the_result_and_judges_it(self):
        import json

        def fake(argv, **kw):
            mounts = [argv[i + 1] for i, a in enumerate(argv) if a == "-v"]
            results = next(Path(m[:-len(":/results")]) for m in mounts
                           if m.endswith(":/results"))
            (results / "7.0.0.json").write_text(json.dumps(npm_clean()), encoding="utf-8")
            return subprocess.CompletedProcess(argv, 0, "log", "")

        out = io.StringIO()
        with patch.object(dyn._exe, "which", return_value="docker"), \
             patch.object(dyn, "build_analysis_image", return_value="agent-guard-dynamic-analysis:test"), \
             patch.object(dyn, "_read_state", return_value=RunTests.IDS), \
             patch.object(dyn, "run_bounded", side_effect=fake), redirect_stdout(out):
            code = dyn.run("npm", "is-number@7.0.0")
        self.assertEqual(code, 0, out.getvalue())

    def test_failed_container_gives_no_verdict(self):
        out = io.StringIO()
        with patch.object(dyn._exe, "which", return_value="docker"), \
             patch.object(dyn, "build_analysis_image", return_value="agent-guard-dynamic-analysis:test"), \
             patch.object(dyn, "_read_state", return_value=RunTests.IDS), \
             patch.object(dyn, "run_bounded",
                          return_value=subprocess.CompletedProcess([], 1, "", "boom")), \
             redirect_stdout(out):
            self.assertEqual(dyn.run("npm", "is-number@7.0.0"), 2)
        self.assertIn("boom", out.getvalue())

    def test_timeout_gives_no_verdict(self):
        out = io.StringIO()
        with patch.object(dyn._exe, "which", return_value="docker"), \
             patch.object(dyn, "build_analysis_image", return_value="agent-guard-dynamic-analysis:test"), \
             patch.object(dyn, "_read_state", return_value=RunTests.IDS), \
             patch.object(dyn, "run_bounded", side_effect=subprocess.TimeoutExpired([], 5)), \
             patch.object(dyn, "_remove") as remove, redirect_stdout(out):
            self.assertEqual(dyn.run("npm", "is-number"), 2)
        self.assertTrue(remove.call_args.args[0].startswith("agent-guard-dynamic-"))

    def test_version_spec_is_split_per_ecosystem(self):
        self.assertEqual(dyn.split_spec("npm", "@scope/pkg@1.2.3"), ("@scope/pkg", "1.2.3"))
        self.assertEqual(dyn.split_spec("npm", "@scope/pkg"), ("@scope/pkg", None))
        self.assertEqual(dyn.split_spec("pypi", "six==1.17.0"), ("six", "1.17.0"))
        self.assertEqual(dyn.split_spec("pypi", "six@1.17.0"), ("six", "1.17.0"))
        self.assertEqual(dyn.split_spec("pypi", "six"), ("six", None))


class WiringTests(unittest.TestCase):
    """Stage 3 runs by default after the static stage of npm/PyPI scans."""

    def main(self, module, argv):
        with patch.object(sys, "argv", argv), self.assertRaises(SystemExit) as ctx, \
             redirect_stdout(io.StringIO()):
            module.main()
        return ctx.exception.code

    def test_scan_cli_runs_the_dynamic_stage_and_the_worse_verdict_wins(self):
        cli = importlib.import_module("scan_cli")
        with patch.object(cli, "run_guarddog", return_value=0), \
             patch.object(cli._dynamic, "run", return_value=1) as run:
            code = self.main(cli, ["scan_cli.py", "npm", "pkg@1.0.0",
                                   "--allow-host", "api.example.com"])
        self.assertEqual(code, 1)
        run.assert_called_once_with("npm", "pkg@1.0.0", allow_hosts=["api.example.com"])

    def test_scan_cli_static_block_is_kept(self):
        cli = importlib.import_module("scan_cli")
        with patch.object(cli, "run_guarddog", return_value=1), \
             patch.object(cli._dynamic, "run", return_value=0):
            self.assertEqual(self.main(cli, ["scan_cli.py", "pypi", "six"]), 1)

    @staticmethod
    def env(static_only):
        """Environment with AGENT_GUARD_STATIC_ONLY set or removed."""
        e = {k: v for k, v in os.environ.items() if k != "AGENT_GUARD_STATIC_ONLY"}
        if static_only:
            e["AGENT_GUARD_STATIC_ONLY"] = "1"
        return patch.dict(os.environ, e, clear=True)

    def test_scan_cli_no_dynamic_is_no_verdict(self):
        cli = importlib.import_module("scan_cli")
        with self.env(False), patch.object(cli, "run_guarddog", return_value=0), \
             patch.object(cli._dynamic, "run") as run:
            self.assertEqual(self.main(cli, ["scan_cli.py", "pypi", "six", "--no-dynamic"]), 2)
        run.assert_not_called()

    def test_scan_cli_no_dynamic_with_static_only_is_safe(self):
        cli = importlib.import_module("scan_cli")
        with self.env(True), patch.object(cli, "run_guarddog", return_value=0), \
             patch.object(cli._dynamic, "run") as run:
            self.assertEqual(self.main(cli, ["scan_cli.py", "pypi", "six", "--no-dynamic"]), 0)
        run.assert_not_called()

    def test_scan_cli_no_dynamic_keeps_a_static_block(self):
        cli = importlib.import_module("scan_cli")
        with self.env(False), patch.object(cli, "run_guarddog", return_value=1), \
             patch.object(cli._dynamic, "run") as run:
            self.assertEqual(self.main(cli, ["scan_cli.py", "pypi", "six", "--no-dynamic"]), 1)
        run.assert_not_called()

    def test_scan_cli_go_has_no_dynamic_stage(self):
        cli = importlib.import_module("scan_cli")
        with patch.object(cli, "run_guarddog", return_value=0), \
             patch.object(cli._dynamic, "run") as run:
            self.assertEqual(self.main(cli, ["scan_cli.py", "go", "example.com/m"]), 0)
        run.assert_not_called()

    def test_scan_mcp_stage_one_includes_the_dynamic_stage(self):
        sm = importlib.import_module("scan_mcp")
        with patch.object(sm, "fetch_pypi", side_effect=old_package_fetch()), \
             patch.object(sm, "run_skillspector", return_value=0), \
             patch.object(sm._dynamic, "run", return_value=1) as run:
            code = self.main(sm, ["scan_mcp.py", "pypi", "mcp-server-time"])
        self.assertEqual(code, 1)
        run.assert_called_once_with("pypi", "mcp-server-time", allow_hosts=[])

    def test_scan_mcp_no_dynamic_is_no_verdict(self):
        sm = importlib.import_module("scan_mcp")
        with self.env(False), patch.object(sm, "fetch_npm", side_effect=old_package_fetch()), \
             patch.object(sm, "run_skillspector", return_value=0), \
             patch.object(sm._dynamic, "run") as run:
            self.assertEqual(self.main(sm, ["scan_mcp.py", "npm", "x", "--no-dynamic"]), 2)
        run.assert_not_called()

    def test_scan_mcp_no_dynamic_with_static_only_is_safe(self):
        sm = importlib.import_module("scan_mcp")
        with self.env(True), patch.object(sm, "fetch_npm", side_effect=old_package_fetch()), \
             patch.object(sm, "run_skillspector", return_value=0), \
             patch.object(sm._dynamic, "run") as run:
            self.assertEqual(self.main(sm, ["scan_mcp.py", "npm", "x", "--no-dynamic"]), 0)
        run.assert_not_called()

    def test_scan_mcp_no_dynamic_keeps_a_static_block(self):
        sm = importlib.import_module("scan_mcp")
        with self.env(False), patch.object(sm, "fetch_pypi", side_effect=old_package_fetch()), \
             patch.object(sm, "run_skillspector", return_value=1), \
             patch.object(sm._dynamic, "run") as run:
            self.assertEqual(self.main(sm, ["scan_mcp.py", "pypi", "x", "--no-dynamic"]), 1)
        run.assert_not_called()

    def test_run_dynamic_stage_disabled_is_no_verdict(self):
        su = importlib.import_module("scan_url")
        with self.env(False), redirect_stdout(io.StringIO()) as out:
            self.assertEqual(su.run_dynamic_stage("pypi", "x==1", enabled=False), 2)
        self.assertIn("NO VERDICT", out.getvalue())
        with self.env(True), redirect_stdout(io.StringIO()):
            self.assertEqual(su.run_dynamic_stage("pypi", "x==1", enabled=False), 0)


class UrlScanTests(unittest.TestCase):
    """scan_url offers an install after a package scan -- only after both stages."""

    def scan(self, kind, spec, pinned, dynamic_rc, **kw):
        su = importlib.import_module("scan_url")
        rs = importlib.import_module("_url_resolver")
        source = rs.ResolvedSource(kind=kind, install_hint=spec, label=spec)
        fetch = "fetch_pypi" if kind == "pypi" else "fetch_npm"
        with patch.object(su, fetch, side_effect=old_package_fetch(pinned)), \
             patch.object(su, "run_mcp_static", return_value=0), \
             patch.object(su._dynamic, "run", return_value=dynamic_rc) as run, \
             patch.object(su, "offer_locked_mcp_install", return_value=0) as offer, \
             redirect_stdout(io.StringIO()):
            code = su.scan_resolved(source, "auto", dry_run=True, **kw)
        return code, run, offer

    def test_pypi_package_is_analysed_at_the_scanned_version(self):
        code, run, offer = self.scan("pypi", "mcp-server-time", "mcp-server-time==1.2.3", 0)
        self.assertEqual(code, 0)
        run.assert_called_once_with("pypi", "mcp-server-time==1.2.3")
        offer.assert_called_once()

    def test_dynamic_block_suppresses_the_install_offer(self):
        code, run, offer = self.scan("npm", "some-mcp", "some-mcp@2.0.0", 1)
        self.assertEqual(code, 1)
        run.assert_called_once_with("npm", "some-mcp@2.0.0")
        offer.assert_not_called()

    def test_no_dynamic_is_no_verdict_and_no_install_offer(self):
        with patch.dict(os.environ, {"AGENT_GUARD_STATIC_ONLY": ""}):
            code, run, offer = self.scan("npm", "some-mcp", "some-mcp@2.0.0", 1, dynamic=False)
        self.assertEqual(code, 2)
        run.assert_not_called()
        offer.assert_not_called()

    def test_no_dynamic_with_static_only_is_honoured(self):
        with patch.dict(os.environ, {"AGENT_GUARD_STATIC_ONLY": "1"}):
            code, run, offer = self.scan("npm", "some-mcp", "some-mcp@2.0.0", 1, dynamic=False)
        self.assertEqual(code, 0)
        run.assert_not_called()
        offer.assert_called_once()


def _zip_bytes(files: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, text in files.items():
            zf.writestr(name, text)
    return buf.getvalue()


class SourceArchiveTests(unittest.TestCase):
    """fetch_rel38: the network answer is faked (allowed for the network; the
    real download is the contract test in tests/test_dynamic_image.py)."""

    ARCHIVE = {"package-analysis-x/cmd/analyze/Dockerfile": "FROM x\n",
               "package-analysis-x/go.mod": "module x\n"}

    def test_wrong_checksum_stops_before_extracting(self):
        data = _zip_bytes(self.ARCHIVE)
        with tempfile.TemporaryDirectory() as d, \
                patch.object(dyn._url_resolver, "http_bytes", return_value=data) as fetch:
            with self.assertRaisesRegex(RuntimeError, "sha256"):
                dyn.fetch_rel38(Path(d))
            self.assertEqual(list(Path(d).iterdir()), [])
        url = fetch.call_args.args[0]
        self.assertEqual(url, f"https://github.com/{_pins.ANALYSIS_SOURCE_REPO}/archive/"
                              f"{_pins.ANALYSIS_SOURCE_COMMIT}.zip")

    def test_checksum_is_checked_before_the_archive_is_read(self):
        # An entry that escapes the target makes extraction fail; with a wrong
        # checksum the error must still be the checksum, so nothing was read.
        data = _zip_bytes(dict(self.ARCHIVE, **{"../escape": "x"}))
        with tempfile.TemporaryDirectory() as d, \
                patch.object(dyn._url_resolver, "http_bytes", return_value=data):
            with self.assertRaisesRegex(RuntimeError, "has sha256"):
                dyn.fetch_rel38(Path(d) / "src")
            self.assertFalse((Path(d) / "escape").exists())

    def test_matching_checksum_extracts_the_tree(self):
        data = _zip_bytes(self.ARCHIVE)
        with tempfile.TemporaryDirectory() as d, \
                patch.object(dyn._url_resolver, "http_bytes", return_value=data), \
                patch.object(_pins, "ANALYSIS_SOURCE_ZIP_SHA256", hashlib.sha256(data).hexdigest()):
            root = dyn.fetch_rel38(Path(d))
            self.assertEqual(root.name, "package-analysis-x")
            self.assertEqual((root / "cmd/analyze/Dockerfile").read_text(), "FROM x\n")
            self.assertEqual((root / "go.mod").read_text(), "module x\n")

    def test_download_error_is_a_runtime_error(self):
        # r.read() in http_bytes can raise a bare OSError (connection reset);
        # FetchError is already a RuntimeError and alone would prove nothing.
        for err in (ConnectionResetError("boom"), dyn._url_resolver.FetchError("boom")):
            with tempfile.TemporaryDirectory() as d, \
                    patch.object(dyn._url_resolver, "http_bytes", side_effect=err):
                with self.assertRaisesRegex(RuntimeError, "download failed.*boom") as cm:
                    dyn.fetch_rel38(Path(d))
                self.assertIs(type(cm.exception), RuntimeError, type(err).__name__)


class _StateDir:
    """A fresh state directory for one test (LOCALAPPDATA and XDG_STATE_HOME)."""

    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()
        self.addCleanup(self._dir.cleanup)
        env = patch.dict(os.environ, {"LOCALAPPDATA": self._dir.name,
                                      "XDG_STATE_HOME": self._dir.name})
        env.start()
        self.addCleanup(env.stop)
        self.state = Path(self._dir.name) / "agent-guard" / "dynamic"


class StateDirTests(unittest.TestCase):
    def test_an_empty_or_relative_base_never_gives_a_relative_path(self):
        for env in ({"LOCALAPPDATA": "", "XDG_STATE_HOME": ""},
                    {"LOCALAPPDATA": "rel", "XDG_STATE_HOME": "rel"}):
            with patch.dict(os.environ, env):
                path = dyn.state_path("agent-guard-dynamic-analysis:0123456789ab")
            self.assertTrue(path.is_absolute(), (env, path))
            self.assertEqual(path.name, "0123456789ab.json")
            self.assertEqual(path.parent.parts[-2:], ("agent-guard", "dynamic"))

    def test_xdg_state_home_is_used_without_localappdata(self):
        with tempfile.TemporaryDirectory() as d:
            env = {k: v for k, v in os.environ.items() if k != "LOCALAPPDATA"}
            env["XDG_STATE_HOME"] = d
            with patch.dict(os.environ, env, clear=True):
                path = dyn.state_path("agent-guard-dynamic-analysis:0123456789ab")
            self.assertEqual(path, Path(d) / "agent-guard" / "dynamic" / "0123456789ab.json")


class VolumeLockTests(_StateDir, unittest.TestCase):
    def test_a_second_holder_waits_and_then_gives_up(self):
        with dyn.volume_lock():
            with self.assertRaises(RuntimeError) as cm:
                with dyn.volume_lock(timeout=1):
                    self.fail("got the lock twice")
            self.assertIn("another dynamic analysis", str(cm.exception))
        with dyn.volume_lock(timeout=1):
            pass  # released after the first holder left

    def test_the_lock_is_released_when_the_body_raises(self):
        with self.assertRaises(KeyError):
            with dyn.volume_lock():
                raise KeyError("x")
        with dyn.volume_lock(timeout=1):
            pass

    def test_run_holds_the_lock_from_the_build_to_the_end_of_the_container(self):
        seen = []

        def held(*_a, **_k):
            try:
                with dyn.volume_lock(timeout=0):
                    seen.append("free")
            except RuntimeError:
                seen.append("held")

        def build():
            held()
            return "agent-guard-dynamic-analysis:test"

        def container(argv, **kw):
            held()
            return subprocess.CompletedProcess(argv, 1, "", "boom")

        with patch.object(dyn._exe, "which", return_value="docker"), \
             patch.object(dyn, "build_analysis_image", side_effect=build), \
             patch.object(dyn, "_read_state", return_value=RunTests.IDS), \
             patch.object(dyn, "run_bounded", side_effect=container), \
             redirect_stdout(io.StringIO()):
            self.assertEqual(dyn.run("npm", "is-number@7.0.0"), 2)
        self.assertEqual(seen, ["held", "held"])
        with dyn.volume_lock(timeout=1):
            pass

    def test_a_busy_lock_gives_no_verdict(self):
        out = io.StringIO()
        with patch.object(dyn._exe, "which", return_value="docker"), \
             patch.object(dyn, "build_analysis_image",
                          side_effect=AssertionError("must not build")), \
             patch.object(dyn, "LOCK_TIMEOUT", 1), redirect_stdout(out):
            with dyn.volume_lock():
                self.assertEqual(dyn.run("npm", "is-number@7.0.0"), 2)
        self.assertIn("NO VERDICT", out.getvalue())


class BuildAnalysisImageTests(_StateDir, unittest.TestCase):
    """Order of build_analysis_image with its Docker steps faked."""

    IDS = {"dynamic-analysis": "a" * 64, "static-analysis": "b" * 64}

    def _run(self, exists=True, state=True, loaded=True):
        tag = dyn.analysis_image()
        if state:
            dyn.state_path(tag).parent.mkdir(parents=True, exist_ok=True)
            dyn.state_path(tag).write_text(json.dumps(self.IDS), encoding="utf-8")
        calls = []
        loads = iter(self.IDS.values())
        with patch.object(dyn, "_image_exists", return_value=exists), \
             patch.object(dyn, "_loaded", return_value=loaded), \
             patch.object(dyn, "_build_images", side_effect=lambda *a: calls.append("build")), \
             patch.object(dyn, "_load_inner",
                          side_effect=lambda *a: calls.append("load") or next(loads)), \
             patch.object(dyn, "_cleanup",
                          side_effect=lambda t, ids: calls.append(("cleanup", t, ids))), \
             redirect_stdout(io.StringIO()):
            self.assertEqual(dyn.build_analysis_image(), tag)
        return tag, calls

    def test_a_cache_hit_builds_nothing_but_still_cleans_up(self):
        tag, calls = self._run()
        self.assertEqual(calls, [("cleanup", tag, self.IDS)])

    def test_any_miss_builds_loads_records_and_cleans_up(self):
        for miss in ({"exists": False}, {"state": False}, {"loaded": False}):
            with self.subTest(**miss):
                tag = dyn.analysis_image()
                dyn.state_path(tag).unlink(missing_ok=True)
                tag, calls = self._run(**miss)
                self.assertEqual(calls, ["build", "load", "load", ("cleanup", tag, self.IDS)])
                self.assertEqual(json.loads(dyn.state_path(tag).read_text(encoding="utf-8")),
                                 self.IDS)
                self.assertEqual(sorted(p.name for p in self.state.iterdir()
                                        if p.suffix == ".tmp"), [])

    def test_the_state_is_written_only_after_both_loads(self):
        tag = dyn.analysis_image()

        def fail(ref, outer):
            raise RuntimeError("load boom")

        with patch.object(dyn, "_image_exists", return_value=False), \
             patch.object(dyn, "_build_images"), patch.object(dyn, "_load_inner", side_effect=fail), \
             patch.object(dyn, "_cleanup", side_effect=AssertionError("no cleanup")), \
             redirect_stdout(io.StringIO()):
            with self.assertRaises(RuntimeError):
                dyn.build_analysis_image()
        self.assertFalse(dyn.state_path(tag).exists())


class CleanupTests(_StateDir, unittest.TestCase):
    """_cleanup removes every older version and nothing of the current one."""

    TAG = "agent-guard-dynamic-analysis:0123456789ab"
    IDS = {"dynamic-analysis": "a" * 64, "static-analysis": "b" * 64}
    DOCKER = ["agent-guard-dynamic-analysis:0123456789ab",
              "agent-guard-dynamic-analysis:000000000000",
              "agent-guard-dynamic-analysis:<none>",
              "agent-guard-sandbox/dynamic-analysis:0123456789ab",
              "agent-guard-sandbox/static-analysis:000000000000",
              "agent-guard-dynamic-analysis-other:1",
              "agent-guard-mcp-sandbox:ab2b925e8159",
              "debian:13"]

    def _cleanup(self, fail=()):
        calls = []

        def fake(argv, what, timeout=0):
            calls.append(argv)
            if argv[:2] == ["docker", "images"]:
                return subprocess.CompletedProcess(argv, 0, "\n".join(self.DOCKER) + "\n", "")
            rc = 1 if any(f in argv for f in fail) else 0
            return subprocess.CompletedProcess(argv, rc, "", "boom" if rc else "")

        self.state.mkdir(parents=True)
        for name in ("0123456789ab.json", "000000000000.json", "x.tmp", "keep.txt"):
            (self.state / name).write_text("{}", encoding="utf-8")
        out = io.StringIO()
        with patch.object(dyn, "_docker", side_effect=fake), redirect_stdout(out):
            dyn._cleanup(self.TAG, self.IDS)
        return calls, out.getvalue()

    def test_older_docker_images_inner_copies_volume_images_and_states_go(self):
        calls, _ = self._cleanup()
        removed = [a[-1] for a in calls if a[:2] == ["docker", "rmi"]]
        self.assertEqual(sorted(removed), ["agent-guard-dynamic-analysis:000000000000",
                                           "agent-guard-sandbox/dynamic-analysis:0123456789ab",
                                           "agent-guard-sandbox/static-analysis:000000000000"])
        volume = [a for a in calls if a[:2] == ["docker", "run"]]
        self.assertEqual(len(volume), 1)
        argv = volume[0]
        self.assertIn(f"{dyn.CACHE_VOLUME}:/var/lib/containers", argv)
        self.assertIn(self.TAG, argv)
        script = argv[-1]
        for image_id in self.IDS.values():
            self.assertIn(image_id, script)
        self.assertIn("podman rmi", script)
        self.assertNotIn("prune", script)  # would also take a kept image without a tag
        self.assertEqual(sorted(p.name for p in self.state.iterdir()),
                         ["0123456789ab.json", "keep.txt"])

    def test_the_volume_script_keeps_exactly_the_current_ids(self):
        calls, _ = self._cleanup()
        script = next(a for a in calls if a[:2] == ["docker", "run"])[-1]
        drop = "d" * 64
        with tempfile.TemporaryDirectory() as d:
            fake_bin = Path(d)
            log = fake_bin / "log"
            (fake_bin / "podman").write_text(
                "#!/bin/sh\n"
                f'echo "$*" >> "{log.as_posix()}"\n'
                'case "$1 $2" in "images -a") '
                f'printf "sha256:%s\\nsha256:%s\\nsha256:%s\\nsha256:%s\\n" '
                f'{self.IDS["dynamic-analysis"]} {drop} {self.IDS["static-analysis"]} {drop} '
                ';; esac\n', encoding="utf-8")
            (fake_bin / "podman").chmod(0o755)
            sh = shutil.which("sh")
            if sh is None:
                self.skipTest("needs sh")
            # A function, not PATH: a Windows path ("C:/...") would split PATH at its colon.
            fake = (fake_bin / "podman").as_posix()
            proc = subprocess.run([sh, "-c", f'podman() {{ sh "{fake}" "$@"; }}; {script}'],
                                  capture_output=True, text=True, timeout=60)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            lines = log.read_text(encoding="utf-8").splitlines()
        rmis = [line for line in lines if line.startswith("rmi")]
        self.assertEqual(rmis, [f"rmi -f {drop}"])
        for image_id in self.IDS.values():
            self.assertFalse([line for line in rmis if image_id in line], image_id)
        self.assertFalse([line for line in lines if "prune" in line], lines)

    def test_the_volume_script_stops_when_mktemp_fails(self):
        # Without a marker folder the script must not write markers below the root.
        # The stub prints a writable folder and still exits 1: only the exit
        # code may decide (as root in the image the root folder is writable,
        # so a missing folder alone would not stop the loop).
        calls, _ = self._cleanup()
        script = next(a for a in calls if a[:2] == ["docker", "run"])[-1]
        with tempfile.TemporaryDirectory() as d:
            log = Path(d) / "log"
            marks = Path(d) / "marks"
            marks.mkdir()
            sh = shutil.which("sh")
            if sh is None:
                self.skipTest("needs sh")
            stubs = (f'podman() {{ echo "$*" >> "{log.as_posix()}"; echo sha256:{"d" * 64}; }}; '
                     f'mktemp() {{ echo "mktemp $*" >> "{log.as_posix()}"; '
                     f'echo "{marks.as_posix()}"; return 1; }}; ')
            proc = subprocess.run([sh, "-c", stubs + script],
                                  capture_output=True, text=True, timeout=60)
            lines = log.read_text(encoding="utf-8").splitlines()
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn("mktemp -d", lines)
        self.assertFalse([line for line in lines if line.startswith("rmi")], lines)

    def test_inner_copies_stay_when_asked_for_the_release_scan(self):
        with patch.dict(os.environ, {"AGENT_GUARD_KEEP_INNER_IMAGES": "1"}):
            calls, _ = self._cleanup()
        removed = [a[-1] for a in calls if a[:2] == ["docker", "rmi"]]
        self.assertNotIn("agent-guard-sandbox/dynamic-analysis:0123456789ab", removed)
        self.assertIn("agent-guard-sandbox/static-analysis:000000000000", removed)

    def test_a_failed_removal_is_reported_and_never_raises(self):
        calls, out = self._cleanup(fail=("agent-guard-dynamic-analysis:000000000000",))
        self.assertIn("agent-guard-dynamic-analysis:000000000000", out)
        self.assertIn("could not remove", out)
        self.assertTrue([a for a in calls if a[:2] == ["docker", "run"]])


class LoadInnerTests(unittest.TestCase):
    def test_much_stderr_from_docker_save_does_not_block_the_load(self):
        # docker save writes 1 MB to stderr before its stream; the load must
        # still finish (stderr drained while the stream flows).
        save = [sys.executable, "-c",
                "import sys; sys.stderr.write('e' * 1048576); sys.stderr.flush(); "
                "sys.stdout.write('tar'); sys.stdout.flush()"]
        load = [sys.executable, "-c",
                "import sys; sys.stdin.read(); print('Loaded'); print('" + "f" * 64 + "')"]
        real = subprocess.Popen

        def popen(argv, **kw):
            return real(save if argv[:2] == ["docker", "save"] else load, **kw)

        with patch.object(dyn.subprocess, "Popen", side_effect=popen), \
             patch.object(dyn, "TIMEOUT", 30):
            self.assertEqual(dyn._load_inner("x:1", "y:1"), "f" * 64)


class AnalysisImageTagTests(unittest.TestCase):
    """The build files in scripts/dynamic_image/ and their pins (real files)."""

    FILES = ("Dockerfile", "sandbox-dynamic.Dockerfile", "sandbox-static.Dockerfile")

    def test_every_build_arg_comes_from_the_pins_and_no_file_pins_itself(self):
        declared = set()
        args = dyn.build_args()
        for name in self.FILES:
            text = (dyn.IMAGE_DIR / name).read_text(encoding="utf-8")
            self.assertNotIn("@sha256:", text, name)
            # Dockerfile instructions are case-insensitive; every ARG line must
            # be a bare name (no default) that build_args supplies.
            lines = re.findall(r"^\s*ARG\s+(.*?)\s*$", text, re.M | re.I)
            for line in lines:
                self.assertRegex(line, r"^[A-Z0-9_]+$", f"{name}: ARG {line}")
                self.assertIn(line, args, f"{name}: ARG {line} has no pin")
            declared |= set(lines)
        self.assertEqual(declared, set(args))
        for key, value in args.items():
            self.assertTrue(value, f"pin for {key} is empty")
        self.assertEqual(args["DEBIAN_IMAGE"], _pins.ANALYSIS_DEBIAN_IMAGE)
        self.assertEqual(args["GVISOR_VERSION"], _pins.DYNAMIC_GVISOR_VERSION)
        key = (dyn.IMAGE_DIR / "gvisor.key").read_bytes()
        self.assertEqual(hashlib.sha256(key).hexdigest(), args["GVISOR_KEY_SHA256"])

    def _text(self, name):
        return (dyn.IMAGE_DIR / name).read_text(encoding="utf-8")

    @staticmethod
    def _runs(text):
        """Every RUN instruction with its continuation lines joined."""
        joined = re.sub(r"\\\s*\n", " ", text)
        return [m.group(1) for m in re.finditer(r"^\s*RUN\s+(.*)$", joined, re.M | re.I)]

    def test_go_modules_are_checked_in_and_built_read_only(self):
        for name in ("go.mod", "go.sum"):
            self.assertTrue((dyn.IMAGE_DIR / name).is_file(), name)
        self.assertIn("github.com/ossf/package-analysis", self._text("go.mod").splitlines()[0])
        for name in ("Dockerfile", "sandbox-static.Dockerfile"):
            text = self._text(name)
            self.assertNotRegex(text, r"\bgo (get|mod tidy)\b", name)
            self.assertNotIn("gomod", text, name)
            self.assertIn("COPY --from=imagefiles go.mod go.sum ./", text, name)
            builds = [r for r in self._runs(text) if "go build" in r]
            self.assertTrue(builds, name)
            for run in builds:
                for cmd in re.findall(r"go build[^&;]*", run):
                    self.assertIn("-mod=readonly", cmd, f"{name}: {cmd}")

    def test_no_download_in_the_build_goes_unchecked(self):
        dynamic = self._text("sandbox-dynamic.Dockerfile")
        for gone in ("trusted.gpg.d", "dpkg -i", "nodesource", "packages.microsoft.com",
                     "pkgs.k8s.io", "powershell", "kubectl", "composer", "php", "ruby",
                     "erb", "bun", "golang", "GOLANG_IMAGE"):
            self.assertNotRegex(dynamic, rf"(?i)\b{re.escape(gone)}\b", gone)
        for name in self.FILES:
            for run in self._runs(self._text(name)):
                # Downloads are checked against a pinned sha256 in the same RUN.
                if re.search(r"\b(curl|wget)\b", run):
                    self.assertIn("sha256sum -c", run, f"{name}: {run[:120]}")

    def test_node_comes_from_the_pinned_glibc_image(self):
        image = _pins.ANALYSIS_NODE_IMAGE
        self.assertRegex(image, r"^node:\d+\.\d+\.\d+-bookworm-slim@sha256:[0-9a-f]{64}$")
        self.assertTrue(image.startswith(f"node:{_pins.ANALYSIS_NODE_VERSION}-"), image)
        self.assertEqual(dyn.build_args()["NODE_IMAGE"], image)
        dynamic = self._text("sandbox-dynamic.Dockerfile")
        self.assertRegex(dynamic, r"(?m)^FROM \$\{NODE_IMAGE\} AS node$")
        self.assertIn("COPY --from=node /usr/local/bin/node /usr/local/bin/node", dynamic)

    def test_install_scripts_are_allowed_only_in_the_final_stage(self):
        dynamic = self._text("sandbox-dynamic.Dockerfile")
        final = dynamic.rindex("FROM scratch")
        self.assertNotRegex(dynamic, r"npm config set|\.npmrc")
        for m in re.finditer(r"(?i)dangerously.allow.all.scripts", dynamic):
            self.assertGreater(m.start(), final, "allowed before the final stage")
        allow = "ENV NPM_CONFIG_DANGEROUSLY_ALLOW_ALL_SCRIPTS=true"
        self.assertEqual(dynamic.count(allow), 1)
        self.assertGreater(dynamic.index(allow), final)
        for name in ("sandbox-dynamic.Dockerfile", "sandbox-static.Dockerfile"):
            for run in self._runs(self._text(name)):
                for cmd in re.findall(r"npm (?:install|ci)\b[^&;]*", run):
                    self.assertIn("--ignore-scripts", cmd, f"{name}: {cmd}")

    def test_package_caches_do_not_stay_in_the_layers(self):
        for name in self.FILES:
            for run in self._runs(self._text(name)):
                if "apt-get install" in run:
                    self.assertIn("rm -rf /var/lib/apt/lists/*", run, f"{name}: {run[:120]}")
                if re.search(r"\bpip install\b", run):
                    self.assertIn("--no-cache-dir", run, f"{name}: {run[:120]}")
        self.assertFalse([r for r in self._runs(self._text("sandbox-static.Dockerfile"))
                          if "python" in r])
        dynamic = self._text("sandbox-dynamic.Dockerfile")
        self.assertEqual(sum("apt-get update" in r for r in self._runs(dynamic)), 1)
        self.assertIn("npm cache clean --force", dynamic)

    def test_the_build_checks_the_base_versions_it_was_pinned_with(self):
        args = dyn.build_args()
        expected = {"DEBIAN_VERSION": ("Dockerfile", "/etc/debian_version"),
                    "UBUNTU_VERSION": ("sandbox-dynamic.Dockerfile", "/etc/os-release"),
                    "ALPINE_VERSION": ("sandbox-static.Dockerfile", "/etc/alpine-release")}
        for arg, (name, source) in expected.items():
            self.assertRegex(args[arg], r"^\d+\.\d+(\.\d+)?$", arg)
            text = self._text(name)
            self.assertTrue([r for r in self._runs(text) if source in r and f"${{{arg}}}" in r],
                            f"{name} does not check {arg} against {source}")
        self.assertTrue(_pins.ANALYSIS_GOLANG_IMAGE.startswith(
            f"golang:{_pins.ANALYSIS_GOLANG_VERSION}-"))
        self.assertTrue(_pins.ANALYSIS_DEBIAN_VERSION.startswith(
            _pins.ANALYSIS_DEBIAN_IMAGE.split(":")[1].split("@")[0] + "."))

    def test_the_images_are_built_without_a_go_module_export(self):
        calls = []

        def fake(argv, what, timeout=0):
            calls.append(argv)
            return subprocess.CompletedProcess(argv, 0, "", "")

        with tempfile.TemporaryDirectory() as d, \
                patch.object(dyn, "fetch_rel38", return_value=Path(d)), \
                patch.object(dyn, "_docker", side_effect=fake), redirect_stdout(io.StringIO()):
            dyn._build_images("agent-guard-dynamic-analysis:x",
                              {"dynamic-analysis": "a:x", "static-analysis": "b:x"})
        self.assertEqual(len(calls), 3)
        for argv in calls:
            self.assertNotIn("--target", argv)
            self.assertNotIn("-o", argv)
            self.assertIn(f"imagefiles={dyn.IMAGE_DIR}", argv)
            self.assertFalse([a for a in argv if "gomod" in a], argv)

    def test_tag_changes_with_any_build_file(self):
        with tempfile.TemporaryDirectory() as d:
            copy = Path(d) / "dynamic_image"
            shutil.copytree(dyn.IMAGE_DIR, copy)
            before = dyn.analysis_image(copy)
            self.assertEqual(before, dyn.analysis_image(copy))
            self.assertEqual(before, dyn.analysis_image())
            self.assertTrue(before.startswith(f"{dyn.DOCKER_IMAGE}:"), before)
            files = sorted(p for p in copy.rglob("*") if p.is_file())
            self.assertTrue({"LICENSE.package-analysis", ".gitattributes", "gvisor.key"}
                            <= {p.name for p in files})
            for path in files:
                original = path.read_bytes()
                path.write_bytes(original + b"\n")
                self.assertNotEqual(dyn.analysis_image(copy), before, path.name)
                path.write_bytes(original)
            (copy / "sub").mkdir()
            (copy / "sub" / "new-file").write_text("x")
            self.assertNotEqual(dyn.analysis_image(copy), before, "new file in a subdirectory")

    def test_tag_changes_with_the_source_and_every_pin(self):
        before = dyn.analysis_image()
        pins = [n for n in vars(_pins) if n.startswith("ANALYSIS_")] + ["DYNAMIC_GVISOR_VERSION"]
        self.assertGreaterEqual(len(pins), 12)
        for pin in pins:
            with patch.object(_pins, pin, "changed"):
                self.assertNotEqual(dyn.analysis_image(), before, pin)
        self.assertEqual(dyn.analysis_image(), before)


if __name__ == "__main__":
    unittest.main()

"""The dynamic analysis image really upgrades gVisor runsc and parses real strace.

Builds the real local overlay image on top of the digest-pinned OpenSSF analysis
image, checks `runsc --version`, and runs real npm and PyPI packages through
Docker without any mocks or fakes. Gated by AGENT_GUARD_INTEGRATION=1
(scripts/run_all_tests.py opens the gate).
"""
from datetime import datetime, timedelta, timezone
import hashlib
import importlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
import urllib.request
import uuid
from contextlib import redirect_stdout

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
os.environ.setdefault("AGENT_GUARD_NO_USER_CONFIG", "1")

dyn = importlib.import_module("_dynamic")
_pins = importlib.import_module("_pins")
_url_resolver = importlib.import_module("_url_resolver")


@unittest.skipUnless(os.environ.get("AGENT_GUARD_INTEGRATION") == "1",
                     "set AGENT_GUARD_INTEGRATION=1 to build and test the dynamic analysis image (Docker)")
class DynamicImageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if shutil.which("docker") is None:
            raise AssertionError("AGENT_GUARD_INTEGRATION=1 needs Docker on PATH")
        cls.tag = dyn.build_analysis_image()

    def _run_real_package(self, ecosystem: str, name: str, version: str):
        container = "agent-guard-dynamic-test-" + uuid.uuid4().hex
        with tempfile.TemporaryDirectory(prefix="agent-guard-dyn-test-") as tmp:
            out = Path(tmp)
            for sub in ("results", "static", "writes", "analyzed", "strace"):
                (out / sub).mkdir()
            argv = dyn.docker_argv(ecosystem, name, version, out, container, image=self.tag)
            try:
                proc = subprocess.run(argv, capture_output=True, text=True,
                                      encoding="utf-8", errors="replace", timeout=600)
            except subprocess.TimeoutExpired:
                dyn._remove(container)
                raise
            combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
            self.assertEqual(proc.returncode, 0, combined[-1500:])
            parse_warns = [ln for ln in combined.splitlines() if "Failed to parse" in ln]
            self.assertEqual(parse_warns, [], f"strace parse warnings: {parse_warns[:5]}")
            files = sorted((out / "results").glob("*.json"))
            self.assertTrue(files, "dynamic analysis wrote no result JSON")
            result = json.loads(files[0].read_text(encoding="utf-8"))
        return result

    def test_runsc_is_the_pinned_release(self):
        proc = subprocess.run(["docker", "run", "--rm", self.tag, "runsc", "--version"],
                              capture_output=True, text=True,
                              encoding="utf-8", errors="replace", timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn(f"runsc version release-{_pins.DYNAMIC_GVISOR_VERSION}", proc.stdout)
        self.assertNotIn("20260216", proc.stdout)

    def test_npm_clean_package_is_safe_and_parses_strace(self):
        result = self._run_real_package("npm", "is-number", "7.0.0")
        analysis = result.get("Analysis") or {}
        install = analysis.get("install") or {}
        self.assertEqual(install.get("Status"), "completed")
        self.assertEqual((analysis.get("import") or {}).get("Status"), "completed")
        self.assertTrue(install.get("Files"), "install recorded no file events")
        self.assertTrue(install.get("DNS"), "install recorded no DNS events")
        self.assertTrue(install.get("Sockets"), "install recorded no socket events")
        self.assertTrue(install.get("Commands"), "install recorded no command events")
        hosts = {q.get("Hostname", "").rstrip(".").lower()
                 for b in install.get("DNS") or [] for q in b.get("Queries") or []}
        self.assertIn("registry.npmjs.org", hosts)
        report = dyn.analyse(result, "npm", expect_name="is-number")
        self.assertTrue(report.complete, report.problem)
        self.assertEqual(report.findings, [])
        with redirect_stdout(io.StringIO()):
            self.assertEqual(dyn.verdict(report), 0)

    def test_pypi_clean_package_is_safe_and_parses_strace(self):
        result = self._run_real_package("pypi", "six", "1.17.0")
        analysis = result.get("Analysis") or {}
        install = analysis.get("install") or {}
        self.assertEqual(install.get("Status"), "completed")
        self.assertEqual((analysis.get("import") or {}).get("Status"), "completed")
        self.assertTrue(install.get("Files"), "install recorded no file events")
        self.assertTrue(install.get("DNS"), "install recorded no DNS events")
        self.assertTrue(install.get("Sockets"), "install recorded no socket events")
        self.assertTrue(install.get("Commands"), "install recorded no command events")
        hosts = {q.get("Hostname", "").rstrip(".").lower()
                 for b in install.get("DNS") or [] for q in b.get("Queries") or []}
        self.assertTrue(hosts & {"pypi.org", "files.pythonhosted.org"}, hosts)
        report = dyn.analyse(result, "pypi", expect_name="six")
        self.assertTrue(report.complete, report.problem)
        self.assertEqual(report.findings, [])
        with redirect_stdout(io.StringIO()):
            self.assertEqual(dyn.verdict(report), 0)

    def test_prep_script_stops_when_runsc_is_below_the_floor(self):
        def prep(floor):
            return subprocess.run(
                ["docker", "run", "--rm", self.tag, "sh", "-c",
                 dyn.sandbox_prep_script({}, runsc_floor=floor), "sh", "echo", "reached"],
                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120)
        ok = prep(_pins.VERSION_FLOORS["gvisor-runsc"][0])
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertEqual(ok.stdout.strip(), "reached")
        low = prep("20991231.0")
        self.assertNotEqual(low.returncode, 0)
        self.assertNotIn("reached", low.stdout)
        self.assertIn("runsc", low.stderr)
        self.assertIn("20261116.0", low.stderr)

    def _prep(self, images):
        script = dyn.sandbox_prep_script(images)
        return subprocess.run(
            ["docker", "run", "--rm", "--privileged", "-v", f"{dyn.CACHE_VOLUME}:/var/lib/containers",
             self.tag, "sh", "-c", script, "sh", "podman", "images", "--digests",
             "--format", "{{.Repository}}:{{.Tag}} {{.Digest}}"],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=900)

    def test_prep_script_tags_inner_images_from_pinned_digests(self):
        proc = self._prep(_pins.DYNAMIC_SANDBOX_IMAGES)
        self.assertEqual(proc.returncode, 0, proc.stderr[-1500:])
        listed = set(proc.stdout.splitlines())
        for image, digest in _pins.DYNAMIC_SANDBOX_IMAGES.items():
            self.assertIn(f"{dyn.SANDBOX_REGISTRY}/{image}:{dyn.SANDBOX_TAG} {digest}", listed)

    def test_prep_script_fails_on_unknown_digest(self):
        bogus = dict(_pins.DYNAMIC_SANDBOX_IMAGES, **{"static-analysis": "sha256:" + "0" * 64})
        proc = self._prep(bogus)
        self.assertNotEqual(proc.returncode, 0, proc.stdout[-1500:])
        self.assertNotIn("REPOSITORY", proc.stdout)

    def test_gvisor_pin_is_a_real_release_at_least_seven_days_old(self):
        tag = f"release-{_pins.DYNAMIC_GVISOR_VERSION}"
        req = _url_resolver.attach_github_auth(urllib.request.Request(
            f"https://api.github.com/repos/google/gvisor/releases/tags/{tag}",
            headers={"Accept": "application/vnd.github+json",
                     "User-Agent": "agent-guard-tests"},
        ))
        with urllib.request.urlopen(req, timeout=30) as r:
            rel = json.load(r)
        self.assertEqual(rel["tag_name"], tag)
        self.assertFalse(rel.get("draft"))
        self.assertFalse(rel.get("prerelease"))
        published = datetime.strptime(rel["published_at"], "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=timezone.utc)
        self.assertLessEqual(published, datetime.now(timezone.utc) - timedelta(days=7))


@unittest.skipUnless(os.environ.get("AGENT_GUARD_INTEGRATION") == "1",
                     "set AGENT_GUARD_INTEGRATION=1 to build the Debian 13 analysis image (Docker)")
class AnalysisImageBuildTests(unittest.TestCase):
    """build_analysis_image builds the outer and both inner images from the
    pinned sources and loads the inner ones into the cache volume (#30)."""

    @classmethod
    def setUpClass(cls):
        if shutil.which("docker") is None:
            raise AssertionError("AGENT_GUARD_INTEGRATION=1 needs Docker on PATH")
        cls.tag = dyn.build_analysis_image()

    def _outer(self, *cmd, volume=False):
        argv = ["docker", "run", "--rm", "--privileged"]
        if volume:
            argv += ["-v", f"{dyn.CACHE_VOLUME}:/var/lib/containers"]
        proc = subprocess.run(argv + [self.tag, *cmd], capture_output=True, text=True,
                              encoding="utf-8", errors="replace", timeout=300)
        self.assertEqual(proc.returncode, 0, proc.stderr[-1500:])
        return proc.stdout

    def test_outer_image_has_the_debian_13_podman_stack(self):
        self.assertIn("podman version 5.4.2", self._outer("podman", "--version"))
        self.assertIn(f"runsc version release-{_pins.DYNAMIC_GVISOR_VERSION}",
                      self._outer("runsc", "--version"))
        info = self._outer("podman", "info", "--format",
                           "{{.Host.NetworkBackend}} {{.Host.OCIRuntime.Name}}")
        self.assertEqual(info.split(), ["netavark", "crun"])

    def test_inner_images_are_in_the_volume_with_the_recorded_ids(self):
        self.assertEqual(dyn.CACHE_VOLUME, "agent-guard-analysis-cache")
        state = json.loads(dyn.state_path(self.tag).read_text(encoding="utf-8"))
        self.assertEqual(sorted(state), sorted(dyn.SANDBOX_BUILDS))
        listed = set(self._outer("podman", "images", "--no-trunc", "--format", "{{.ID}}",
                                 volume=True).split())
        for name, image_id in state.items():
            self.assertIn(f"sha256:{image_id}", listed, name)

    def test_a_recorded_id_missing_from_the_volume_is_loaded_again(self):
        path = dyn.state_path(self.tag)
        real = json.loads(path.read_text(encoding="utf-8"))
        path.write_text(json.dumps(dict(real, **{"static-analysis": "0" * 64})),
                        encoding="utf-8")
        self.assertEqual(dyn.build_analysis_image(), self.tag)
        self.assertEqual(json.loads(path.read_text(encoding="utf-8")), real)

    def _plant_leftovers(self):
        """Leftovers of an older version, all with an image ID of their own: a
        Docker image under our outer and inner names, the same image in the
        volume and an old state file. Returns (podman ID, Docker refs, state)."""
        old = "000000000000"
        refs = [f"{dyn.DOCKER_IMAGE}:{old}", f"agent-guard-sandbox/static-analysis:{old}"]
        dockerfile = f"FROM {self.tag}\nLABEL agent-guard-test=leftover-{uuid.uuid4().hex}\n"
        subprocess.run(["docker", "build", "-q", "-t", refs[0], "-t", refs[1], "-"],
                       input=dockerfile, text=True, capture_output=True, check=True, timeout=300)
        for ref in refs:
            self.addCleanup(subprocess.run, ["docker", "rmi", "-f", ref], capture_output=True,
                            timeout=120)
        extra = dyn._load_inner(refs[1], self.tag)
        self.addCleanup(subprocess.run, ["docker", "run", "--rm", "--privileged", "-v",
                                         f"{dyn.CACHE_VOLUME}:/var/lib/containers", self.tag,
                                         "podman", "rmi", "-f", extra],
                        capture_output=True, timeout=300)
        old_state = dyn.state_path(self.tag).with_name(f"{old}.json")
        old_state.write_text(dyn.state_path(self.tag).read_text(encoding="utf-8"),
                             encoding="utf-8")
        self.addCleanup(old_state.unlink, missing_ok=True)
        return extra, refs, old_state

    def _assert_only_the_current_version(self, real, extra, old_state):
        docker = subprocess.run(["docker", "images", "--format", "{{.Repository}}:{{.Tag}}"],
                                capture_output=True, text=True, check=True,
                                timeout=60).stdout.split()
        self.assertEqual([r for r in docker if r.startswith(f"{dyn.DOCKER_IMAGE}:")], [self.tag])
        self.assertEqual([r for r in docker if r.startswith("agent-guard-sandbox/")], [])
        listed = self._outer("podman", "images", "-a", "--no-trunc", "--format",
                             "{{.ID}} {{.Repository}}:{{.Tag}}", volume=True).splitlines()
        ids = {line.split()[0].removeprefix("sha256:") for line in listed}
        self.assertEqual(ids, set(real.values()))
        self.assertNotIn(extra, ids)
        self.assertFalse([line for line in listed if "000000000000" in line], listed)
        self.assertFalse(old_state.exists())
        self.assertEqual(json.loads(dyn.state_path(self.tag).read_text(encoding="utf-8")), real)

    def test_a_new_load_removes_older_images_and_state(self):
        path = dyn.state_path(self.tag)
        real = json.loads(path.read_text(encoding="utf-8"))
        extra, _, old_state = self._plant_leftovers()
        self.assertNotIn(extra, real.values())
        path.unlink()

        self.assertEqual(dyn.build_analysis_image(), self.tag)
        self._assert_only_the_current_version(real, extra, old_state)

    def test_a_cache_hit_still_removes_leftovers_of_an_interrupted_run(self):
        # State and volume are current (cache hit); an earlier run stopped
        # after writing the state but before its cleanup.
        real = json.loads(dyn.state_path(self.tag).read_text(encoding="utf-8"))
        extra, _, old_state = self._plant_leftovers()
        self.assertNotIn(extra, real.values())
        leftover_inner = f"agent-guard-sandbox/dynamic-analysis:{self.tag.rsplit(':', 1)[1]}"
        subprocess.run(["docker", "tag", self.tag, leftover_inner], check=True, timeout=60)
        self.addCleanup(subprocess.run, ["docker", "rmi", leftover_inner], capture_output=True,
                        timeout=120)

        self.assertEqual(dyn.build_analysis_image(), self.tag)
        self._assert_only_the_current_version(real, extra, old_state)


@unittest.skipUnless(os.environ.get("AGENT_GUARD_INTEGRATION") == "1",
                     "set AGENT_GUARD_INTEGRATION=1 to download the package-analysis source")
class SourceArchiveContractTests(unittest.TestCase):
    """Contract test for the faked download in tests/test_dynamic.py
    (SourceArchiveTests): GitHub's real commit ZIP matches the pinned sha256."""

    def test_real_archive_matches_the_pin_and_holds_the_build_sources(self):
        url = (f"https://github.com/{_pins.ANALYSIS_SOURCE_REPO}/archive/"
               f"{_pins.ANALYSIS_SOURCE_COMMIT}.zip")
        data = _url_resolver.http_bytes(url)
        self.assertEqual(hashlib.sha256(data).hexdigest(), _pins.ANALYSIS_SOURCE_ZIP_SHA256)
        with tempfile.TemporaryDirectory(prefix="agent-guard-rel38-") as d:
            root = dyn.fetch_rel38(Path(d))
            self.assertEqual(root.name, f"package-analysis-{_pins.ANALYSIS_SOURCE_COMMIT}")
            for rel in ("go.mod", "go.sum", "cmd/analyze/Dockerfile", "tools/gvisor/runsc_compat.sh",
                        "tools/network/iptables.rules", "sandboxes/dynamicanalysis/bowerrc",
                        "sandboxes/staticanalysis/staticanalyze.go"):
                self.assertTrue((root / rel).is_file(), rel)


if __name__ == "__main__":
    unittest.main()

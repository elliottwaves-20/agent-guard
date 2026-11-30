"""The dynamic analysis image, its sandbox network and real analyses.

Builds the real Debian 13 analysis image and its inner sandbox images from the
pinned package-analysis source, checks runsc, the prep script and the network
blocks, and runs real npm and PyPI packages through Docker without any mocks
or fakes. Gated by AGENT_GUARD_INTEGRATION=1 (scripts/run_all_tests.py opens
the gate).
"""
from datetime import datetime, timedelta, timezone
import hashlib
import importlib
import io
import json
import os
from pathlib import Path
import re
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
        cls.ids = json.loads(dyn.state_path(cls.tag).read_text(encoding="utf-8"))

    def _run_real_package(self, ecosystem: str, name: str, version: str):
        container = "agent-guard-dynamic-test-" + uuid.uuid4().hex
        with tempfile.TemporaryDirectory(prefix="agent-guard-dyn-test-") as tmp:
            out = Path(tmp)
            for sub in ("results", "static", "writes", "analyzed", "strace"):
                (out / sub).mkdir()
            argv = dyn.docker_argv(ecosystem, name, version, out, container, image=self.tag,
                                   ids=self.ids)
            try:
                proc = subprocess.run(argv, capture_output=True, text=True,
                                      encoding="utf-8", errors="replace", timeout=900)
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

    def _outer(self, script, *args, timeout=600):
        """`script` in the outer image as run() starts it (privileged, volume)."""
        return subprocess.run(
            ["docker", "run", "--cgroupns=host", "--privileged", "--rm",
             "-v", f"{dyn.CACHE_VOLUME}:/var/lib/containers", self.tag, "sh", "-c", script,
             "sh", *args],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)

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

    def _run(self, ecosystem, spec):
        out = io.StringIO()
        with redirect_stdout(out):
            code = dyn.run(ecosystem, spec)
        return code, out.getvalue()

    def test_run_judges_clean_packages_safe(self):
        for ecosystem, spec in (("npm", "is-number@7.0.0"), ("pypi", "six==1.17.0")):
            with self.subTest(spec=spec):
                code, out = self._run(ecosystem, spec)
                self.assertEqual(code, 0, out[-3000:])
                self.assertIn("[OK] dynamic analysis", out)

    def test_run_blocks_a_package_that_downloads_from_github_while_installing(self):
        # sharp 0.32.6 fetches libvips from GitHub in its install script. A
        # GitHub timeout there can end the install phase early: no verdict
        # (exit 2), and only that is tried once more. SAFE is never retried.
        code, out = self._run("npm", "sharp@0.32.6")
        if code == 2:
            print(f"\nsharp: first run gave no verdict, one more run:\n{out[-1500:]}")
            code, out = self._run("npm", "sharp@0.32.6")
        self.assertEqual(code, 1, out[-3000:])
        self.assertIn("github.com", out)

    def test_runsc_floor_stops_before_the_command(self):
        def prep(floor):
            return subprocess.run(
                ["docker", "run", "--rm", self.tag, "sh", "-c",
                 "set -eu\n" + dyn.runsc_check(floor) + 'exec "$@"\n', "sh", "echo", "reached"],
                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120)
        ok = prep(_pins.VERSION_FLOORS["gvisor-runsc"][0])
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertEqual(ok.stdout.strip(), "reached")
        low = prep("20991231.0")
        self.assertEqual(low.returncode, 3, low.stderr)
        self.assertNotIn("reached", low.stdout)
        self.assertIn(_pins.DYNAMIC_GVISOR_VERSION, low.stderr)

    def test_prep_script_tags_the_recorded_ids(self):
        proc = self._outer(dyn.sandbox_prep_script(self.ids), "podman", "images", "--no-trunc",
                           "--format", "{{.ID}} {{.Repository}}:{{.Tag}}")
        self.assertEqual(proc.returncode, 0, proc.stderr[-1500:])
        listed = set(proc.stdout.splitlines())
        for name, image_id in self.ids.items():
            self.assertIn(f"sha256:{image_id} {dyn.SANDBOX_REGISTRY}/{name}:{dyn.SANDBOX_TAG}",
                          listed)

    def test_prep_script_stops_on_an_unknown_id(self):
        bogus = dict(self.ids, **{"static-analysis": "0" * 64})
        proc = self._outer(dyn.sandbox_prep_script(bogus), "echo", "reached")
        self.assertNotEqual(proc.returncode, 0)
        self.assertNotIn("reached", proc.stdout)

    # (what, address, port, rule whose counter must rise or None, expected rc)
    # rc 124: dropped (timeout), rc 1: refused, never left the sandbox.
    PROBES = [
        ("host", dyn.SANDBOX_GATEWAY, 22, "host", 124),
        ("host-dns", dyn.SANDBOX_GATEWAY, 53, "host", 124),
        ("metadata", "169.254.169.254", 80, "link-local", 124),
        ("private-10", "10.0.0.1", 80, "private-10", 124),
        ("private-172", "172.17.0.1", 80, "private-172", 124),
        ("private-192", "192.168.65.254", 80, "private-192", 124),
        ("cgnat", "100.64.0.1", 80, "cgnat", 124),
        ("this-network", "0.0.0.1", 80, "this-network", 124),
        ("multicast", "224.0.0.1", 80, "multicast", 124),
        ("reserved", "240.0.0.1", 80, "reserved", 124),
        ("ipv6", "2001:4860:4860::8888", 53, "ipv6", 1),
        ("public", "8.8.8.8", 53, None, 0),
    ]
    # gVisor answers loopback itself (refused, rc 1); it never reaches the
    # bridge, and it must never connect (measured 2026-11-30).
    LOCAL_PROBES = [("loopback", "127.0.0.2", 80)]

    def test_the_sandbox_reaches_the_internet_but_no_blocked_network(self):
        ref = f"{dyn.SANDBOX_REGISTRY}/dynamic-analysis:{dyn.SANDBOX_TAG}"
        inner = []
        for what, ip, port, *_ in self.PROBES + self.LOCAL_PROBES:
            inner.append(f"timeout 8 bash -c 'exec 3<>/dev/tcp/{ip}/{port}' 2>/dev/null; "
                         f"echo \"PROBE {what} $?\"")
        counters = "nft list table inet agent_guard | sed -n 's/.*counter packets \\([0-9]*\\) .*comment \"\\([^\"]*\\)\".*/COUNT \\2 \\1/p'"
        probe = "\n".join([
            "set -eu",
            f"{counters} | sed 's/^/BEFORE /'",
            "cat > /tmp/probe.sh <<'PROBE'", *inner, "PROBE",
            "podman --cgroup-manager=cgroupfs --events-backend=file run --rm "
            "--runtime=/usr/local/bin/runsc_compat.sh --runtime-flag=root=/var/run/runsc "
            "--runtime-flag=net-raw --network=analysis-net --dns=8.8.8.8 "
            f"-v /tmp/probe.sh:/probe.sh:ro --entrypoint bash {ref} /probe.sh",
            f"{counters} | sed 's/^/AFTER /'",
        ])
        proc = self._outer(dyn.sandbox_prep_script(self.ids), "sh", "-c", probe)
        self.assertEqual(proc.returncode, 0, (proc.stdout + proc.stderr)[-3000:])
        rc = {}
        counts = {"BEFORE": {}, "AFTER": {}}
        for line in proc.stdout.splitlines():
            parts = line.split()
            if parts[:1] == ["PROBE"]:
                rc[parts[1]] = int(parts[2])
            elif parts[:1] in (["BEFORE"], ["AFTER"]) and parts[1:2] == ["COUNT"]:
                counts[parts[0]][parts[2]] = int(parts[3])
        print(f"\nprobe rc: {rc}\ncounters: {counts}")
        for what, _ip, _port, rule, expected in self.PROBES:
            with self.subTest(probe=what):
                self.assertEqual(rc.get(what), expected, proc.stdout[-3000:])
                if rule:
                    self.assertGreater(counts["AFTER"].get(rule, 0),
                                       counts["BEFORE"].get(rule, 0), rule)
        for what, _ip, _port in self.LOCAL_PROBES:
            with self.subTest(probe=what):
                self.assertIn(what, rc)
                self.assertNotEqual(rc[what], 0, what)
        self.assertEqual(counts["AFTER"].get("rest-drop", 0), 0)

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

    def _volume_ids(self):
        listed = self._outer("podman", "images", "-a", "--no-trunc", "--format", "{{.ID}}",
                             volume=True).split()
        return {i.removeprefix("sha256:") for i in listed}

    def _assert_rebuilt_state(self, *forbidden):
        """After a reload the build may be new (a cold BuildKit cache gives
        other IDs), so the state is not compared with the old one. It must
        name exactly SANDBOX_BUILDS with valid podman IDs, none of `forbidden`,
        and the volume must hold exactly these IDs. Returns the state."""
        state = json.loads(dyn.state_path(self.tag).read_text(encoding="utf-8"))
        self.assertEqual(sorted(state), sorted(dyn.SANDBOX_BUILDS))
        for name, image_id in state.items():
            self.assertRegex(image_id, re.compile(r"\A[0-9a-f]{64}\Z"), name)
            self.assertNotIn(image_id, forbidden, name)
        self.assertEqual(self._volume_ids(), set(state.values()))
        return state

    def test_a_recorded_id_missing_from_the_volume_is_loaded_again(self):
        path = dyn.state_path(self.tag)
        real = json.loads(path.read_text(encoding="utf-8"))
        path.write_text(json.dumps(dict(real, **{"static-analysis": "0" * 64})),
                        encoding="utf-8")
        self.assertEqual(dyn.build_analysis_image(), self.tag)
        self._assert_rebuilt_state("0" * 64)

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
        new = self._assert_rebuilt_state(extra)
        self._assert_only_the_current_version(new, extra, old_state)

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

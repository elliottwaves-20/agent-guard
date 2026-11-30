"""Stage 3: dynamic install analysis with OpenSSF package-analysis.

Static scanners read an install script; they cannot see what it does. This
stage installs and imports the package inside OpenSSF's analysis sandbox
(gVisor inside a privileged Docker container) and judges the recorded
behaviour: files read and written, DNS lookups, connections and processes.

package-analysis records, it does not judge. The rules below are ours and
were calibrated against clean packages on the pinned image:

  * reading credential stores (~/.ssh, ~/.aws, .npmrc, .netrc, wallets, ...)
    is a finding. The package manager itself reads a few of them during
    install (npm: .npmrc; pip: /etc/shadow, /etc/sudoers, .netrc); the records carry no
    process, so exactly those are excused in the install phase only,
  * writing outside the package areas (/app, package caches, /tmp) is a
    finding -- shell profiles, /etc, ~/.ssh, system binaries,
  * DNS lookups and connections outside the ecosystem's registry (plus
    --allow-host) are findings; the sandbox resolver on port 53 is not,
  * network tools (curl, wget, nc, ...) started by the package are findings,
  * the sandbox plants fake credentials in the environment; seeing one in a
    DNS name or a command line is exfiltration.

A failed phase, a missing phase or a result for another package gives no
verdict. The analysed package really reaches the network (the sandbox has
nothing worth stealing); what it contacts is what this stage reports.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import subprocess
import tempfile
import threading
import time
import uuid
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path

if os.name == "nt":
    import msvcrt
else:
    import fcntl

import _egress
import _exe
import _pins
import _url_resolver
from _skillspector import run_bounded

# The analysis image is built locally from the pinned package-analysis source
# (agent-guard#30, scripts/_pins.py). analyze expects its inner sandbox images
# under SANDBOX_REGISTRY with the tag SANDBOX_TAG; they are never pulled.
SANDBOX_TAG = _pins.DYNAMIC_SANDBOX_TAG
SANDBOX_REGISTRY = "gcr.io/ossf-malware-analysis"
GVISOR_VERSION = _pins.DYNAMIC_GVISOR_VERSION
DOCKER_IMAGE = "agent-guard-dynamic-analysis"
# Build files of the analysis image; their ARGs come from build_args(), and
# analysis_image() hashes them into the tag.
IMAGE_DIR = Path(__file__).resolve().parent / "dynamic_image"
# podman storage of the analysis image: build_analysis_image loads the inner
# sandbox images (SANDBOX_BUILDS) into it once. A new name since podman 5 must
# not open the podman 3.4 storage of the old agent-guard-dynamic-cache (#30).
CACHE_VOLUME = "agent-guard-analysis-cache"
SANDBOX_BUILDS = ("dynamic-analysis", "static-analysis")
# The image starts its sandbox with --dns=8.8.8.8 --dns=8.8.4.4 (hard-coded in
# /usr/local/bin/analyze), so every lookup goes there. Re-check on an image bump.
SANDBOX_RESOLVERS = frozenset({"8.8.8.8", "8.8.4.4"})
TIMEOUT = int(os.environ.get("AGENT_GUARD_DYNAMIC_TIMEOUT", "1200"))
# A second analysis waits this long for the volume lock of a running one
# (build, load and analysis share CACHE_VOLUME), then gives no verdict.
LOCK_TIMEOUT = TIMEOUT

ECOSYSTEMS = ("npm", "pypi")
REGISTRY_HOSTS = {
    "npm": ("registry.npmjs.org",),
    "pypi": ("pypi.org", "files.pythonhosted.org"),
}
# Read by the package manager itself during install (calibrated).
MANAGER_READS = {
    "npm": {"/app/.npmrc", "/root/.npmrc"},
    "pypi": {"/etc/shadow", "/etc/shadow-", "/etc/sudoers", "/etc/sudoers.d", "/root/.netrc"},
}
REQUIRED_PHASES = ("install", "import")
PHASE_ORDER = ("install", "import", "execute")
PHASE_KEYS = ("Files", "DNS", "Sockets", "Commands")  # lists every completed phase carries

SENSITIVE_READ = re.compile(
    r"/\.ssh/|id_rsa|id_ed25519|/\.aws/|/\.azure/|/\.config/gcloud/|/\.gnupg/"
    r"|/\.docker/config\.json$|/\.kube/|/\.config/gh/|/\.git-credentials$"
    r"|/\.netrc$|/\.npmrc$|/\.pypirc$|/\.env$|/\.env\.|_history$"
    r"|^/etc/shadow|^/etc/sudoers|/\.mozilla/|/\.config/(google-chrome|chromium)/"
    r"|/\.bitcoin/|/\.ethereum/|/\.config/solana/|/\.electrum/")
WRITE_OK = ("/app/", "/root/.npm/", "/root/.cache/", "/tmp/", "/dev/", "/proc/",
            "/execution.log", "pipe:", "socket:", "anon_inode:", "host:")
NET_TOOLS = ("curl", "wget", "nc", "ncat", "netcat", "socat", "telnet", "ftp", "tftp",
             "ssh", "scp", "sftp", "rsync", "dig", "nslookup", "host", "drill")
# \x60 is the backtick. Written as an escape because SkillSpector's shell parser
# reads a literal one as an unclosed command substitution and then inspects
# this file only partially.
_NET_TOOL_WORD = re.compile(r"(?:^|[\s;&|\x60(/])(" + "|".join(NET_TOOLS) + r")(?=\s|$)")
_SHELLS = ("sh", "bash", "dash", "zsh", "ash")
_PLANTED_KEY = re.compile(r"(KEY|SECRET|TOKEN|PASS)", re.IGNORECASE)


@dataclass
class Report:
    findings: list = field(default_factory=list)
    complete: bool = True
    problem: str = ""
    name: str = ""
    version: str = ""
    phases: list = field(default_factory=list)
    limits: list = field(default_factory=list)


def split_spec(ecosystem: str, spec: str) -> tuple:
    """`name@version` (npm, scoped names included) or `name==version` (PyPI)."""
    spec = spec.strip()
    if ecosystem == "pypi" and "==" in spec:
        name, version = spec.split("==", 1)
        return name.strip(), version.strip() or None
    at = spec.find("@", 1 if spec.startswith("@") else 0)
    if at > 0:
        return spec[:at], spec[at + 1:] or None
    return spec, None


def _normal(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _planted_values(phase: dict) -> set:
    values = set()
    for command in phase.get("Commands") or []:
        for entry in command.get("Environment") or []:
            key, sep, value = entry.partition("=")
            if sep and _PLANTED_KEY.search(key) and len(value) >= 8:
                values.add(value)
    return values


def analyse(result: dict, ecosystem: str, allow_hosts=(), expect_name: str | None = None) -> Report:
    """Judge an OpenSSF result. A shape this code did not expect (an entry that is
    no object, a changed schema) is an incomplete analysis, never a crash with a
    BLOCK-looking exit code."""
    try:
        return _analyse(result, ecosystem, allow_hosts, expect_name)
    except Exception as exc:
        report = Report()
        report.complete = False
        report.problem = f"the result could not be evaluated ({type(exc).__name__}: {exc})"
        return report


def _analyse(result: dict, ecosystem: str, allow_hosts, expect_name: str | None) -> Report:
    package = result.get("Package") or {}
    report = Report(name=package.get("Name", ""), version=package.get("Version", ""))
    analysis = result.get("Analysis") or {}
    if expect_name and _normal(report.name) != _normal(expect_name):
        report.complete = False
        report.problem = f"result is for package {report.name!r}, not {expect_name!r}"
        return report
    missing = [p for p in REQUIRED_PHASES if p not in analysis]
    # An MCP stdio server takes over stdout and closes it; OpenSSF's own execute
    # script then crashes on its next print. That phase is optional (see
    # REQUIRED_PHASES) and everything up to the crash is recorded and judged
    # below, so it is a stated limit, not a gap. install and import stay strict.
    if (analysis.get("execute") or {}).get("Status") == "error_analysis":
        report.limits.append("execute phase ended early (the analysis script failed, "
                             "for example because the package closed stdout); behaviour "
                             "recorded until then is judged")
    failed = [p for p, r in analysis.items() if (r or {}).get("Status") != "completed"
              and not (p == "execute" and (r or {}).get("Status") == "error_analysis")]
    if missing or failed:
        report.complete = False
        report.problem = "; ".join(filter(None, [
            f"phase(s) missing: {', '.join(missing)}" if missing else "",
            f"phase(s) did not complete: {', '.join(failed)}" if failed else ""]))

    # A completed phase must carry every record list (null is how the recorded output
    # spells "none"). A renamed or mistyped key would otherwise read as a clean phase.
    unreadable = [f"{name}: {key}" for name, result_phase in analysis.items()
                  if (result_phase or {}).get("Status") == "completed"
                  for key in PHASE_KEYS
                  if key not in result_phase
                  or not (result_phase[key] is None or isinstance(result_phase[key], list))]
    # The execute phase may end in error_analysis (see above). Whatever record lists it
    # still carries are read as "nothing found" below, so their types are checked too.
    crashed = analysis.get("execute") or {}
    if crashed.get("Status") == "error_analysis":
        unreadable += [f"execute: {key}" for key in PHASE_KEYS
                       if key in crashed
                       and not (crashed[key] is None or isinstance(crashed[key], list))]
    if unreadable:
        report.complete = False
        report.problem = "; ".join(filter(None, [
            report.problem,
            f"result keys missing or of the wrong type: {', '.join(unreadable)}"]))
        return report

    allow = _egress.parse_allow([*REGISTRY_HOSTS[ecosystem], *allow_hosts])
    allowed_names = {host for host, _port in allow}

    def finding(text):
        if text not in report.findings:
            report.findings.append(text)

    order = [p for p in PHASE_ORDER if p in analysis] + \
            [p for p in analysis if p not in PHASE_ORDER]
    report.phases = order
    for name in order:
        phase = analysis[name] or {}
        excused = MANAGER_READS[ecosystem] if name == "install" else set()
        for entry in phase.get("Files") or []:
            path = entry.get("Path") or ""
            if entry.get("Read") and SENSITIVE_READ.search(path) and path not in excused:
                finding(f"{name}: reads sensitive file {path}")
            if (entry.get("Write") or entry.get("Delete")) and not path.startswith(WRITE_OK):
                finding(f"{name}: writes {path}")

        lookups = [q.get("Hostname", "").rstrip(".").lower()
                   for block in phase.get("DNS") or [] for q in block.get("Queries") or []]
        for host in lookups:
            if host and host not in allowed_names:
                finding(f"{name}: DNS lookup of {host}")
        for sock in phase.get("Sockets") or []:
            port, address = sock.get("Port") or 0, sock.get("Address", "")
            # 0: resolved only, never connected; 53 on the sandbox's own or a private
            # address: the resolver. A configured public resolver is not exempt here:
            # OpenSSF sockets carry no protocol, so DNS over TCP cannot be told from
            # UDP (UDP lookups are judged from the DNS block above).
            if port == 0 or (port == 53 and (address in SANDBOX_RESOLVERS
                                             or _egress.private_address(address))):
                continue
            names = [h.rstrip(".").lower() for h in sock.get("Hostnames") or []]
            if (address, port) in allow or any((h, port) in allow for h in names):
                continue
            finding(f"{name}: connection to {address}:{port} "
                    f"({', '.join(names) if names else 'no DNS name'})")

        planted = _planted_values(phase)
        for command in phase.get("Commands") or []:
            argv = [str(a) for a in command.get("Command") or []]
            if not argv:
                continue
            line = " ".join(argv)
            tool = os.path.basename(argv[0])
            shell_body = " ".join(argv[2:]) if tool in _SHELLS and argv[1:2] == ["-c"] else ""
            if tool in NET_TOOLS or (shell_body and _NET_TOOL_WORD.search(shell_body)):
                finding(f"{name}: runs {line[:200]}")
            if any(value in line for value in planted):
                finding(f"{name}: planted credential passed to a command ({tool})")
        lowered = {value.lower() for value in planted}
        if any(value in host for host in lookups for value in lowered):
            finding(f"{name}: planted credential leaves in a DNS lookup")

    # Every real install reaches its registry. A completed install phase
    # without that connection means the recording saw nothing (capture on the
    # wrong interface, no network): judging it would read as SAFE.
    registry = _egress.parse_allow(REGISTRY_HOSTS[ecosystem])
    install = analysis.get("install") or {}
    reached = any((h.rstrip(".").lower(), sock.get("Port")) in registry
                  for sock in install.get("Sockets") or [] for h in sock.get("Hostnames") or [])
    if install.get("Status") == "completed" and not reached:
        report.complete = False
        report.problem = "; ".join(filter(None, [
            report.problem,
            "the install phase recorded no connection to the registry ("
            + ", ".join(f"{h}:{p}" for h, p in sorted(registry))
            + "), so the recording cannot be trusted"]))
    return report


def verdict(report: Report) -> int:
    print("\n" + "=" * 60)
    label = f"{report.name} {report.version}".strip() or "package"
    print(f"Dynamic install analysis (OpenSSF package-analysis): {label}")
    if report.phases:
        print(f"  phases: {', '.join(report.phases)}")
    for limit in report.limits:
        print(f"  LIMIT: {limit}")
    if report.findings:
        for item in report.findings:
            print(f"  - {item}")
    if not report.complete:
        print(f"[BLOCK] NO VERDICT -- dynamic analysis incomplete: {report.problem}. "
              "Do NOT install. Re-run the scan.")
        return 2
    if report.findings:
        print(f"[BLOCK] {len(report.findings)} suspicious action(s) while installing or "
              "importing the package. Do not install. If a destination is the package's "
              "own, documented service, review it and re-run with --allow-host HOST[:PORT].")
        return 1
    print("[OK] dynamic analysis: no suspicious file, network or process activity.")
    return 0


# -- running the analysis ---------------------------------------------------------

def build_args() -> dict:
    """The ARG values of the build files in IMAGE_DIR, all from _pins."""
    return {
        "DEBIAN_IMAGE": _pins.ANALYSIS_DEBIAN_IMAGE,
        "DEBIAN_VERSION": _pins.ANALYSIS_DEBIAN_VERSION,
        "GOLANG_IMAGE": _pins.ANALYSIS_GOLANG_IMAGE,
        "BUILDPACK_DEPS_IMAGE": _pins.ANALYSIS_BUILDPACK_DEPS_IMAGE,
        "UBUNTU_VERSION": _pins.ANALYSIS_UBUNTU_VERSION,
        "ALPINE_IMAGE": _pins.ANALYSIS_ALPINE_IMAGE,
        "ALPINE_VERSION": _pins.ANALYSIS_ALPINE_VERSION,
        "NODE_IMAGE": _pins.ANALYSIS_NODE_IMAGE,
        "NODE_VERSION": _pins.ANALYSIS_NODE_VERSION,
        "GVISOR_VERSION": _pins.DYNAMIC_GVISOR_VERSION,
        "GVISOR_KEY_SHA256": _pins.ANALYSIS_GVISOR_KEY_SHA256,
        "AWSCLI_VERSION": _pins.ANALYSIS_AWSCLI_VERSION,
        "AWSCLI_SHA256": _pins.ANALYSIS_AWSCLI_SHA256,
        "NPM_VERSION": _pins.ANALYSIS_NPM_VERSION,
    }


def fetch_rel38(dest: Path) -> Path:
    """Download the pinned package-analysis commit ZIP, check its sha256 and
    extract it under `dest`; returns the source root. Any failure raises
    RuntimeError (no image, so no verdict). Nothing is extracted on a mismatch."""
    url = (f"https://github.com/{_pins.ANALYSIS_SOURCE_REPO}/archive/"
           f"{_pins.ANALYSIS_SOURCE_COMMIT}.zip")
    try:
        data = _url_resolver.http_bytes(url)
    except (_url_resolver.FetchError, TimeoutError, OSError) as exc:
        raise RuntimeError(f"package-analysis source download failed ({exc})") from exc
    got = hashlib.sha256(data).hexdigest()
    if got != _pins.ANALYSIS_SOURCE_ZIP_SHA256:
        raise RuntimeError(f"package-analysis source {url} has sha256 {got}, "
                           f"pinned {_pins.ANALYSIS_SOURCE_ZIP_SHA256}")
    try:
        _url_resolver.safe_extract_zip(data, Path(dest))
        return _url_resolver.first_child_dir(Path(dest)).resolve()
    except (zipfile.BadZipFile, zlib.error, EOFError, RuntimeError,
            NotImplementedError, ValueError, OSError) as exc:
        raise RuntimeError(f"package-analysis source extraction failed ({exc})") from exc


def analysis_image(image_dir: Path | None = None) -> str:
    """Image tag = hash over every build file in `image_dir` (default IMAGE_DIR)
    and the pins they are built with, so any change builds a new image."""
    root = Path(IMAGE_DIR if image_dir is None else image_dir)
    h = hashlib.sha256()
    for path in sorted(p for p in root.rglob("*") if p.is_file()):
        h.update(path.relative_to(root).as_posix().encode("utf-8") + b"\0")
        h.update(hashlib.sha256(path.read_bytes()).digest())
    # Every ANALYSIS_* pin, also those no build file reads, so no new pin can
    # be left out of the tag.
    pins = dict(build_args(), **{n: getattr(_pins, n) for n in vars(_pins)
                                 if n.startswith("ANALYSIS_")})
    h.update(json.dumps(pins, sort_keys=True).encode("utf-8"))
    return f"{DOCKER_IMAGE}:{h.hexdigest()[:12]}"


def _state_dir() -> Path:
    """LOCALAPPDATA, else XDG_STATE_HOME, else ~/.local/state; an empty or
    relative value is skipped, so the state never lands in the working dir."""
    for name in ("LOCALAPPDATA", "XDG_STATE_HOME"):
        value = os.environ.get(name, "")
        if value and Path(value).is_absolute():
            return Path(value) / "agent-guard" / "dynamic"
    return Path.home() / ".local" / "state" / "agent-guard" / "dynamic"


def state_path(tag: str) -> Path:
    """Where the podman IDs of the inner images loaded for `tag` are recorded."""
    return _state_dir() / f"{tag.rsplit(':', 1)[1]}.json"


class _LockError(RuntimeError):
    """The volume lock could not be taken (busy or unusable)."""


def _try_lock(fh) -> bool:
    """One non-blocking attempt on byte 0 of `fh`. The lock belongs to this
    open file (msvcrt / flock), so a second open in the same process waits too."""
    try:
        if os.name == "nt":
            fh.seek(0)
            msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        return False
    return True


def _unlock(fh):
    if os.name == "nt":
        fh.seek(0)
        msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
    else:
        fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


@contextlib.contextmanager
def volume_lock(timeout: float | None = None):
    """Hold the lock on CACHE_VOLUME and the state files; another holder is
    waited for up to `timeout` seconds (default LOCK_TIMEOUT), then _LockError."""
    timeout = LOCK_TIMEOUT if timeout is None else timeout
    path = _state_dir() / "volume.lock"
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        fh = open(path, "a+b")
    except OSError as exc:
        raise _LockError(f"could not open the lock file {path} ({exc})") from exc
    try:
        deadline = time.monotonic() + timeout
        while not _try_lock(fh):
            if time.monotonic() >= deadline:
                raise _LockError(f"another dynamic analysis holds {path} "
                                 f"(waited {timeout}s); try again when it has finished")
            time.sleep(0.2)
        try:
            yield
        finally:
            with contextlib.suppress(OSError):  # closing the file releases it too
                _unlock(fh)
    finally:
        fh.close()


def _inner_refs(tag: str) -> dict:
    """Docker names of the inner images built together with `tag`."""
    h = tag.rsplit(":", 1)[1]
    return {name: f"agent-guard-sandbox/{name}:{h}" for name in SANDBOX_BUILDS}


def _docker(argv: list, what: str, timeout: int = TIMEOUT) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(argv, capture_output=True, text=True, encoding="utf-8",
                              errors="replace", timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"{what} timed out after {exc.timeout}s") from exc
    except OSError as exc:
        raise RuntimeError(f"{what} failed ({exc})") from exc


def _tail(proc) -> str:
    return ((proc.stderr or "") + (proc.stdout or "")).strip()[-1000:]


def _build_images(tag: str, inner: dict):
    """Build the outer image as `tag` and the inner images as `inner` from the
    pinned package-analysis source (contexts as in the Task 3 build)."""
    args = [a for k, v in build_args().items() for a in ("--build-arg", f"{k}={v}")]
    files = ["--build-context", f"imagefiles={IMAGE_DIR}"]
    print("  building the dynamic analysis images from package-analysis "
          f"{_pins.ANALYSIS_SOURCE_COMMIT[:12]} (one-time, several minutes)...")
    with tempfile.TemporaryDirectory(prefix="agent-guard-dynamic-build-") as d:
        src = fetch_rel38(Path(d))
        steps = [
            ("dynamic sandbox image", ["-f", str(IMAGE_DIR / "sandbox-dynamic.Dockerfile"), *files,
                                       "-t", inner["dynamic-analysis"],
                                       str(src / "sandboxes" / "dynamicanalysis")]),
            ("analysis image", ["-f", str(IMAGE_DIR / "Dockerfile"), *files, "-t", tag, str(src)]),
            ("static sandbox image", ["-f", str(IMAGE_DIR / "sandbox-static.Dockerfile"), *files,
                                      "-t", inner["static-analysis"], str(src)]),
        ]
        for what, step in steps:
            proc = _docker(["docker", "build", *args, *step], f"{what} build")
            if proc.returncode != 0:
                raise RuntimeError(f"{what} build failed (exit {proc.returncode}): {_tail(proc)}")


# Runs inside the outer image: load the `docker save` stream from stdin into
# the volume, then print the podman ID (config digest) of the loaded image.
_LOAD_SCRIPT = ('set -eu; podman load -q > /tmp/load.out; cat /tmp/load.out >&2; '
                'n=$(sed -n "s/^Loaded image: //p" /tmp/load.out); '
                '[ -n "$n" ] && [ "$(grep -c "^Loaded image: " /tmp/load.out)" -eq 1 ]; '
                'podman image inspect --format "{{.Id}}" "$n"')
_PODMAN_ID = re.compile(r"[0-9a-f]{64}")


def _load_inner(ref: str, outer: str) -> str:
    """`docker save ref | podman load` into CACHE_VOLUME; returns podman's ID."""
    run_argv = ["docker", "run", "-i", "--rm", "--privileged",
                "-v", f"{CACHE_VOLUME}:/var/lib/containers", outer, "sh", "-c", _LOAD_SCRIPT]
    try:
        save = subprocess.Popen(["docker", "save", ref], stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE)
    except OSError as exc:
        raise RuntimeError(f"docker save {ref} failed ({exc})") from exc
    # Drain save's stderr while the stream flows: a full stderr pipe would
    # stop `docker save` and with it the load.
    save_errs = []
    drain = threading.Thread(target=lambda: save_errs.append(save.stderr.read()), daemon=True)
    drain.start()
    try:
        load = subprocess.Popen(run_argv, stdin=save.stdout, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE)
    except OSError as exc:
        save.kill()
        save.wait()
        drain.join(timeout=60)
        save.stderr.close()
        raise RuntimeError(f"loading {ref} into podman failed ({exc})") from exc
    finally:
        save.stdout.close()  # only `load` reads the stream; lets save stop if load dies
    try:
        out, err = load.communicate(timeout=TIMEOUT)
        save_rc = save.wait(timeout=60)
    except subprocess.TimeoutExpired as exc:
        load.kill()
        save.kill()
        load.wait()
        save.wait()
        raise RuntimeError(f"loading {ref} into podman timed out after {exc.timeout}s") from exc
    finally:
        drain.join(timeout=60)
        save.stderr.close()
    save_err = save_errs[0] if save_errs else b""
    text = lambda b: b.decode("utf-8", errors="replace").strip()[-1000:]
    if save_rc != 0:
        raise RuntimeError(f"docker save {ref} failed (exit {save_rc}): {text(save_err)}")
    lines = text(out).splitlines()
    if load.returncode != 0 or not lines or not _PODMAN_ID.fullmatch(lines[-1]):
        raise RuntimeError(f"loading {ref} into podman failed (exit {load.returncode}): "
                           f"{text(err + out)}")
    return lines[-1]


def _read_state(path: Path):
    """The recorded podman IDs, or None when the file is missing or malformed."""
    try:
        ids = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if (not isinstance(ids, dict) or sorted(ids) != sorted(SANDBOX_BUILDS)
            or not all(isinstance(v, str) and _PODMAN_ID.fullmatch(v) for v in ids.values())):
        return None
    return ids


def _loaded(outer: str, ids: dict) -> bool:
    """Whether every recorded ID is in CACHE_VOLUME (`podman image exists`)."""
    check = " && ".join(f"podman image exists {i}" for i in ids.values())
    proc = _docker(["docker", "run", "--rm", "--privileged",
                    "-v", f"{CACHE_VOLUME}:/var/lib/containers", outer, "sh", "-c", check],
                   "podman image check", timeout=300)
    if proc.returncode in (0, 1):
        return proc.returncode == 0
    raise RuntimeError(f"podman image check failed (exit {proc.returncode}): {_tail(proc)}")


def _image_exists(ref: str) -> bool:
    return _docker(["docker", "image", "inspect", ref], "docker image inspect",
                   timeout=60).returncode == 0


def _write_state(path: Path, ids: dict):
    """Write the state through a temp file of its own, then replace atomically."""
    tmp = None
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=path.stem + ".", suffix=".tmp")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(ids, indent=2, sort_keys=True) + "\n")
        os.replace(tmp, path)
    except OSError as exc:
        if tmp is not None:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
        raise RuntimeError(f"could not write {path} ({exc})") from exc


def _volume_cleanup_script(keep: dict) -> str:
    """Runs inside the outer image: remove every image from the volume whose
    ID is not in `keep` (`images -a` lists dangling ones too). No `podman
    image prune`: it would also take a kept image that lost its last tag.
    Exit 1 if anything failed."""
    ids = sorted(keep.values())
    if not ids or not all(_PODMAN_ID.fullmatch(i) for i in ids):
        raise ValueError("only podman IDs may reach the cleanup script")
    # A marker file per ID skips the repeats of an image with several tags.
    return ("rc=0; list=$(podman images -a -q --no-trunc) || exit 1; seen=$(mktemp -d) || exit 1; "
            "for i in $list; do i=${i#sha256:}; "
            "[ -e $seen/$i ] && continue; : > $seen/$i; "
            f"case $i in {'|'.join(ids)}) continue ;; esac; "
            "podman rmi -f $i >/dev/null || rc=1; done; rm -rf $seen; exit $rc")


def _cleanup(tag: str, ids: dict):
    """Remove what an older version or an interrupted run left behind: other
    `DOCKER_IMAGE` tags and the inner Docker copies (kept for the release
    image scan with AGENT_GUARD_KEEP_INNER_IMAGES=1, only those of `tag`),
    every image in CACHE_VOLUME but `ids`, and other state files. A failure is
    reported and never raised: the current version stays usable."""
    def warn(what, detail=""):
        print(f"  [WARN] could not remove {what}{': ' + detail if detail else ''}")

    keep_inner = os.environ.get("AGENT_GUARD_KEEP_INNER_IMAGES") == "1"
    current_inner = set(_inner_refs(tag).values())
    refs = []
    try:
        listed = _docker(["docker", "images", "--format", "{{.Repository}}:{{.Tag}}"],
                         "docker images", timeout=120)
    except RuntimeError as exc:
        warn("older analysis images", str(exc))
    else:
        if listed.returncode == 0:
            refs = listed.stdout.split()
        else:
            warn("older analysis images", _tail(listed))
    for ref in refs:
        repo, _, ver = ref.rpartition(":")
        old_outer = repo == DOCKER_IMAGE and ver != "<none>" and ref != tag
        inner = (repo.startswith("agent-guard-sandbox/") and ver != "<none>"
                 and not (keep_inner and ref in current_inner))
        if not (old_outer or inner):
            continue
        try:
            proc = _docker(["docker", "rmi", ref], f"docker rmi {ref}", timeout=300)
            if proc.returncode != 0:
                warn(ref, _tail(proc))
        except RuntimeError as exc:
            warn(ref, str(exc))
    try:
        proc = _docker(["docker", "run", "--rm", "--privileged",
                        "-v", f"{CACHE_VOLUME}:/var/lib/containers", tag,
                        "sh", "-c", _volume_cleanup_script(ids)],
                       "podman image cleanup", timeout=600)
        if proc.returncode != 0:
            warn(f"older images in the volume {CACHE_VOLUME}", _tail(proc))
    except (RuntimeError, ValueError) as exc:
        warn(f"older images in the volume {CACHE_VOLUME}", str(exc))
    current = state_path(tag)
    try:
        leftovers = [p for p in current.parent.iterdir()
                     if p.suffix in (".json", ".tmp") and p != current]
    except OSError as exc:
        warn(f"old state files in {current.parent}", str(exc))
        leftovers = []
    for p in leftovers:
        try:
            p.unlink()
        except OSError as exc:
            warn(str(p), str(exc))


def build_analysis_image() -> str:
    """Build the analysis image and its inner images unless present, load the
    inner ones into CACHE_VOLUME and record their podman IDs (state_path).
    A cache hit needs the outer image in Docker, a valid state and every
    recorded ID in the volume; on a miss everything is built and loaded again.
    Older versions are removed afterwards (_cleanup), on a hit as well.
    Every failure raises RuntimeError, which run() turns into NO VERDICT."""
    tag = analysis_image()
    inner = _inner_refs(tag)
    path = state_path(tag)
    ids = _read_state(path) if _image_exists(tag) else None
    if ids is None or not _loaded(tag, ids):
        _build_images(tag, inner)
        print("  loading the sandbox images into podman (one-time, a few minutes)...")
        ids = {name: _load_inner(ref, tag) for name, ref in inner.items()}
        _write_state(path, ids)
    _cleanup(tag, ids)
    return tag


# -- the sandbox network (netavark unmanaged + our own nftables table) ----------
# analyze (rel-38) creates the bridge cni-analysis itself and captures on it.
# netavark 1.14 assigns no address to a bridge that already exists and its own
# firewall would never run rel-38's iptables chain CNI-ADMIN (#30, Task 1):
# so the network is unmanaged, the bridge is set up here, and one table of our
# own does forwarding, masquerade and every block, fail-closed.
BRIDGE = "cni-analysis"
SANDBOX_SUBNET = "172.16.16.0/24"
SANDBOX_GATEWAY = "172.16.16.1"
BRIDGE_MAC = "02:00:ac:10:10:01"  # locally administered, the same on every start
# IPv4 destinations the sandbox must never reach, one counted rule each.
BLOCKED_NETWORKS = (
    ("this-network", "0.0.0.0/8"),
    ("loopback", "127.0.0.0/8"),
    ("link-local", "169.254.0.0/16"),
    ("private-10", "10.0.0.0/8"),
    ("private-172", "172.16.0.0/12"),
    ("private-192", "192.168.0.0/16"),
    ("cgnat", "100.64.0.0/10"),
    ("multicast", "224.0.0.0/4"),
    ("reserved", "240.0.0.0/4"),
)
# Stops the prep script unless the forward chain drops by default.
POLICY_CHECK = "nft list chain inet agent_guard forward | grep -q 'policy drop;'"


def nft_rules() -> str:
    """Forward policy drop: only the sandbox's way out and the answers to it
    pass. A drop in a base chain is final even if another table accepts."""
    blocks = "\n".join(
        f'    iifname "{BRIDGE}" ip daddr {net} counter drop comment "{comment}"'
        for comment, net in BLOCKED_NETWORKS)
    return f"""table inet agent_guard {{
  chain input {{
    type filter hook input priority filter - 10; policy accept;
    iifname "{BRIDGE}" meta nfproto ipv6 counter drop comment "host-ipv6"
    iifname "{BRIDGE}" counter drop comment "host"
  }}
  chain forward {{
    type filter hook forward priority filter - 10; policy drop;
    iifname "{BRIDGE}" meta nfproto ipv6 counter drop comment "ipv6"
    iifname "{BRIDGE}" ip saddr != {SANDBOX_SUBNET} counter drop comment "foreign-source"
{blocks}
    iifname "{BRIDGE}" oifname != "{BRIDGE}" counter accept comment "egress"
    oifname "{BRIDGE}" ct state established,related counter accept comment "reply"
    counter comment "rest-drop"
  }}
  chain postrouting {{
    type nat hook postrouting priority srcnat; policy accept;
    ip saddr {SANDBOX_SUBNET} oifname != "{BRIDGE}" counter masquerade comment "masquerade"
  }}
}}
"""


def network_script() -> str:
    """Part of the prep script (set -eu: any failure stops before analyze).
    Order as measured: create the network first, then address the bridge."""
    return "\n".join([
        "podman network rm -f analysis-net >/dev/null 2>&1 || true",
        f"podman network create --disable-dns --interface-name {BRIDGE} "
        f"--subnet {SANDBOX_SUBNET} --gateway {SANDBOX_GATEWAY} --opt mode=unmanaged "
        "analysis-net >/dev/null",
        f"ip link add name {BRIDGE} type bridge",
        f"ip link set {BRIDGE} address {BRIDGE_MAC}",
        f"echo 1 > /proc/sys/net/ipv6/conf/{BRIDGE}/disable_ipv6",
        f"ip link set {BRIDGE} up",
        "ip link add dev cnidummy0 type dummy",
        "echo 1 > /proc/sys/net/ipv6/conf/cnidummy0/disable_ipv6",
        f"ip link set dev cnidummy0 master {BRIDGE}",
        "ip link set cnidummy0 up",
        f"ip addr add {SANDBOX_GATEWAY}/24 dev {BRIDGE}",
        "echo 1 > /proc/sys/net/ipv4/ip_forward",
        "if nft list table inet agent_guard >/dev/null 2>&1; then "
        "nft delete table inet agent_guard; fi",
        "nft -f - <<'NFT'",
        nft_rules().rstrip("\n"),
        "NFT",
        POLICY_CHECK,
    ]) + "\n"


def runsc_check(floor: str) -> str:
    """Stop (exit 3) unless `runsc --version` succeeds and names a release of
    at least `floor`. Only digits and single dots count as readable, as in
    _pins.version_tuple: sort -V would rank any text after numbers."""
    _pins.version_tuple(floor)  # only a numeric floor reaches the shell
    return "\n".join([
        # The exit code of runsc counts: a crashing runsc that still printed
        # a version line is no usable runtime.
        "if ! runsc --version >/dev/null 2>&1; then v=; else",
        "  v=$(runsc --version 2>&1 | sed -n 's/^runsc version release-//p'); fi",
        'case "$v" in ""|*[!0-9.]*|.*|*.|*..*) v_ok=0 ;; *) v_ok=1 ;; esac',
        # sort -V -C succeeds only when floor <= v (already in version order).
        f'if [ "$v_ok" != 1 ] || ! {{ echo {floor}; echo "$v"; }} | sort -V -C; then',
        f'  echo "agent-guard: runsc ${{v:-unknown}} failed, is unreadable or below the '
        f'required {floor}" >&2; exit 3',
        "fi",
    ]) + "\n"


def _checked_ids(ids: dict) -> dict:
    if (not isinstance(ids, dict) or sorted(ids) != sorted(SANDBOX_BUILDS)
            or not all(isinstance(v, str) and _PODMAN_ID.fullmatch(v) for v in ids.values())):
        raise ValueError("the prep script needs one podman ID per inner sandbox image")
    return ids


def inner_image_check(ids: dict, tag: str = SANDBOX_TAG) -> str:
    """Tag each inner image, found by its recorded podman ID in the volume, as
    analyze expects it (`-image-tag`, `-nopull`) and check the tag points there."""
    lines = []
    for name, image_id in sorted(_checked_ids(ids).items()):
        ref = f"{SANDBOX_REGISTRY}/{name}:{tag}"
        lines += [f"[ \"$(podman image inspect --format '{{{{.Id}}}}' {image_id})\" = {image_id} ]",
                  f"podman tag {image_id} {ref}",
                  f"[ \"$(podman image inspect --format '{{{{.Id}}}}' {ref})\" = {image_id} ]"]
    return "\n".join(lines) + "\n"


def sandbox_prep_script(ids: dict, runsc_floor: str | None = None) -> str:
    """Shell script run before `analyze -nopull`: the runsc floor
    (_pins.VERSION_FLOORS), the inner images by their recorded podman IDs,
    then the sandbox network with its blocks. Any failure stops before analyze."""
    floor = _pins.VERSION_FLOORS["gvisor-runsc"][0] if runsc_floor is None else runsc_floor
    return ("set -eu\n" + runsc_check(floor) + inner_image_check(ids) + network_script()
            + 'exec "$@"\n')


def docker_argv(ecosystem: str, name: str, version: str | None, out: Path,
                container: str = "agent-guard-dynamic", image: str | None = None, *,
                ids: dict) -> list:
    argv = ["docker", "run", "--cgroupns=host", "--privileged", "--rm", "--name", container,
            "-v", f"{CACHE_VOLUME}:/var/lib/containers", "-v", "/tmp",
            "-v", f"{out / 'results'}:/results",
            "-v", f"{out / 'static'}:/staticResults",
            "-v", f"{out / 'writes'}:/writeResults",
            "-v", f"{out / 'analyzed'}:/analyzedPackages",
            "-v", f"{out / 'strace'}:/straceLogs",
            image or analysis_image(), "sh", "-c", sandbox_prep_script(ids), "sh",
            "analyze", "-ecosystem", ecosystem, "-package", name]
    if version:
        argv += ["-version", version]
    argv += ["-image-tag", SANDBOX_TAG, "-nopull",
             "-dynamic-bucket", "file:///results/", "-file-writes-bucket", "file:///writeResults/",
             "-static-bucket", "file:///staticResults/",
             "-analyzed-pkg-bucket", "file:///analyzedPackages/",
             "-execution-log-bucket", "file:///results"]
    return argv


def _remove(container: str):
    try:
        subprocess.run(["docker", "rm", "--force", container], capture_output=True,
                       text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        pass


def _no_verdict(reason: str) -> int:
    print("\n" + "=" * 60)
    print(f"[BLOCK] NO VERDICT -- dynamic install analysis: {reason}. Do NOT install.")
    return 2


def run(ecosystem: str, spec: str, allow_hosts=()) -> int:
    refused = _pins.below_floor("gvisor-runsc", GVISOR_VERSION)
    if refused:
        return _no_verdict(refused)
    if _exe.which("docker") is None:
        return _no_verdict("Docker was not found on PATH. Install/start Docker, or re-run "
                           "with --no-dynamic to skip this stage knowingly")
    try:
        _egress.parse_allow(allow_hosts)
    except ValueError as exc:
        return _no_verdict(str(exc))
    # One analysis at a time owns CACHE_VOLUME and the state files: from the
    # build to the end of the analysis container.
    try:
        with volume_lock(LOCK_TIMEOUT):
            return _run_locked(ecosystem, spec, allow_hosts)
    except _LockError as exc:
        return _no_verdict(str(exc))


def _run_locked(ecosystem: str, spec: str, allow_hosts) -> int:
    try:
        image = build_analysis_image()
    except (OSError, RuntimeError) as exc:
        return _no_verdict(str(exc))
    ids = _read_state(state_path(image))
    if ids is None:
        return _no_verdict(f"no recorded sandbox image IDs in {state_path(image)}")
    name, version = split_spec(ecosystem, spec)
    container = "agent-guard-dynamic-" + uuid.uuid4().hex
    print(f"  dynamic install analysis in OpenSSF sandbox ({ecosystem} {name}"
          f"{' ' + version if version else ''}; first run pulls ~1-4 GB)")
    with tempfile.TemporaryDirectory(prefix="agent-guard-dynamic-") as tmp:
        out = Path(tmp)
        for sub in ("results", "static", "writes", "analyzed", "strace"):
            (out / sub).mkdir()
        try:
            proc = run_bounded(docker_argv(ecosystem, name, version, out, container,
                                           image=image, ids=ids),
                               timeout=TIMEOUT)
        except subprocess.TimeoutExpired:
            _remove(container)
            return _no_verdict(f"timed out after {TIMEOUT}s (AGENT_GUARD_DYNAMIC_TIMEOUT)")
        if proc.returncode != 0:
            tail = ((proc.stderr or "") + (proc.stdout or "")).strip()[-1500:]
            print(tail)
            return _no_verdict(f"analysis container failed (exit {proc.returncode})")
        files = sorted((out / "results").glob("*.json"))
        if not files:
            return _no_verdict("the analysis wrote no result")
        try:
            result = json.loads(files[0].read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            return _no_verdict(f"unreadable result ({exc})")
    report = analyse(result, ecosystem, allow_hosts, expect_name=name)
    if version and report.complete and report.version != version:
        report.complete = False
        report.problem = f"analysed version {report.version!r}, requested {version!r}"
    return verdict(report)

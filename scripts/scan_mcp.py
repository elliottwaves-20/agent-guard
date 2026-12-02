#!/usr/bin/env python3
"""
MCP server security scanner -- scan first, install after (for MCP servers).

Unlike skills (plain Markdown + scripts that are only *read*), an MCP server is
code that must *run* to expose its tools. That makes naive "scan by starting it"
unsafe: a malicious server can act during startup, before anything is analysed.
This wrapper enforces the safe order:

  Stage 1 (default, NO execution): fetch the package source straight from the
    registry (PyPI sdist / npm tarball) with urllib -- never pip/uvx/npm install --
    and run SkillSpector's static scanner on the source. Nothing from the
    package runs. SkillSpector's pattern set covers the MCP-specific risks
    (Tool Poisoning, Tool Misuse, Least Privilege) on top of taint tracking,
    credential-access and exfiltration checks.

  Stage 1b (default, needs Docker; --no-dynamic skips it and gives exit 2
    unless AGENT_GUARD_STATIC_ONLY=1): the package is
    installed and imported inside OpenSSF's package-analysis sandbox (gVisor)
    and its file, network and process activity is judged -- install scripts
    run here, never on your machine (see _dynamic.py).

  Stage 2 (optional, --sandbox): the host scanner inspects the target inside a
    throwaway Docker container with no host filesystem access, so the server can
    be started for runtime tool/prompt analysis without touching your machine.
    This is the one thing a static scan cannot do: see MCP tools that are only
    registered at runtime. Powered by cisco-ai-mcp-scanner. The target's
    network traffic is captured: besides the PyPI/npm registries (and hosts
    named with --allow-host) every DNS lookup or connection blocks the
    verdict. --no-network runs the target with no network at all.

LLM analysis is optional. Stage 1 uses SkillSpector's provider config
(SKILLSPECTOR_*; by default a coding-agent CLI such as claude_cli, no API key),
while Stage 2 / remote uses Cisco mcp-scanner's LiteLLM config
(MCP_SCANNER_LLM_*, API key required -- Cisco has no CLI-subscription path).
Without any usable SkillSpector provider, Stage 1 runs static-only (--no-llm)
and ends with exit 2 (no verdict) unless AGENT_GUARD_STATIC_ONLY=1 is set.

Usage:
  python scan_mcp.py pypi  <package>[==version]      # fetch sdist, scan source
  python scan_mcp.py npm   <package>[@version]       # fetch tarball, scan source
  python scan_mcp.py local <path>                    # scan local source dir
  python scan_mcp.py remote <url>                     # scan a running remote MCP
  python scan_mcp.py virustotal <path>                # hash reputation check
  python scan_mcp.py pypi <pkg> --sandbox -- uvx <pkg>   # Stage 2: stdio in Docker
  python scan_mcp.py pypi <pkg> --sandbox --allow-host api.example.com -- uvx <pkg>

After a SAFE verdict, install with:
  python install_skill.py mcp --name <n> --command uvx --arg <pkg> [...]
"""

import argparse
import contextlib
import hashlib
import http.client
import io
import json
import os
import re
import shlex
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
import zipfile
import uuid
from datetime import datetime, time as dtime, timedelta, timezone
from pathlib import Path

import _exe

if __name__ == "__main__":
    # Before any import below can start a program (CWE-427).
    _exe.harden_environ()

import _dynamic
import _egress
import _llm_profile
import _pins
from _skillspector import (
    SCAN_TIMEOUT,
    USER_CONFIG,
    combine_verdicts,
    die,
    run_bounded,
    run_skillspector as shared_run_skillspector,
    skipped_dynamic_verdict,
)

MCP_SCANNER = _exe.which("mcp-scanner")      # Stage 2 / remote: runtime (Cisco)

# (name, profile) for the Cisco runtime check, or None for MCP_SCANNER_LLM_*.
try:
    CISCO_PROFILE = _llm_profile.select_profile(USER_CONFIG, "mcp", os.environ)
except _llm_profile.ProfileError as exc:
    die(f"agent-guard config: {exc}")

CISCO_LLM_KEY = os.environ.get("MCP_SCANNER_LLM_API_KEY", "").strip()
CISCO_LLM_MODEL = os.environ.get("MCP_SCANNER_LLM_MODEL", "").strip()
CISCO_LLM_BASE_URL = os.environ.get("MCP_SCANNER_LLM_BASE_URL", "").strip()
CISCO_LLM_API_VERSION = os.environ.get("MCP_SCANNER_LLM_API_VERSION", "").strip()
# Named explicitly: Cisco's default adds "api" (the hosted Cisco AI Defense
# analyzer), which fails the whole scan unless MCP_SCANNER_API_KEY is set.
CISCO_ANALYZERS = "yara,llm"


def _llm_key_kind(key: str) -> str:
    if key.startswith("sk-ant-"):
        return "anthropic"
    if key.startswith("sk-proj-") or key.startswith("sk-"):
        return "openai"
    if key.startswith("nvapi-"):
        return "nvidia"
    return "unknown"


def _llm_model_kind(model: str) -> str:
    low = model.lower()
    if low.startswith(("anthropic/", "claude-")):
        return "anthropic"
    if low.startswith(("openai/", "gpt-", "o1", "o3", "o4")):
        return "openai"
    if low.startswith(("gemini/", "vertex_ai/", "bedrock/", "ollama/")):
        return "provider-prefixed"
    return "unknown"


def validate_cisco_llm_config() -> None:
    if not CISCO_LLM_KEY or not CISCO_LLM_MODEL:
        return
    key_kind = _llm_key_kind(CISCO_LLM_KEY)
    model_kind = _llm_model_kind(CISCO_LLM_MODEL)
    if key_kind in ("anthropic", "openai") and model_kind in ("anthropic", "openai"):
        if key_kind != model_kind:
            die(
                "MCP_SCANNER_LLM_API_KEY does not match MCP_SCANNER_LLM_MODEL. "
                f"Detected a {key_kind} key with a {model_kind} model. "
                "Use an Anthropic/Claude model with an Anthropic key, or an "
                "OpenAI/GPT model with an OpenAI key."
            )


CISCO_BOOT = Path(__file__).with_name("_cisco_boot.py")


def cisco_command(env: dict) -> list:
    """argv prefix for a Cisco scan. A reasoning profile needs the boot shim,
    which applies Cisco's reasoning request rule to the profile's model;
    otherwise the installed `mcp-scanner` entry point is used unchanged."""
    if env.get("AGENT_GUARD_CISCO_REASONING") == "1":
        return [mcpscanner_python(), str(CISCO_BOOT)]
    return [MCP_SCANNER]


def cisco_llm_problem() -> str | None:
    """Why the Cisco runtime LLM cannot run, or None when it can."""
    if CISCO_PROFILE:
        return _llm_profile.cisco_env(*CISCO_PROFILE, os.environ)[1]
    if not CISCO_LLM_KEY:
        return ("no Cisco runtime LLM key -- configure an [llm.use] mcp profile or "
                "MCP_SCANNER_LLM_API_KEY + MCP_SCANNER_LLM_MODEL")
    return None


def cisco_env() -> dict:
    """Environment for the Cisco MCP scanner: hand it the LiteLLM model + base
    URL so its LiteLLM uses the configured runtime provider instead of its
    default. The key is passed via environment, not CLI args, so it does not
    show up in process listings and avoids mcp-scanner CLI flag regressions."""
    if CISCO_PROFILE:
        name, profile = CISCO_PROFILE
        e, problem = _llm_profile.cisco_env(name, profile, os.environ)
        if problem:
            die(f"Cisco runtime LLM: {problem}")
        if (profile.get("limits") or {}).get("rpm"):
            # Cisco analyses all tools of a server concurrently and has no
            # concurrency switch, so a per-minute quota can only be absorbed
            # by its retries (profile: retries / retry_delay), not enforced.
            print(f"  NOTE: profile {name} sets limits.rpm; the Cisco scanner cannot "
                  "honour it (it analyses all tools in parallel). Raise retries / "
                  "retry_delay or use a provider with a larger per-minute quota.")
        return e
    validate_cisco_llm_config()
    e = dict(os.environ)
    if CISCO_LLM_KEY:
        e["MCP_SCANNER_LLM_API_KEY"] = CISCO_LLM_KEY
        key_kind = _llm_key_kind(CISCO_LLM_KEY)
        if key_kind == "anthropic":
            e["ANTHROPIC_API_KEY"] = CISCO_LLM_KEY
        elif key_kind == "openai":
            e["OPENAI_API_KEY"] = CISCO_LLM_KEY
    if CISCO_LLM_MODEL:
        e["MCP_SCANNER_LLM_MODEL"] = CISCO_LLM_MODEL
    if CISCO_LLM_BASE_URL:
        e["MCP_SCANNER_LLM_BASE_URL"] = CISCO_LLM_BASE_URL
    if CISCO_LLM_API_VERSION:
        e["MCP_SCANNER_LLM_API_VERSION"] = CISCO_LLM_API_VERSION
    return e


DOCKER_IMAGE = "agent-guard-mcp-sandbox"
# The target container only needs launchers (uv/uvx, node/npx, git). The Cisco
# analyzer runs on the host, so it is not installed here. The image is tagged
# by the hash of this text, so an edit here always builds a fresh image.
# Runtimes and their images are pinned in _pins.py (why these lines, how to bump).
SANDBOX_NODE = _pins.SANDBOX_NODE
SANDBOX_PYTHON = _pins.SANDBOX_PYTHON
SANDBOX_UV = _pins.SANDBOX_UV
# Node comes from the Node.js image, not from Debian: Debian trixie ships the
# end-of-life Node 20 line.
SANDBOX_DOCKERFILE = (
    f"FROM {_pins.SANDBOX_NODE_IMAGE} AS node\n"
    f"FROM {_pins.SANDBOX_UV_IMAGE} AS uv\n"
    f"FROM {_pins.SANDBOX_PYTHON_IMAGE}\n"
    "RUN apt-get update && apt-get install -y --no-install-recommends "
    "git curl ca-certificates libatomic1 && rm -rf /var/lib/apt/lists/*\n"
    "COPY --from=node /usr/local/bin/node /usr/local/bin/node\n"
    "COPY --from=node /usr/local/lib/node_modules /usr/local/lib/node_modules\n"
    "RUN ln -s ../lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm"
    " && ln -s ../lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx\n"
    "COPY --from=uv /uv /uvx /usr/local/bin/\n"
    "RUN useradd -m -u 1000 scanner\n"
    "USER scanner\n"
)

# How long the scanner waits for a stdio MCP to start. The default (60s) is too
# short for servers whose first `uvx`/`npx` launch must download heavy deps
# (pandas, numpy, ...) inside a fresh container.
STDIO_TIMEOUT = int(os.environ.get("SCAN_MCP_STDIO_TIMEOUT", "240"))
VT_MAX_FILES = int(os.environ.get("MCP_SCANNER_VT_MAX_FILES", "10"))
# A VirusTotal report older than this was made with outdated engine signatures.
VT_STALE_DAYS = 30

VT_HELPER = r"""
import json
import os
import sys
from pathlib import Path

from mcpscanner.config.constants import MCPScannerConstants as CONSTANTS
from mcpscanner.core.analyzers.virustotal_analyzer import VirusTotalAnalyzer

target = Path(sys.argv[1])
max_files = int(sys.argv[2])
api_key = os.environ.get("VIRUSTOTAL_API_KEY", "").strip()
if not api_key:
    print(json.dumps({"error": "missing_key"}))
    sys.exit(2)

analyzer = VirusTotalAnalyzer(
    api_key=api_key,
    enabled=True,
    upload_files=os.environ.get("MCP_SCANNER_VIRUSTOTAL_UPLOAD_FILES", "").lower() == "true",
    max_files=max_files,
    inclusion_extensions=getattr(CONSTANTS, "VIRUSTOTAL_INCLUSION_EXTENSIONS", set()),
    exclusion_extensions=getattr(CONSTANTS, "VIRUSTOTAL_EXCLUSION_EXTENSIONS", set()),
)

# VirusTotal answers 200 with empty engine stats for a hash it knows but has not
# analysed yet; the analyzer then reports 0 engines and the file looks clean.
# Treat such a result as "not found" (unknown is not clean) in both branches below.
# A positive verdict is never downgraded.
_query_original = analyzer._query_virustotal_cached


def _query_with_engines(file_hash):
    result = _query_original(file_hash)
    vt_result, hash_found, error_reason = result
    if hash_found and not error_reason and isinstance(vt_result, dict):
        engines = vt_result.get("total_engines")
        positive = vt_result.get("malicious", 0) or vt_result.get("suspicious", 0)
        if not positive and (type(engines) is not int or engines <= 0):
            return None, False, None
    return result


analyzer._query_virustotal_cached = _query_with_engines

if target.is_file():
    # analyze_file() returns None for a clean file, an unknown hash and a failed
    # lookup alike. Query the hash directly so those outcomes stay apart --
    # "VirusTotal could not tell" must never read as "clean".
    import hashlib
    h = hashlib.sha256()
    with target.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    file_hash = h.hexdigest()
    summary = {
        "kind": "file",
        "total_found": 1,
        "total_to_scan": 1,
        "scanned": 0,
        "clean": 0,
        "malicious": 0,
        "suspicious": 0,
        "not_found": 0,
        "throttled": 0,
        "failed": 0,
        "skipped_by_limit": 0,
    }
    findings = []
    try:
        vt_result, hash_found, error_reason = analyzer._query_virustotal_cached(file_hash)
        if not error_reason and not hash_found and analyzer.upload_files:
            vt_result = analyzer._upload_and_scan(target, file_hash)
            hash_found = vt_result is not None
            error_reason = None if hash_found else "upload_failed"
    except Exception as exc:  # fail closed, including a changed private API
        vt_result, hash_found, error_reason = None, False, f"exception: {exc}"
    if error_reason in ("rate_limit", "quota_exceeded", "daily_cap_reached", "auth_error"):
        summary["throttled"] = 1
    elif error_reason:
        summary["failed"] = 1
    elif not hash_found:
        summary["not_found"] = 1
    else:
        summary["scanned"] = 1
        summary["scan_date"] = vt_result.get("scan_date")
        if vt_result.get("malicious", 0) > 0:
            summary["malicious"] = 1
            findings = [analyzer._create_finding(
                file_path=str(target), file_hash=file_hash, vt_result=vt_result)]
        elif vt_result.get("suspicious", 0) > 0:
            summary["suspicious"] = 1
        else:
            summary["clean"] = 1
elif target.is_dir():
    findings = analyzer.analyze_directory(str(target))
    # An empty summary only says Cisco found nothing to scan (Cisco leaves it
    # empty only when no file is eligible; Cisco is not pinned, so this is an assumption). Cisco drops files under
    # dot directories and __pycache__, symlinks that leave the root, and cannot tell
    # text from a binary without puremagic. Count what it would check without those
    # exclusions so that the verdict can tell "nothing there" from "nothing looked at".
    summary = dict(analyzer.last_scan_summary or {"total_to_scan": 0})
    # Any problem with Cisco internals (private API, import) makes every file count.
    try:
        from mcpscanner.utils import file_magic
        magic_ok = bool(getattr(file_magic, "_PUREMAGIC_AVAILABLE", False))
        magic_file = file_magic.puremagic.magic_file
    except Exception:
        magic_ok, magic_file = False, None
    should_scan = getattr(analyzer, "_should_scan_file", None)
    eligible = 0
    for entry in target.rglob("*"):
        try:
            if entry.is_symlink():
                eligible += 1  # never followed, so never checked
            elif entry.is_file():
                if not magic_ok or should_scan is None or should_scan(str(entry)):
                    eligible += 1
                elif entry.stat().st_size > 0:
                    # Cisco swallows a failing type detection and calls the file text.
                    # Run the detection again: when it fails, the file counts. An empty
                    # file has nothing to check and cannot be detected.
                    with entry.open("rb") as handle:
                        handle.read(1)  # an unreadable file cannot be judged
                    magic_file(str(entry))
        except Exception:
            eligible += 1
    summary["agent_guard_eligible"] = eligible
    summary["kind"] = "directory"
else:
    print(json.dumps({"error": "missing_path"}))
    sys.exit(2)

print(json.dumps({
    "summary": summary,
    "findings": [
        {
            "severity": finding.severity,
            "summary": finding.summary,
            "details": finding.details or {},
        }
        for finding in findings
    ],
}))
"""


def need_mcp_scanner():
    if MCP_SCANNER is None:
        die("cisco-ai-mcp-scanner (mcp-scanner) not found on PATH -- needed for "
            "--sandbox / remote runtime scans. Run setup.sh / setup.ps1 first.")
    problem = cisco_install_problem(MCP_SCANNER, cisco_tool_root())
    if problem:
        print("\n" + "=" * 60)
        print(f"[BLOCK] NO VERDICT -- {problem}. Re-run the setup to install the "
              "pinned Cisco mcp-scanner.")
        sys.exit(2)


CISCO_TOOL = "cisco-ai-mcp-scanner"


def cisco_tool_root() -> Path | None:
    """The uv tool environment of the Cisco scanner, or None when uv cannot say."""
    uv = _exe.which("uv")
    if uv is None:
        return None
    try:
        tool_dir = subprocess.run([uv, "tool", "dir"], capture_output=True, text=True,
                                  timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if tool_dir.returncode != 0 or not tool_dir.stdout.strip():
        return None
    return Path(tool_dir.stdout.strip()) / CISCO_TOOL


def _same_file(a, b) -> bool:
    try:
        return os.path.normcase(str(Path(a).resolve())) == os.path.normcase(str(Path(b).resolve()))
    except OSError:
        return False


def cisco_install_problem(scanner, root) -> str | None:
    """None when `scanner` is the entry point of the uv tool environment `root`
    and that environment holds the pinned commit; else why not (fail closed).

    The package version stays 4.8.7 across commits, so the floor is a commit.
    Telling whether another commit is newer than the floor needs the GitHub
    history, so at run time only the pinned commit is accepted; tests/test_pins.py
    checks on GitHub that the pin is not older than CISCO_MCP_SCANNER_FLOOR_SHA."""
    import tomllib
    if scanner is None or root is None:
        return "the installed Cisco mcp-scanner cannot be located"
    try:
        receipt = tomllib.loads((Path(root) / "uv-receipt.toml").read_text(encoding="utf-8"))
        entries = [e.get("install-path", "") for e in receipt["tool"]["entrypoints"]
                   if isinstance(e, dict) and e.get("name") == "mcp-scanner"]
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError, KeyError, TypeError) as exc:
        return f"the uv receipt of the Cisco mcp-scanner is unreadable ({exc})"
    if not any(entry and _same_file(entry, scanner) for entry in entries):
        return (f"mcp-scanner on PATH ({scanner}) is not the one of the uv tool "
                f"environment {root}")
    return cisco_commit_problem(root)


def cisco_commit_problem(root) -> str | None:
    """None when the uv tool environment `root` holds the pinned Cisco commit."""
    if root is None:
        return "the installed Cisco mcp-scanner cannot be located"
    records = [p for pattern in ("Lib/site-packages/cisco_ai_mcp_scanner-*.dist-info",
                                 "lib/python*/site-packages/cisco_ai_mcp_scanner-*.dist-info")
               for p in Path(root).glob(pattern)]
    if len(records) != 1:
        return f"expected one installed cisco-ai-mcp-scanner, found {len(records)}"
    try:
        data = json.loads((records[0] / "direct_url.json").read_text(encoding="utf-8"))
        commit = data["vcs_info"]["commit_id"]
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError) as exc:
        return f"the installed Cisco mcp-scanner commit is unreadable ({exc!r})"
    pinned = _pins.CISCO_MCP_SCANNER_SHA
    if commit != pinned:
        return (f"the installed Cisco mcp-scanner is commit {commit}, not the pinned "
                f"{pinned} (floor {_pins.CISCO_MCP_SCANNER_FLOOR_SHA})")
    return None


def mcpscanner_python() -> str:
    """Return the Python of the setup's uv tool environment for Cisco's scanner.

    Only that environment (tool name cisco-ai-mcp-scanner, pinned in
    scripts/_pins.py) is used, and only when it holds the pinned commit: another
    mcpscanner importable by the Python running this wrapper would be an
    unchecked build (reasoning profiles and the VirusTotal helper run here).
    """
    if _exe.which("uv") is None:
        die("uv not found on PATH -- needed to locate the cisco-ai-mcp-scanner environment.")
    root = cisco_tool_root()
    if root is None:
        die("Could not locate uv tool directory for cisco-ai-mcp-scanner.")
    problem = cisco_commit_problem(root)
    if problem:
        print("\n" + "=" * 60)
        print(f"[BLOCK] NO VERDICT -- {problem}. Re-run the setup to install the "
              "pinned Cisco mcp-scanner.")
        sys.exit(2)
    candidates = [
        root / "Scripts" / "python.exe",
        root / "bin" / "python",
    ]
    for candidate in candidates:
        if candidate.exists():
            return str(candidate)
    die("Could not find the cisco-ai-mcp-scanner Python environment. Re-run setup.")


def http_json(url: str) -> dict:
    req = urllib.request.Request(url, headers={"Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r)


def http_bytes(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=60) as r:
        return r.read()


@contextlib.contextmanager
def registry_reachable(spec: str, registry: str):
    """A registry that cannot be read is no verdict (exit 2), never a finding:
    network errors, a broken connection and an answer that is not JSON or
    not UTF-8."""
    try:
        yield
    except (OSError, http.client.HTTPException, json.JSONDecodeError, UnicodeDecodeError) as exc:
        die(f"NO VERDICT -- could not read {spec} from {registry} "
            f"({type(exc).__name__}: {exc}). Do NOT install; retry when the registry is reachable.")


# -- safe extraction (no path traversal -- CVE-2007-4559) ----------------------

def safe_extract_tar(data: bytes, dest: Path):
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
        # Python 3.12+: data filter rejects traversal/absolute paths/special files
        try:
            tf.extractall(dest, filter="data")
            return
        except TypeError:
            pass  # older Python: manual guard below
        for m in tf.getmembers():
            p = (dest / m.name).resolve()
            if not p.is_relative_to(dest.resolve()):
                die(f"unsafe path in archive: {m.name}")
            if not (m.isfile() or m.isdir()):
                die(f"archive contains a link ({m.name}); refusing to extract")
        tf.extractall(dest)


def safe_extract_zip(data: bytes, dest: Path):
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        for name in zf.namelist():
            p = (dest / name).resolve()
            if not p.is_relative_to(dest.resolve()):
                die(f"unsafe path in archive: {name}")
        zf.extractall(dest)


# -- source acquisition (NO package code executed) ----------------------------

def _record(meta: dict | None, data: bytes, filename: str, integrity: str = "") -> None:
    """What a scan receipt binds: the exact archive that was scanned (#48, K1)."""
    if meta is not None:
        meta.update({"archive_sha256": hashlib.sha256(data).hexdigest(),
                     "integrity": integrity, "filename": filename})


# -- package age (#48, Task 10a) -----------------------------------------------
#
# A package (not the version) first published less than PACKAGE_MIN_AGE_DAYS ago
# is a BLOCK: most malicious MCP packages that outlived the malware feeds were
# younger than 30 days when they struck. A constant, not a user option: a
# setting would loosen the rule without adding context. An unreadable age is
# NO VERDICT. The fetchers only record the age (or why it is unreadable) in
# `meta`; they never stop on it, so the static scan still runs.

PACKAGE_MIN_AGE_DAYS = 30


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


# The one form npm and PyPI serve: date, T, time, optional fraction, Z or +HH:MM.
# fromisoformat alone also takes week dates, basic form and second offsets.
_REGISTRY_TIME_RE = re.compile(
    r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)",
    re.ASCII)  # offset ranges checked here: fromisoformat would normalize +00:99


def _registry_time(value) -> datetime:
    """An ISO 8601 registry timestamp in UTC; ValueError for any other form,
    including one without a time zone."""
    if not isinstance(value, str) or not _REGISTRY_TIME_RE.fullmatch(value):
        raise ValueError(f"not a registry timestamp with a time zone: {value!r}")
    text = value
    if text[-1] == "Z":
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        raise ValueError(f"not a timestamp: {value!r}") from None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError(f"timestamp without a time zone: {value!r}")
    return parsed.astimezone(timezone.utc)


def npm_published(doc) -> tuple[datetime, datetime]:
    """(first, latest) publication of an npm package: the packument time.created."""
    times = doc.get("time") if isinstance(doc, dict) else None
    if not isinstance(times, dict) or "created" not in times:
        raise ValueError("the npm registry document has no time.created")
    created = _registry_time(times["created"])
    return created, created


def pypi_published(info) -> tuple[datetime, datetime]:
    """(earliest, latest) upload time over every file of every release.

    A release whose files were all deleted lists [] and is skipped; deletions
    can only hide earlier uploads, so the measured age is never too high."""
    releases = info.get("releases") if isinstance(info, dict) else None
    if not isinstance(releases, dict):
        raise ValueError("the PyPI document has no releases")
    stamps = []
    for version, files in releases.items():
        if not isinstance(files, list):
            raise ValueError(f"PyPI release {version!r} has no file list")
        for f in files:
            if not isinstance(f, dict) or "upload_time_iso_8601" not in f:
                raise ValueError(f"a file of PyPI release {version!r} has no upload_time_iso_8601")
            stamps.append(_registry_time(f["upload_time_iso_8601"]))
    if not stamps:
        raise ValueError("PyPI lists no upload date for any release file")
    return min(stamps), max(stamps)


def _record_age(meta: dict | None, read, doc) -> None:
    if meta is None:
        return
    try:
        meta["first_published"], meta["latest_published"] = read(doc)
    except Exception as exc:  # any surprise in the document is an unreadable age
        meta["age_error"] = str(exc) or type(exc).__name__


def package_age_verdict(meta: dict, now: datetime | None = None) -> int:
    """0 = at least PACKAGE_MIN_AGE_DAYS old, 1 = younger (BLOCK), 2 = unreadable."""
    now = now or utc_now()
    print("\n-- Package age (first publication on the registry) --")
    first, latest = meta.get("first_published"), meta.get("latest_published")
    if meta.get("age_error") or first is None or latest is None:
        reason = meta.get("age_error") or "no publication date recorded"
        print(f"[BLOCK] NO VERDICT -- the package age is unreadable: {reason}")
        return 2
    if latest > now:
        print(f"[BLOCK] NO VERDICT -- the registry lists a publication in the future "
              f"({latest:%Y-%m-%d %H:%M} UTC); check the system clock.")
        return 2
    days = (now - first).days
    if now - first < timedelta(days=PACKAGE_MIN_AGE_DAYS):
        ready = first + timedelta(days=PACKAGE_MIN_AGE_DAYS)
        day = ready.date() if ready.time() == dtime(0) else ready.date() + timedelta(days=1)
        print(f"[BLOCK] package first published {days} days ago ({first:%Y-%m-%d} UTC); "
              f"packages younger than {PACKAGE_MIN_AGE_DAYS} days are blocked: "
              f"re-scan on or after {day:%Y-%m-%d}, or install anyway with --accept "
              "and a reason.")
        return 1
    print(f"  first published {first:%Y-%m-%d} UTC, {days} days ago: OK")
    return 0


def fetch_pypi(spec: str, dest: Path, meta: dict | None = None, wheel: bool = False) -> str:
    """Download and unpack one PyPI release file without running it.

    With `wheel`, the single pure wheel (*-none-any.whl) is scanned when the
    release has exactly one: that is the file `uv sync --no-build` installs.
    Otherwise the sdist is scanned, as before."""
    name, _, version = spec.partition("==")
    info = http_json(f"https://pypi.org/pypi/{name}/json")
    _record_age(meta, pypi_published, info)
    version = version or info["info"]["version"]
    files = info.get("releases", {}).get(version)
    if not files:
        die(f"{name}=={version} has no release files on PyPI; refusing a different version.")
    pure = [f for f in files if f.get("packagetype") == "bdist_wheel"
            and str(f.get("filename", "")).endswith("-none-any.whl")]
    if wheel and len(pure) == 1:
        chosen = pure[0]
        print(f"  fetching pure wheel: {chosen['url']}")
        data = http_bytes(chosen["url"])
        expected = (chosen.get("digests") or {}).get("sha256")
        if not expected or hashlib.sha256(data).hexdigest() != expected:
            die(f"{chosen.get('filename')} does not match the sha256 PyPI lists for it.")
        safe_extract_zip(data, dest)
        _record(meta, data, chosen["filename"])
        return f"{name}=={version}"
    sdists = [f for f in files if f.get("packagetype") == "sdist"]
    if not sdists:
        die(f"{name}=={version} has no source distribution (sdist) on PyPI -- "
            "cannot scan source without executing a wheel. Try --sandbox instead.")
    url = sdists[0]["url"]
    print(f"  fetching sdist: {url}")
    data = http_bytes(url)
    safe_extract_tar(data, dest)
    _record(meta, data, sdists[0].get("filename") or url.rsplit("/", 1)[-1])
    return f"{name}=={version}"


def _sri_sha512(data: bytes) -> str:
    import base64
    return "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode("ascii")


def fetch_npm(spec: str, dest: Path, meta: dict | None = None) -> str:
    if spec.startswith("@"):
        scope_name, _, version = spec[1:].partition("@")
        name, version = "@" + scope_name, version
    else:
        name, _, version = spec.partition("@")
    doc = http_json(f"https://registry.npmjs.org/{name}")
    _record_age(meta, npm_published, doc)
    version = version or doc.get("dist-tags", {}).get("latest")
    version = doc.get("dist-tags", {}).get(version, version)
    ver = doc.get("versions", {}).get(version)
    if not ver:
        die(f"{name}@{version} does not exist on npm; refusing a different version.")
    url = ver["dist"]["tarball"]
    print(f"  fetching npm tarball: {url}")
    data = http_bytes(url)
    integrity = ver["dist"].get("integrity") or ""
    if integrity.startswith("sha512-") and _sri_sha512(data) != integrity:
        die(f"{name}@{version}: the tarball does not match the integrity npm lists for it.")
    safe_extract_tar(data, dest)
    _record(meta, data, url.rsplit("/", 1)[-1],
            integrity if integrity.startswith("sha512-") else "")
    return f"{name}@{version}"


# -- Stage 1: SkillSpector static source scan ---------------------------------

def run_skillspector(src: Path) -> int:
    """Static scan of MCP source with SkillSpector. Nothing from the package
    runs. Writes a JSON report to a temp file (robust across platforms; the
    terminal renderer is unreliable on legacy Windows consoles) and judges it."""
    return shared_run_skillspector(src, runtime_hint=True)


# -- Cisco runtime paths (remote + Stage 2 sandbox) ---------------------------

def run_cisco(cmd: list, label: str, env: dict = None) -> int:
    """Run an mcp-scanner command with a hard timeout, then judge its output."""
    print(f"  {label}")
    try:
        r = run_bounded(cmd, timeout=SCAN_TIMEOUT, env=env)
    except subprocess.TimeoutExpired:
        print("\n" + "=" * 60)
        print(f"[BLOCK] NO VERDICT -- scan timed out after {SCAN_TIMEOUT}s. Do NOT "
              "install. The server may hang on start, or its dependencies are too "
              "slow to fetch. Raise SCAN_MCP_TIMEOUT or review manually.")
        return 2
    out = r.stdout or ""
    # stderr is shown for the user but never parsed: it could carry a forged summary.
    print(out + (r.stderr or ""))
    return verdict(out, r.returncode)


def run_remote(url: str) -> int:
    need_mcp_scanner()
    env = cisco_env()
    cmd = [*cisco_command(env), "--format", "summary", "--analyzers", CISCO_ANALYZERS,
           "remote", "--server-url", url]
    return run_cisco(cmd, f"scanning remote MCP (no local code runs): {url}", env=env)


def run_virustotal(path: Path, max_files: int = VT_MAX_FILES) -> int:
    """Run Cisco's VirusTotal analyzer directly.

    The upstream `mcp-scanner virustotal` CLI path in cisco-ai-mcp-scanner 4.7.3
    currently trips a Python `os` scoping bug. Calling the analyzer directly
    keeps agent-guard's documented VT check usable without patching site-packages.
    """
    if not os.environ.get("VIRUSTOTAL_API_KEY", "").strip():
        die("VIRUSTOTAL_API_KEY is not set. Add it to .env or the process environment.")
    if not path.exists():
        die(f"VirusTotal scan path does not exist: {path}")

    print(f"  VirusTotal hash reputation scan: {path}")
    print("  uploads: disabled unless MCP_SCANNER_VIRUSTOTAL_UPLOAD_FILES=true")
    python = mcpscanner_python()
    # Isolated (-I): no module from the working directory shadows json or
    # mcpscanner. The working directory stays, so a relative `path` still holds.
    r = run_bounded([python, "-I", "-c", VT_HELPER, str(path), str(max_files)],
                    timeout=SCAN_TIMEOUT, env=dict(os.environ))
    if r.stderr:
        print(r.stderr)
    try:
        report = json.loads((r.stdout or "").strip().splitlines()[-1])
    except (IndexError, json.JSONDecodeError):
        print(r.stdout or "")
        print("\n" + "=" * 60)
        print("[BLOCK] NO VERDICT -- VirusTotal analyzer returned unparsable output.")
        return 2
    if r.returncode != 0 or report.get("error"):
        print("\n" + "=" * 60)
        print(f"[BLOCK] NO VERDICT -- VirusTotal analyzer failed: {report.get('error', 'error')}")
        return 2
    return virustotal_verdict(report)


def sandbox_allow_list(allow_hosts=()) -> set:
    """Registries + AGENT_GUARD_SANDBOX_ALLOW (comma list) + --allow-host."""
    extra = [h for h in os.environ.get("AGENT_GUARD_SANDBOX_ALLOW", "").split(",") if h.strip()]
    try:
        return _egress.parse_allow([*_egress.DEFAULT_ALLOW, *extra, *allow_hosts])
    except ValueError as exc:
        die(str(exc))


def run_sandbox(command: list, *, allow_hosts=(), network: bool = True) -> int:
    """Keep the trusted Cisco analyzer on the host; only the target runs in Docker.

    Scanner API credentials never enter the target container or Docker argv.
    The target has no host bind mounts. By default it shares the network
    namespace of a capture container: it can reach the package registries it
    needs to start, and every other DNS lookup or connection is reported and
    blocks the verdict (see _egress). network=False runs it with no network.
    """
    need_mcp_scanner()
    if not command:
        die("sandbox scan needs a launch command")
    if _exe.which("docker") is None:
        die("--sandbox needs Docker, which was not found on PATH.")
    problem = cisco_llm_problem()
    if problem:
        die(f"sandbox scan needs a Cisco runtime LLM: {problem}")
    allow = sandbox_allow_list(allow_hosts) if network else set()
    image = build_sandbox_image()
    # --no-network must not contact the registries; NPM_CONFIG_ENGINE_STRICT=true
    # and uv still enforce runtime ranges inside the container.
    mismatch = launch_runtime_problem(command, image) if network else None
    if mismatch:
        print("\n" + "=" * 60)
        print(f"[BLOCK] NO VERDICT -- {mismatch}. A scan on another runtime would "
              "judge a server that behaves differently. Do NOT install on this result.")
        return 2
    for warning in runtime_parity_warnings(command):
        print(f"  [WARN] {warning}")

    capture = None
    if network:
        try:
            capture = _egress.Capture.start()
        except (_egress.CaptureError, OSError, subprocess.TimeoutExpired) as exc:
            print("\n" + "=" * 60)
            print(f"[BLOCK] NO VERDICT -- network capture could not start ({exc}). "
                  "Do NOT install. Fix Docker or re-run with --no-network for a "
                  "command that needs no downloads.")
            return 2
        net = f"container:{capture.name}"
        print(f"  network: capture on, allowed: {', '.join(sorted(f'{h}:{p}' for h, p in allow))}")
    else:
        net = "none"
        print("  network: none (--no-network)")

    container = "agent-guard-scan-" + uuid.uuid4().hex
    docker = [
        "run", "--rm", "-i", "--name", container,
        "--network", net, "--read-only", "--tmpfs", "/tmp:exec",
        "--user", "1000:1000", "--security-opt", "no-new-privileges",
        _egress.NO_CAPABILITIES, "--pids-limit", "256",
        *SANDBOX_ENV, image, *command,
    ]
    env = cisco_env()
    env["MCP_SCANNER_STDIO_TIMEOUT"] = str(STDIO_TIMEOUT)
    scan = [*cisco_command(env), "--format", "summary", "--analyzers", CISCO_ANALYZERS,
            "stdio", "--stdio-command", "docker"]
    scan.extend(f"--stdio-arg={arg}" for arg in docker)
    finished = False
    try:
        rc = run_cisco(scan,
            "Stage 2: host analyzer with isolated Docker target (no scanner credentials in target)",
            env=env)
        finished = True
    finally:
        # A timed-out analyzer may leave its child alive. Remove only this
        # invocation's uniquely named container, including on failed handshakes.
        # A failed cleanup must not replace the scan result or leave the capture
        # container behind; say so instead.
        try:
            subprocess.run(["docker", "rm", "--force", container],
                           capture_output=True, text=True, timeout=30)
        except (OSError, subprocess.TimeoutExpired) as exc:
            print(f"[WARN] could not remove sandbox container {container}: {exc}. "
                  "Remove it manually (docker rm --force).", file=sys.stderr)
        if capture is not None and not finished:
            try:
                capture.remove()
            except (OSError, subprocess.TimeoutExpired) as exc:
                print(f"[WARN] could not remove capture container {capture.name}: {exc}. "
                      "Remove it manually (docker rm --force).", file=sys.stderr)
    if capture is not None:
        try:
            report = capture.finish(allow)
        except (OSError, subprocess.TimeoutExpired) as exc:
            print("\n" + "=" * 60)
            print(f"[BLOCK] NO VERDICT -- could not read network capture ({exc}). "
                  "Do NOT install.")
            rc = combine_verdicts(rc, 2)
        else:
            rc = combine_verdicts(rc, _egress.verdict(report))
    return rc


SANDBOX_ENV = [
    "-e", "HOME=/tmp", "-e", "UV_CACHE_DIR=/tmp/uvcache",
    # Launchers must not reach for hosts outside the allow list on their
    # own: uv would fetch a Python build from GitHub, npm checks for updates.
    "-e", "UV_PYTHON_DOWNLOADS=never",
    "-e", "NPM_CONFIG_UPDATE_NOTIFIER=false", "-e", "NO_UPDATE_NOTIFIER=1",
    # npm only warns about an unsupported engine and runs the package anyway, so
    # a scan on the wrong Node looked like a normal scan. Make it stop instead
    # (covers dependencies the pre-check in launch_runtime_problem cannot see).
    "-e", "NPM_CONFIG_ENGINE_STRICT=true",
]


# Evaluated inside the digest-pinned sandbox image against the runtime that will
# run the target: npm bundled semver for engines.node (copied in
# SANDBOX_DOCKERFILE) and pip vendored packaging for requires-python. The range
# is passed on stdin (never as a CLI argument, so untrusted registry text cannot
# be parsed as a Node/Python flag). Both paths are fixed by the image digests
# and verified by tests/test_sandbox_image.py on every pin bump; any failure
# returns None (fail closed: NO VERDICT).
_SATISFIES = {
    "node": ["node", "-e",
             "const fs=require('fs'),"
             "s=require('/usr/local/lib/node_modules/npm/node_modules/semver');"
             "const r=s.validRange(fs.readFileSync(0,'utf8'));"
             "console.log(r===null?'error':String(s.satisfies(process.version,r)))"],
    "python": ["python", "-c",
               "import sys,platform\n"
               "from pip._vendor.packaging.specifiers import SpecifierSet,InvalidSpecifier\n"
               "try: print(str(SpecifierSet(sys.stdin.read()).contains(platform.python_version())).lower())\n"
               "except InvalidSpecifier: print('error')"],
}


def image_satisfies(image: str, runtime: str, spec: str) -> bool | None:
    """Does the image's runtime satisfy `spec`? None if it cannot be told."""
    cmd = _SATISFIES.get(runtime)
    if cmd is None or not isinstance(spec, str) or not spec.strip():
        return None
    try:
        r = subprocess.run(
            ["docker", "run", "--rm", "-i", "--network", "none",
             "--read-only", "--security-opt", "no-new-privileges",
             _egress.NO_CAPABILITIES, "--pids-limit", "256",
             "--user", "1000:1000", *SANDBOX_ENV, image, *cmd],
            input=spec, capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=120)
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return None
    answer = r.stdout.strip().splitlines()[-1:] if r.returncode == 0 else []
    return {"true": True, "false": False}.get(answer[0] if answer else "")


def _required_runtime(launcher: str, package: str) -> tuple[str, str] | None:
    """(runtime, range) the package declares for its exact version, or None when
    it declares none or the version is not exact (npm/uv still enforce it then)."""
    if launcher == "npx":
        if package.startswith("@"):
            scope_name, _, version = package[1:].partition("@")
            name = "@" + scope_name
        else:
            name, _, version = package.partition("@")
        doc = http_json(f"https://registry.npmjs.org/{name}")
        if not isinstance(doc, dict):
            raise ValueError("unexpected npm registry metadata")
        dist_tags = doc.get("dist-tags")
        if dist_tags is not None and not isinstance(dist_tags, dict):
            raise ValueError("unexpected npm dist-tags")
        dist_tags = dist_tags or {}
        if not version:
            version = dist_tags.get("latest")
            if not isinstance(version, str) or not version:
                raise ValueError("missing npm dist-tags.latest")
        version = dist_tags.get(version, version)
        if not isinstance(version, str) or not version:
            raise ValueError(f"unexpected npm version tag: {version!r}")
        versions = doc.get("versions")
        if not isinstance(versions, dict):
            raise ValueError("unexpected npm versions table")
        entry = versions.get(version)
        if entry is not None and not isinstance(entry, dict):
            raise ValueError("unexpected npm version metadata")
        engines = (entry or {}).get("engines")
        if engines is not None and not isinstance(engines, dict):
            raise ValueError("unexpected npm engines field")
        spec = (engines or {}).get("node")
        if spec is None:
            return None
        if not isinstance(spec, str):
            raise ValueError(f"unexpected engines.node value: {spec!r}")
        if not spec.strip():
            return None
        return ("node", spec)
    match = re.fullmatch(r"([A-Za-z0-9._-]+)(?:\[[^\]]*\])?(?:(?:==|@)([A-Za-z0-9._+!-]+))?", package)
    if not match:
        return None
    name, version = match.groups()
    url = f"https://pypi.org/pypi/{name}/{version}/json" if version else f"https://pypi.org/pypi/{name}/json"
    doc = http_json(url)
    if not isinstance(doc, dict):
        raise ValueError("unexpected PyPI registry metadata")
    info = doc.get("info")
    if not isinstance(info, dict):
        raise ValueError("unexpected PyPI info metadata")
    spec = info.get("requires_python")
    if spec is None:
        return None
    if not isinstance(spec, str):
        raise ValueError(f"unexpected requires_python value: {spec!r}")
    if not spec.strip():
        return None
    return ("python", spec)


def launch_runtime_problem(command: list, image: str) -> str | None:
    """Why the sandbox image cannot run the package `command` launches, or None.

    A scan on a runtime the package does not support would judge a server that
    behaves differently or not at all, so a mismatch means no verdict. Commands
    other than npx/uvx with a readable package are left to npm (engine-strict)
    and uv (requires-python), which refuse on their own."""
    from audit_installed import launcher_name, parse_launch_args

    launcher = launcher_name(command[0]) if command else ""
    if launcher not in ("npx", "uvx"):
        return None
    package = parse_launch_args(launcher, [str(a) for a in command[1:]])
    if not package or package.startswith("git+"):
        return None
    try:
        required = _required_runtime(launcher, package)
    except (OSError, http.client.HTTPException, ValueError, KeyError, TypeError, AttributeError) as exc:
        return f"could not read the runtime {package} needs from the registry ({exc})"
    if required is None:
        return None
    runtime, spec = required
    have = {"node": SANDBOX_NODE, "python": SANDBOX_PYTHON}[runtime]
    ok = image_satisfies(image, runtime, spec)
    if ok is None:
        return f"could not check {package}'s {runtime} range {spec!r} against {runtime} {have}"
    if not ok:
        return f"{package} needs {runtime} {spec}, the sandbox runs {runtime} {have}"
    return None


def host_runtime_version(runtime: str) -> str | None:
    """Version of the runtime this machine runs installed servers on: `node`
    for npm trees, and `uv python find --no-project --no-python-downloads` in
    an empty directory (the default interpreter `uv run --project` picks for a
    new locked PyPI tree; a concrete project that pins another interpreter via
    .python-version or --python is not known here)."""
    try:
        if runtime == "node":
            node = _exe.which("node")
            if not node:
                return None
            out = subprocess.run([node, "--version"], capture_output=True, text=True,
                                 encoding="utf-8", errors="replace", timeout=30)
            if out.returncode != 0:
                return None
            ver = out.stdout.strip().lstrip("v")
            return ver if re.fullmatch(r"\d+\.\d+(?:\.\d+)*", ver) else None
        if runtime == "python":
            uv = _exe.which("uv")
            if not uv:
                return None
            with tempfile.TemporaryDirectory() as empty_dir:
                found_proc = subprocess.run(
                    [uv, "python", "find", "--no-project", "--no-python-downloads"],
                    cwd=empty_dir, capture_output=True, text=True,
                    encoding="utf-8", errors="replace", timeout=60)
                found = found_proc.stdout.strip() if found_proc.returncode == 0 else ""
                if not found:
                    return None
                # Isolated (-I) in an empty directory: no module from the
                # current directory or the user site shadows platform.
                out = subprocess.run(
                    [found, "-I", "-c", "import platform; print(platform.python_version())"],
                    cwd=empty_dir, capture_output=True, text=True,
                    encoding="utf-8", errors="replace", timeout=30)
            if out.returncode != 0:
                return None
            ver = out.stdout.strip()
            return ver if re.fullmatch(r"\d+\.\d+(?:\.\d+)*", ver) else None
        raise ValueError(f"unknown runtime: {runtime!r}")
    except (OSError, subprocess.TimeoutExpired):
        return None


def parity_warning(runtime: str, sandbox: str, host: str | None) -> str | None:
    """Warn when the sandbox runs another runtime line than this machine
    (Node: major; Python: major.minor). The verdict stays; the reader decides."""
    if host is None:
        return (f"{runtime} not found on this machine: the sandbox runs {runtime} "
                f"{sandbox}; cannot tell whether the installed server will behave the same")
    parts = 1 if runtime == "node" else 2
    if sandbox.split(".")[:parts] == host.split(".")[:parts]:
        return None
    return (f"the sandbox runs {runtime} {sandbox}, this machine runs {runtime} {host}: "
            "the installed server may behave differently than in this scan")


def runtime_parity_warnings(command: list) -> list[str]:
    from audit_installed import launcher_name

    runtime = {"npx": "node", "uvx": "python"}.get(launcher_name(command[0]) if command else "")
    if runtime is None:
        return []
    sandbox = {"node": SANDBOX_NODE, "python": SANDBOX_PYTHON}[runtime]
    warning = parity_warning(runtime, sandbox, host_runtime_version(runtime))
    return [warning] if warning else []


def sandbox_image() -> str:
    digest = hashlib.sha256(SANDBOX_DOCKERFILE.encode("utf-8")).hexdigest()[:12]
    return f"{DOCKER_IMAGE}:{digest}"


def build_sandbox_image() -> str:
    tag = sandbox_image()
    have = subprocess.run(["docker", "image", "inspect", tag],
                          capture_output=True, text=True)
    if have.returncode == 0:
        return tag
    print("  building Docker sandbox image (one-time)...")
    # uv/uvx and node/npx launch the target MCP. HOME is moved to the tmpfs at
    # runtime because the container root is read-only.
    with tempfile.TemporaryDirectory() as d:
        (Path(d) / "Dockerfile").write_text(SANDBOX_DOCKERFILE, encoding="utf-8")
        r = subprocess.run(["docker", "build", "-t", tag, d])
        if r.returncode != 0:
            die("Docker sandbox image build failed.")
    return tag


def _shquote(s: str) -> str:
    return s if s and all(c.isalnum() or c in "-_./@" for c in s) else repr(s)


def _summary_int(output: str, key: str):
    """Pull an integer that follows `key:` in the scanner summary, or None."""
    found = []
    for line in output.splitlines():
        low = line.lower().strip()
        if low.startswith(key):
            try:
                found.append(int(line.split(":", 1)[1]))
            except (ValueError, IndexError):
                return None
    # A repeated line is ambiguous: no value rather than the first one.
    return found[0] if len(found) == 1 else None


def _summary_line_count(output: str, key: str) -> int:
    return sum(1 for line in output.splitlines() if line.lower().strip().startswith(key))


def verdict(output: str, code: int) -> int:
    """Turn an mcp-scanner (Cisco) summary into a clear verdict. Fail closed.

    Used by the runtime paths (remote + Stage 2 sandbox stdio)."""
    print("\n" + "=" * 60)
    lowered = output.lower()
    unsafe = _summary_int(output, "unsafe items:")
    tools = _summary_int(output, "total tools scanned:")

    llm_failure_markers = (
        "llm analysis failed",
        "llm api error",
        "litellm.authenticationerror",
        "authenticationerror:",
        "rate_limit_exceeded",
        "invalid_api_key",
    )
    if any(marker in lowered for marker in llm_failure_markers):
        print("[BLOCK] NO VERDICT -- Cisco LLM analysis failed. Do NOT install. "
              "Fix MCP_SCANNER_LLM_* and re-run the scan.")
        return 2

    # Scanner crashed and produced no parsable counts -> no verdict.
    if code != 0 and not (unsafe is not None and unsafe > 0):
        print("[BLOCK] NO VERDICT -- scanner errored. Do NOT install. Re-run the scan.")
        return 2

    # Source scan found nothing to analyse (tools defined dynamically, or the
    # analyzer can't see them statically). NOT a clean bill of health.
    if (tools is None or tools <= 0) and not unsafe:
        print("[WARN] INCONCLUSIVE -- the live scan found no analyzable tools. "
              "That is not a safety guarantee; the server may register tools "
              "differently or fail to start. Review manually before installing.")
        return 2

    if unsafe is None:
        print("[WARN] NO VERDICT -- could not parse scanner output. Review manually "
              "before installing.")
        return 2
    # Since 4.8.5 an analyzer that crashed leaves its item at is_safe=None,
    # listed as "Incomplete items: N". Unchecked is not clean.
    incomplete = _summary_int(output, "incomplete items:")
    if unsafe == 0 and incomplete is None and _summary_line_count(output, "incomplete items:"):
        print("[BLOCK] NO VERDICT -- the 'Incomplete items' line is unreadable or "
              "repeated. Do NOT install. Re-run the scan.")
        return 2
    if unsafe == 0 and incomplete:
        print(f"[BLOCK] NO VERDICT -- {incomplete} item(s) not fully analyzed (an "
              "analyzer failed, see above). Do NOT install. Re-run the scan.")
        return 2
    if unsafe == 0:
        extra = f" ({tools} tool(s) checked)" if tools else ""
        print(f"[SAFE] -- no unsafe items{extra}. Installation reasonable.")
        return 0
    print(f"[BLOCK] {unsafe} UNSAFE item(s) found -- review the findings above before "
          "installing. Do not install on a whim.")
    return 1


def virustotal_verdict(report: dict) -> int:
    summary = report.get("summary")
    if not isinstance(summary, dict):
        summary = {}
    findings = report.get("findings") or []
    print("\n" + "=" * 60)
    print("VirusTotal summary:")
    for key in ("total_found", "total_to_scan", "scanned", "clean", "malicious",
                "suspicious", "not_found", "throttled", "failed", "skipped_by_limit"):
        if key in summary:
            print(f"  {key}: {summary[key]}")
    scan_date = summary.get("scan_date")
    if isinstance(scan_date, (int, float)):
        import time
        age_days = (time.time() - scan_date) / 86400
        print(f"  last VirusTotal analysis: {time.strftime('%Y-%m-%d', time.gmtime(scan_date))} "
              f"({age_days:.0f} days ago)")
        if age_days > VT_STALE_DAYS:
            print(f"  NOTE: that report is older than {VT_STALE_DAYS} days -- engines "
                  "updated since then were not applied. Re-analyse on virustotal.com "
                  "if in doubt.")

    if findings:
        for finding in findings:
            print(f"\n[{finding.get('severity', 'UNKNOWN')}] {finding.get('summary', '')}")
            permalink = (finding.get("details") or {}).get("permalink")
            if permalink:
                print(f"  {permalink}")
        print("\n[BLOCK] VirusTotal flagged one or more files. Do not install.")
        return 1

    # An absent or malformed summary is not a clean report (bool is not an int here).
    total = summary.get("total_to_scan")
    if not summary or type(total) is not int or total < 0:
        print("\n[WARN] NO VERDICT -- the VirusTotal summary is missing or malformed. "
              "Re-run the scan.")
        return 2
    if total > 0:
        # Absent "malicious" has always meant none; the other counts must be present.
        counts = [summary.get("scanned"), summary.get("clean"), summary.get("malicious", 0)]
        scanned, clean, malicious = counts
        if any(type(c) is not int or c < 0 for c in counts):
            print("\n[WARN] NO VERDICT -- the VirusTotal summary is incomplete or has "
                  "invalid counts. Re-run the scan.")
            return 2
        if malicious:
            print("\n[BLOCK] VirusTotal counts malicious file(s). Do not install.")
            return 1

    # The helper marks every summary with its kind. A directory summary must carry
    # the count of checkable files made by agent-guard itself, which Cisco must have
    # matched; a summary of unknown kind or without the count cannot be trusted.
    kind = summary.get("kind")
    if kind not in ("file", "directory") or (kind == "file" and total != 1):
        print("\n[WARN] NO VERDICT -- the VirusTotal summary does not say whether it "
              "covers one file or a directory. Re-run the scan.")
        return 2
    if kind == "directory":
        eligible = summary.get("agent_guard_eligible")
        found = summary.get("total_found", total)
        if type(eligible) is not int or eligible < 0:
            print("\n[WARN] NO VERDICT -- the VirusTotal summary has no valid count of "
                  "checkable files. Re-run the scan.")
            return 2
        if type(found) is not int or eligible > found:
            print(f"\n[WARN] NO VERDICT -- {eligible} file(s) could be checked, but "
                  f"VirusTotal looked at {found if type(found) is int else 0}. Cisco "
                  "skips files under dot directories and __pycache__, symlinks and "
                  "files whose type it cannot tell; those files were not checked. "
                  "Review them manually.")
            return 2

    if total == 0:
        print("\nNOTE: no file was eligible for a VirusTotal check, so there is "
              "nothing to report.")

    if summary.get("failed", 0) or summary.get("throttled", 0):
        print("\n[WARN] INCONCLUSIVE -- some VirusTotal lookups failed or were throttled.")
        return 2
    if summary.get("not_found", 0):
        print(f"\n[WARN] NO VERDICT -- VirusTotal has never seen {summary['not_found']} "
              "file(s). Unknown is not clean: a new or targeted payload looks exactly "
              "like this. Review manually.")
        return 2
    if summary.get("suspicious", 0):
        print("\n[WARN] NO VERDICT -- VirusTotal engines rate a file suspicious. "
              "Review the report manually.")
        return 2
    # Cisco's directory scan counts a suspicious-only file as scanned but neither
    # clean nor malicious; any such gap is an unexplained result.
    if total > 0 and (summary["scanned"] < 1
                      or summary["clean"] + summary.get("malicious", 0) != summary["scanned"]
                      or summary["clean"] != total):
        print("\n[WARN] NO VERDICT -- the VirusTotal counts do not add up (not every "
              "checked file came back clean). Review manually.")
        return 2
    if summary.get("skipped_by_limit", 0):
        print(f"\n[WARN] NO VERDICT -- {summary['skipped_by_limit']} file(s) were not "
              "checked (file limit). Raise MCP_SCANNER_VT_MAX_FILES or review manually.")
        return 2

    print("\n[SAFE] VirusTotal found no known-malicious files in the checked set.")
    return 0


# -- CLI -----------------------------------------------------------------------

def _split_launch_command(argv: list) -> tuple:
    """Split the sandbox launch command off at the first `--`.

    argparse (with subparsers) mishandles `--` before a trailing positional
    list: it either rejects the tokens or misassigns them. Splitting before
    parse_args keeps `pypi <pkg> --sandbox -- uvx <pkg>` working as
    documented."""
    if "--" in argv:
        split = argv.index("--")
        return argv[:split], argv[split + 1:]
    return argv, []


def _add_network_options(sp):
    sp.add_argument("--allow-host", action="append", default=[], metavar="HOST[:PORT]",
                    help="sandbox and (pypi/npm) dynamic analysis: also allow this "
                         "destination (default port 443; the package registries are "
                         "always allowed). Repeatable; AGENT_GUARD_SANDBOX_ALLOW=h1,h2 "
                         "adds more for the sandbox")
    sp.add_argument("--no-network", action="store_true",
                    help="sandbox: run the target without any network "
                         "(only for commands that need no downloads)")


def main():
    p = argparse.ArgumentParser(
        description="Scan an MCP server for malicious code before installing it.")
    sub = p.add_subparsers(dest="mode", required=True)

    for m, helptext in [("pypi", "PyPI package (fetch sdist, scan source)"),
                        ("npm", "npm package (fetch tarball, scan source)")]:
        sp = sub.add_parser(m, help=helptext)
        sp.add_argument("package", help="package name, optionally with version")
        sp.add_argument("--sandbox", action="store_true",
                        help="Stage 2: also run a live stdio scan in Docker")
        sp.add_argument("command", nargs="*",
                        help="after `--`: the launch command for the sandbox "
                             "scan, e.g. -- uvx package-name")
        _add_network_options(sp)
        sp.add_argument("--no-dynamic", action="store_true",
                        help="skip the dynamic install analysis (Stage 1b, needs Docker); "
                             "the result is NO VERDICT unless AGENT_GUARD_STATIC_ONLY=1")

    sp = sub.add_parser("local", help="scan a local MCP source directory")
    sp.add_argument("path")

    sp = sub.add_parser("remote", help="scan a running remote MCP by URL")
    sp.add_argument("url")

    sp = sub.add_parser("virustotal", help="VirusTotal hash reputation scan")
    sp.add_argument("path")
    sp.add_argument("--max-files", type=int, default=VT_MAX_FILES,
                    help="max scannable files to query (default: MCP_SCANNER_VT_MAX_FILES or 10)")

    sp = sub.add_parser("sandbox", help="Stage 2 only: live stdio scan in Docker")
    sp.add_argument("command", nargs="*",
                    help="launch command, e.g. uvx package (optionally after `--`)")
    _add_network_options(sp)

    argv, launch_command = _split_launch_command(sys.argv[1:])
    args = p.parse_args(argv)

    if args.mode in ("pypi", "npm"):
        command = launch_command or args.command
        meta: dict = {}
        with tempfile.TemporaryDirectory() as d:
            dest = Path(d)
            print(f"-- Stage 1: source scan of {args.package} (no execution) --")
            with registry_reachable(args.package, "PyPI" if args.mode == "pypi" else "npm"):
                (fetch_pypi if args.mode == "pypi" else fetch_npm)(args.package, dest, meta=meta)
            rc = run_skillspector(dest)
        rc = combine_verdicts(rc, package_age_verdict(meta))
        if args.no_dynamic:
            rc = combine_verdicts(rc, skipped_dynamic_verdict())
        else:
            print("\n-- Stage 1b: dynamic install analysis (OpenSSF sandbox) --")
            rc = combine_verdicts(rc, _dynamic.run(args.mode, args.package, allow_hosts=args.allow_host))
        if args.sandbox:
            if not command:
                die("--sandbox needs a launch command after `--`, "
                    "e.g. -- uvx package-name")
            print("\n-- Stage 2: live runtime scan in Docker sandbox --")
            rc = combine_verdicts(rc, run_sandbox(command, allow_hosts=args.allow_host,
                                                 network=not args.no_network))
        sys.exit(rc)

    if args.mode == "local":
        sys.exit(run_skillspector(Path(args.path)))
    if args.mode == "remote":
        sys.exit(run_remote(args.url))
    if args.mode == "virustotal":
        sys.exit(run_virustotal(Path(args.path), args.max_files))
    if args.mode == "sandbox":
        command = launch_command or args.command
        if not command:
            die("sandbox scan needs a launch command, e.g. sandbox uvx package-name")
        sys.exit(run_sandbox(command, allow_hosts=args.allow_host,
                             network=not args.no_network))


if __name__ == "__main__":
    import _console

    _console.utf8_stdio()
    main()

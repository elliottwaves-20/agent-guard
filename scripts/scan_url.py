#!/usr/bin/env python3
"""Scan an arbitrary URL that may point to a skill, MCP, archive, or catalog."""

from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import shutil
import sys
import tempfile
import urllib.parse
from pathlib import Path

import _exe

if __name__ == "__main__":
    # Before any import below can start a program (CWE-427).
    _exe.harden_environ()

from _skillspector import combine_verdicts, die, skipped_dynamic_verdict as _skipped_dynamic_verdict
from _url_resolver import FetchError, ResolvedSource, resolve_url
from install_skill import (
    TOOLS,
    cmd_mcp_npm,
    cmd_mcp_pypi,
    infer_python_project,
    install_mcp,
    install_mcp_git,
    install_skill,
    workspace_default,
)
import _dynamic
import _mcp_locked
import _mcp_receipts
from scan_mcp import (fetch_npm, fetch_pypi, package_age_verdict, registry_reachable,
                      run_remote, run_sandbox)
from scan_mcp import run_skillspector as run_mcp_static
from scan_skill import find_skill_dirs, scan_catalog
from scan_skill import run_skillspector as run_skill_static


def has_skill_manifest(path: Path) -> bool:
    return path.is_dir() and any(
        p.is_file() and p.name.lower() == "skill.md" for p in path.iterdir()
    )


DOC_SUFFIXES = {".md", ".markdown", ".txt", ".rst", ".png", ".jpg", ".jpeg", ".gif",
                ".svg", ".webp"}
DOC_NAME_PREFIXES = ("license", "copying", "notice")
DOC_NAMES = {".gitignore", ".gitattributes", ".gitmodules", ".editorconfig"}
# Extensionless project files that only carry prose (documentation only when the
# file does not start with a shebang).
DOC_BARE_NAMES = {"changelog", "changes", "history", "authors", "contributors"}
# The only dot directory that is documentation; every other dot directory holds
# tool or agent configuration.
DOC_DIRS = {".git"}
# Text suffixes under which an agent can still read instructions.
TEXT_SUFFIXES = {".md", ".markdown", ".txt", ".rst"}
# Agents load these as instructions or prompts, so they are code for our
# purposes even though they look like prose. .svg stays documentation: agent-guard
# installs only skill folders and agents do not execute SVG. This is a block list
# on purpose: an allow list would send every normal collection to exit 2.
PROMPT_FILE_NAMES = {"agent.md", "agents.md", "claude.md", "gemini.md",
                     "copilot-instructions.md", ".clinerules", ".cursorrules",
                     ".windsurfrules"}
PROMPT_FILE_SUFFIXES = (".prompt.md", ".chatmode.md", ".instructions.md")
PROMPT_DIRS = {"prompt", "prompts", "command", "commands", "agent", "agents", "rule",
               "rules", "chatmodes", "instructions", "hooks", "workflows",
               "output-styles"}
# The parts of .github that carry no instructions or steps. .github/workflows
# holds executable steps and is none of them.
GITHUB_HARMLESS_DIRS = {"issue_template", "discussion_template", "pull_request_template"}
GITHUB_HARMLESS_FILES = {"funding.yml", "funding.yaml", "codeowners", "dependabot.yml",
                         "dependabot.yaml"}

# Plugin/marketplace manifests count as documentation only when they hold pure
# metadata: keys such as hooks, mcpServers, lspServers, commands, agents or
# outputStyles can make an agent run commands. A plugin whose source is not a
# relative path inside the repo lives elsewhere, unscanned.
MANIFEST_TOP_KEYS = {"$schema", "name", "owner", "metadata", "description", "version",
                     "author", "homepage", "repository", "license", "keywords",
                     "plugins"}
MANIFEST_PLUGIN_KEYS = {"name", "source", "description", "version", "author", "homepage",
                        "repository", "license", "keywords", "category", "tags",
                        "strict", "skills"}
_STR, _STRS, _DICT, _STR_OR_DICT, _BOOL = "str", "strs", "dict", "str_or_dict", "bool"
MANIFEST_TYPES = {
    "$schema": _STR, "name": _STR, "owner": _DICT, "metadata": _DICT,
    "description": _STR, "version": _STR, "author": _STR_OR_DICT, "homepage": _STR,
    "repository": _STR_OR_DICT, "license": _STR, "keywords": _STRS, "source": _STR,
    "category": _STR, "tags": _STRS, "strict": _BOOL, "skills": "str_or_strs",
}


def _type_ok(value, kind: str) -> bool:
    if kind == _STR:
        return isinstance(value, str)
    if kind == _STRS:
        return isinstance(value, list) and all(isinstance(v, str) for v in value)
    if kind == _DICT:
        return isinstance(value, dict)
    if kind == _STR_OR_DICT:
        return isinstance(value, (str, dict))
    if kind == _BOOL:
        return isinstance(value, bool)
    if kind == "str_or_strs":
        return isinstance(value, str) or _type_ok(value, _STRS)
    return False


def _no_duplicate_keys(pairs):
    keys = [k for k, _ in pairs]
    if len(keys) != len(set(keys)):
        raise ValueError("duplicate key")
    return dict(pairs)


def _relative_path_inside(value) -> bool:
    """A `./` path without `..` parts: it cannot leave the repository."""
    if not isinstance(value, str) or not value.startswith("./") or "\0" in value:
        return False
    return ".." not in re.split(r"[\\/]", value)


def _plugin_paths_inside(entry: dict) -> bool:
    if "source" in entry and not _relative_path_inside(entry["source"]):
        return False
    skills = entry.get("skills")
    if skills is None:
        return True
    return all(_relative_path_inside(s) for s in ([skills] if isinstance(skills, str) else skills))


def is_pure_manifest_metadata(path: Path) -> bool:
    """True only for valid JSON that holds nothing but allowed metadata keys.

    Any error while checking (also a RecursionError from deeply nested JSON)
    means the manifest is not documentation."""
    try:
        return _is_pure_manifest(json.loads(path.read_text(encoding="utf-8"),
                                            object_pairs_hook=_no_duplicate_keys))
    except Exception:
        return False


def _is_pure_manifest(data) -> bool:
    if not isinstance(data, dict) or not set(data) <= MANIFEST_TOP_KEYS:
        return False
    for key, value in data.items():
        if key == "plugins":
            if not isinstance(value, list):
                return False
            for entry in value:
                if not isinstance(entry, dict) or not set(entry) <= MANIFEST_PLUGIN_KEYS:
                    return False
                if not all(_type_ok(v, MANIFEST_TYPES[k]) for k, v in entry.items()):
                    return False
                if not _plugin_paths_inside(entry):
                    return False
        elif not _type_ok(value, MANIFEST_TYPES[key]):
            return False
    root_dir = (data.get("metadata") or {}).get("pluginRoot")
    if root_dir is not None and not _relative_path_inside(root_dir):
        return False
    return True


def _has_no_shebang(root: Path | None, rel: Path) -> bool:
    """True when the file is readable and does not start with a shebang."""
    if root is None:
        return False
    try:
        with (root / rel).open("rb") as handle:
            return handle.read(2) != b"#!"
    except OSError:
        return False


def _github_file_is_harmless(parts: list[str], name: str, suffix: str) -> bool:
    rest = parts[1:]
    if len(rest) == 1:
        return suffix in DOC_SUFFIXES or name in GITHUB_HARMLESS_FILES
    if rest[0] in GITHUB_HARMLESS_DIRS:
        return suffix in DOC_SUFFIXES or suffix in {".yml", ".yaml"}
    # images in other folders (screenshots for the README) carry no instructions
    return suffix in DOC_SUFFIXES - TEXT_SUFFIXES


def is_documentation_file(rel: Path, root: Path | None = None) -> bool:
    """True when `rel` is prose or metadata that no agent loads as instructions.

    `root` is the source tree; without it manifest contents and extensionless
    files cannot be checked and are never documentation."""
    try:
        return _is_documentation_file(rel, root)
    except Exception:
        return False


def _is_documentation_file(rel: Path, root: Path | None) -> bool:
    name = rel.name.lower()
    suffix = rel.suffix.lower()
    parts = [p.lower() for p in rel.parts]
    dirs = parts[:-1]
    if name in PROMPT_FILE_NAMES or name.endswith(PROMPT_FILE_SUFFIXES):
        return False
    if suffix in TEXT_SUFFIXES and any(d in PROMPT_DIRS for d in dirs):
        return False
    if parts[:1] == [".claude-plugin"] and name in {"marketplace.json", "plugin.json"}:
        if root is None:
            return False
        if name == "plugin.json" or len(parts) == 2:
            return is_pure_manifest_metadata(root / rel)
        return False
    if parts[:1] == [".github"]:
        return _github_file_is_harmless(parts, name, suffix)
    if any(d.startswith(".") and d not in DOC_DIRS for d in dirs):
        return False   # .claude, .cursor, .roo, .kiro, .clinerules ...
    if name.startswith(DOC_NAME_PREFIXES):
        # license.sh is code, not a license text
        if suffix == "":
            return _has_no_shebang(root, rel)
        return suffix in TEXT_SUFFIXES
    if name in DOC_BARE_NAMES:
        return _has_no_shebang(root, rel)
    return suffix in DOC_SUFFIXES or name in DOC_NAMES


def files_outside_skills(root: Path, skills: list) -> list[Path]:
    """Non-documentation files that no skill scan covers (relative to root)."""
    skill_dirs = [Path(s).resolve() for s in skills]
    out = []
    for p in sorted(root.rglob("*")):
        if not p.is_file() and not p.is_symlink():
            continue
        resolved = p.resolve()
        if any(sd == resolved.parent or sd in resolved.parents for sd in skill_dirs):
            continue
        rel = p.relative_to(root)
        if is_documentation_file(rel, root):
            continue
        out.append(rel)
    return out


def classify_source(source: ResolvedSource) -> str:
    if source.kind == "catalog":
        return "catalog"
    if source.kind in {"pypi", "npm"}:
        return "mcp-package"
    path = source.source_path
    if path is None:
        return source.kind
    if path.is_file():
        if path.suffix.lower() in {".md", ".markdown"}:
            return "markdown"
        return "file"
    if has_skill_manifest(path):
        return "skill"
    if find_skill_dirs(path):
        return "skill-collection"
    # MCP source is less standardized. pyproject/package manifests are a useful
    # static-source signal, but runtime verification still needs explicit command.
    if (path / "pyproject.toml").is_file() or (path / "package.json").is_file():
        return "mcp-source"
    return "unknown"


def print_skill_install_hint(path: Path, dry_run: bool) -> None:
    cmd = f"python scripts/install_skill.py skill {path}"
    if dry_run:
        cmd += " --dry-run"
    print(f"Install after SAFE verdict: {cmd}")


def interactive() -> bool:
    return sys.stdin.isatty() and sys.stdout.isatty()


def choose_install_tools() -> list[str] | None:
    print("\nInstall target:")
    print("  1. selected agents (recommended)")
    print("  2. all detected agents")
    choice = input("Choose target [1/2, default 1]: ").strip() or "1"
    if choice == "2":
        return None

    print("\nAvailable agent targets:")
    ids = list(TOOLS)
    for idx, tid in enumerate(ids, start=1):
        print(f"  {idx}. {TOOLS[tid]['label']} ({tid})")
    raw = input("Select agents by number or id (comma-separated): ").strip()
    selected: list[str] = []
    for part in [p.strip() for p in raw.split(",") if p.strip()]:
        if part.isdigit() and 1 <= int(part) <= len(ids):
            selected.append(ids[int(part) - 1])
        elif part in TOOLS:
            selected.append(part)
        else:
            print(f"Ignoring unknown target: {part}")
    # An empty answer means "no restriction", not "no agents": returning []
    # would install nowhere, while None keeps the default (every detected
    # agent, through the skills CLI).
    return selected or None


def confirm_install(prompt: str) -> bool:
    answer = input(f"{prompt} Install now? [y/N]: ").strip().lower()
    return answer in {"y", "yes", "j", "ja"}


def offer_skill_install(path: Path, dry_run: bool) -> None:
    name = path.resolve().name
    cmd = f"python scripts/install_skill.py skill {path}"
    if dry_run:
        print(f"Install after SAFE verdict: {cmd} --dry-run")
        return
    if not interactive():
        print(f"Install after SAFE verdict: {cmd}")
        return
    if not confirm_install("[SAFE] Skill scan passed."):
        print("Install skipped by user.")
        return
    selected = choose_install_tools()
    install_skill(path, name, workspace_default(), dry=False, selected=selected)


def receipt_root() -> Path:
    """Where scan receipts go: the [mcp] install directory (Refused on a broken section)."""
    import _skillspector
    return _mcp_locked.settings(_skillspector.USER_CONFIG, os.environ, sys.platform).install_dir


def receipt_verdict(stages: tuple) -> int:
    """The verdict a receipt may carry: SAFE or BLOCK only when every stage
    reached a verdict. A stage without one (exit 2, e.g. Docker not running)
    leaves no receipt even beside a BLOCK, because a missing verdict can never
    be accepted (#48, K1); the scan's own exit code still shows the findings."""
    if any(code not in (0, 1) for code in stages):
        return 2
    return combine_verdicts(*stages)


def record_receipt(kind: str, package: str, version: str, meta: dict, rc: int) -> None:
    """Record a SAFE or BLOCK verdict for the exact scanned archive (#48, K1).

    No verdict records nothing; a missing archive hash or a broken [mcp]
    section is reported and leaves the scan result as it is."""
    if rc not in (0, 1):
        return
    if not meta.get("archive_sha256"):
        print("[WARN] no scan receipt: the scanned archive has no recorded hash")
        return
    try:
        root = receipt_root()
        path = _mcp_receipts.write_receipt(root, _mcp_receipts.Receipt(
            kind=kind, package=package, version=version,
            archive_sha256=meta["archive_sha256"], integrity=meta.get("integrity", ""),
            verdict="SAFE" if rc == 0 else "BLOCK", at=_mcp_locked.now_iso(),
            agent_guard=_mcp_locked.agent_guard_version(),
            mode=_mcp_receipts.current_mode()))
    except (_mcp_locked.Refused, OSError) as exc:
        print(f"[WARN] no scan receipt written: {exc}")
        return
    print(f"Scan receipt: {path}")


def offer_locked_mcp_install(kind: str, package: str, version: str, dry_run: bool) -> int:
    """After a SAFE package scan: the locked installer for exactly this version.
    Returns the exit code of the run: 0, or the refusal of a confirmed install."""
    sub = {"npm": "mcp-npm", "pypi": "mcp-pypi"}[kind]
    cmd = f"python scripts/install_skill.py {sub} --package {package} --version {version}"
    if dry_run:
        print(f"Install after SAFE verdict: {cmd} --dry-run")
        return 0
    if not interactive():
        print(f"Install after SAFE verdict: {cmd}")
        return 0
    if not confirm_install("[SAFE] MCP scan passed."):
        print("Install skipped by user.")
        return 0
    selected = choose_install_tools()
    args = argparse.Namespace(package=package, version=version, name=None, override=[],
                              override_reason=None, bin=None, executable=None, secret=[],
                              accept=None, tools=selected, dry_run=False)
    import _skillspector
    try:
        (cmd_mcp_npm if kind == "npm" else cmd_mcp_pypi)(
            args, config=_skillspector.USER_CONFIG, env=os.environ, platform=sys.platform)
    except _mcp_locked.Refused as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return exc.code
    return 0


def offer_remote_mcp_install(name: str, url: str, dry_run: bool) -> None:
    cmd = " ".join([
        "python scripts/install_skill.py mcp-remote",
        f"--name {name}",
        f"--url {url}",
    ])
    if dry_run:
        print(f"Install after SAFE verdict: {cmd} --dry-run")
        return
    if not interactive():
        print(f"Install after SAFE verdict: {cmd}")
        return
    if not confirm_install("[SAFE] Remote MCP scan passed."):
        print("Install skipped by user.")
        return
    selected = choose_install_tools()
    install_mcp(name, {"url": url}, dry=False, selected=selected)


def offer_git_mcp_install(source: ResolvedSource, dry_run: bool) -> int:
    """After a SAFE Git source scan: the locked mcp-git install of this commit.
    Returns the exit code of the run: 0, or the refusal of a confirmed install."""
    if source.kind != "github" or not source.source_path or not source.install_hint:
        print("MCP source scan complete. Runtime sandbox and install command need "
              "an explicit launch command for this source.")
        return 0
    package, script = infer_python_project(source.source_path)
    if not package:
        print("MCP source scan complete. No Python package metadata found for "
              "a locked mcp-git install; provide an explicit launch command.")
        return 0
    from _mcp_uv import parse_git_url
    git_url = f"git+{source.install_hint}"
    try:
        parse_git_url(git_url)
    except _mcp_locked.Refused as exc:
        print(f"MCP source scan complete. Cannot offer a locked mcp-git install: {exc}")
        return 0
    name = mcp_name_from_package(package)
    parts = [
        "python scripts/install_skill.py mcp-git",
        f"--name {name}",
        f"--git-url {git_url}",
        f"--package {package}",
    ]
    if script:
        parts.append(f"--executable {script}")
    cmd = " ".join(parts)
    if dry_run:
        print(f"Install after SAFE verdict: {cmd} --dry-run")
        return 0
    if not interactive():
        print(f"Install after SAFE verdict: {cmd}")
        return 0
    if not confirm_install("[SAFE] Git-backed MCP source scan passed."):
        print("Install skipped by user.")
        return 0
    selected = choose_install_tools()
    try:
        install_mcp_git(name, git_url, package, dry=False, selected=selected,
                        executable=script, scanned_dir=source.repo_root or source.source_path)
    except _mcp_locked.Refused as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return exc.code
    return 0


def package_page_from_command(command: str) -> tuple[str, str] | None:
    try:
        parts = shlex.split(command, posix=True)
    except ValueError:
        return None
    if not parts:
        return None
    runner = Path(parts[0]).name.lower()
    args = parts[1:]
    if runner in {"npx", "npx.cmd"}:
        package = npm_package_from_args(args)
        if package:
            return "npm", f"https://www.npmjs.com/package/{package}"
    if runner in {"uvx", "uvx.exe"}:
        package = uvx_package_from_args(args)
        if package:
            return "pypi", f"https://pypi.org/project/{package}/"
    return None


def npm_package_from_args(args: list[str]) -> str | None:
    skip_next = False
    for arg in args:
        if skip_next:
            skip_next = False
            continue
        if arg in {"--package", "-p"}:
            skip_next = False
            continue
        if arg.startswith("-"):
            if arg in {"--userconfig", "--cache", "--prefix"}:
                skip_next = True
            continue
        return arg
    return None


def uvx_package_from_args(args: list[str]) -> str | None:
    for index, arg in enumerate(args):
        if arg == "--from":
            return args[index + 1] if index + 1 < len(args) else None
        if arg.startswith("--from="):
            return arg.partition("=")[2] or None
    skip_next = False
    for arg in args:
        if skip_next:
            skip_next = False
            continue
        if arg in {"--from"}:
            skip_next = True
            continue
        if arg.startswith("-"):
            continue
        return arg
    return None


def print_marketplace_candidate_summary(source: ResolvedSource) -> bool:
    source_urls = source.source_urls or source.urls or []
    remote_urls = source.remote_urls or []
    install_commands = source.install_commands or []
    has_candidate = bool(source_urls or remote_urls or install_commands)

    print("\n" + "=" * 60)
    if source_urls:
        print(f"Local/source install candidates discovered: {len(source_urls)}")
        print("These can be source-scanned by resolving the concrete URL:")
        for url in source_urls[:50]:
            print(f"  - {url}")
    if remote_urls:
        print(f"Remote MCP candidates discovered: {len(remote_urls)}")
        print("Remote HTTP/SSE MCPs have no local install files; run Cisco "
              "remote runtime scan against the concrete URL:")
        for url in remote_urls[:50]:
            print(f"  - python scripts/scan_mcp.py remote {url}")
    if install_commands:
        print(f"Install command candidates discovered: {len(install_commands)}")
        print("Derive a package/source scan from these commands before install; "
              "use --sandbox for runtime inspection:")
        for command in install_commands[:50]:
            print(f"  - {command}")
    if not has_candidate:
        print("[NO VERDICT] NO INSTALLABLE SOURCE -- marketplace/catalog page was "
              "read and scanned as text, but no concrete local package/source, "
              "remote MCP URL, or install command was discovered. This is not a "
              "verdict for the listed skill or MCP. Use a direct "
              "GitHub/archive/raw SKILL.md/npm/PyPI/remote MCP URL, or a "
              "marketplace page that exposes one.")
    else:
        print("Catalog text verdict is not a final security verdict for the "
              "listed MCP/skill. Scan one concrete candidate above before "
              "installing.")
    return has_candidate


def scan_marketplace_candidates(source: ResolvedSource, sandbox: bool,
                                max_candidates: int, dry_run: bool) -> int:
    source_urls = list(source.source_urls or source.urls or [])
    remote_urls = list(source.remote_urls or [])
    install_commands = list(source.install_commands or [])
    for command in install_commands:
        package_page = package_page_from_command(command)
        if package_page:
            _, url = package_page
            if url not in source_urls:
                source_urls.append(url)
    candidates = (
        [("source", item) for item in source_urls]
        + [("remote", item) for item in remote_urls]
        + [("command", item) for item in install_commands]
    )
    if not candidates:
        return 2

    print("\n" + "=" * 60)
    print(f"Scanning marketplace candidates: {min(len(candidates), max_candidates)} "
          f"of {len(candidates)}")
    worst = 0
    scanned = 0
    for kind, item in candidates:
        if scanned >= max_candidates:
            print(f"Skipped {len(candidates) - scanned} candidate(s) due to --max-candidates.")
            break
        scanned += 1
        print("\n" + "-" * 60)
        print(f"Candidate {scanned}: {kind} -> {item}")
        if kind == "source":
            rc = scan_candidate_source_url(item)
        elif kind == "remote":
            if not sandbox:
                print("[BLOCK] NO VERDICT -- discovered remote endpoint was not contacted. "
                      "Use --sandbox for explicit runtime inspection or scan the chosen remote URL directly.")
                worst = combine_verdicts(worst, 2)
                continue
            rc = run_remote(item)
            if rc == 0:
                offer_remote_mcp_install(mcp_name_from_url(item), item, dry_run=dry_run)
        else:
            rc = scan_install_command(item, sandbox=sandbox, dry_run=dry_run)
        worst = combine_verdicts(worst, rc)

    left_out = len(candidates) - scanned
    if left_out:
        worst = combine_verdicts(worst, 2)

    print("\n" + "=" * 60)
    if worst == 0:
        print("[SAFE] Marketplace candidate scan completed without blocking findings.")
    else:
        tag = "BLOCK" if worst == 1 else "NO VERDICT"
        print(f"[{tag}] One or more marketplace candidates failed or were incomplete "
              f"(worst exit {worst}).")
    return worst


def scan_candidate_source_url(url: str) -> int:
    with tempfile.TemporaryDirectory() as d:
        try:
            source = resolve_url(url, Path(d))
        except FetchError as e:
            print(f"[NO VERDICT] candidate fetch failed: {e}")
            return 2
        try:
            return scan_resolved(source, "auto", dry_run=True)
        except SystemExit as e:
            # A refusal inside one candidate (registry unreadable, version or hash
            # mismatch) ends that candidate only, so an earlier BLOCK still counts.
            rc = e.code if e.code in (1, 2) else 2
            print(f"[{'BLOCK' if rc == 1 else 'NO VERDICT'}] candidate scan stopped (exit {rc}).")
            return rc


def scan_install_command(command: str, sandbox: bool, dry_run: bool) -> int:
    print("Install command discovered; deriving source scan where possible.")
    package_page = package_page_from_command(command)
    rc = 2
    if package_page:
        _, url = package_page
        print(f"Derived package source: {url}")
        rc = scan_candidate_source_url(url)
    else:
        print("[WARN] Could not derive a source package from this command.")
    if sandbox:
        try:
            args = shlex.split(command, posix=True)
        except ValueError:
            print("[NO VERDICT] Could not parse install command for sandbox runtime scan.")
            return combine_verdicts(rc, 2)
        sandbox_rc = run_sandbox(args)
        rc = combine_verdicts(rc, sandbox_rc)
    else:
        print("[WARN] Runtime sandbox scan not run. Re-run with --sandbox for live MCP "
              "tool/prompt inspection.")
    if rc == 0:
        print("Use the pinned installation proposal from the derived package scan above. "
              "The catalog's original command may select different code or extra arguments.")
    return rc


def mcp_name_from_command(parts: list[str]) -> str:
    package = None
    runner = Path(parts[0]).name.lower()
    if runner in {"npx", "npx.cmd"}:
        package = npm_package_from_args(parts[1:])
    elif runner in {"uvx", "uvx.exe"}:
        package = uvx_package_from_args(parts[1:])
    return (package or Path(parts[0]).name).replace("/", "-").replace("@", "")


def mcp_name_from_package(package: str) -> str:
    return package.replace("/", "-").replace("@", "")


def mcp_name_from_url(url: str) -> str:
    parsed = urllib.parse.urlparse(url)
    parts = [p for p in parsed.path.strip("/").split("/") if p]
    stem = parts[-1] if parts else parsed.netloc
    if stem in {"mcp", "sse"}:
        stem = parts[-2] if len(parts) > 1 else parsed.netloc
    name = re_sub_non_name(stem or parsed.netloc)
    return name or "remote-mcp"


def re_sub_non_name(value: str) -> str:
    return "".join(ch if ch.isalnum() or ch in {"-", "_"} else "-" for ch in value).strip("-")


def persist_source(source: ResolvedSource, keep_source: Path | None) -> Path | None:
    if keep_source is None or source.source_path is None:
        return source.source_path
    target = keep_source.resolve()
    if target.exists():
        raise SystemExit(f"ERROR: --keep-source target already exists: {target}")
    if source.source_path.is_dir():
        shutil.copytree(source.source_path, target, symlinks=True)
    else:
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source.source_path, target)
    print(f"Persisted scanned source: {target}")
    return target


def run_dynamic_stage(ecosystem: str, pinned: str, enabled: bool) -> int:
    """Install analysis of exactly the version the static scan fetched."""
    if not enabled:
        return _skipped_dynamic_verdict()
    print("\n-- Dynamic install analysis (OpenSSF sandbox) --")
    return _dynamic.run(ecosystem, pinned)


def scan_resolved(source: ResolvedSource, kind: str, dry_run: bool,
                  keep_source: Path | None = None, sandbox: bool = False,
                  scan_candidates: bool = True, max_candidates: int = 10,
                  dynamic: bool = True) -> int:
    if kind in {"catalog", "markdown"}:
        # An explicit kind must not shrink a repo or directory to a README check.
        detected = classify_source(source)
        if detected not in {"catalog", "markdown", "file"}:
            print(f"[BLOCK] NO VERDICT -- --kind {kind} would check only the README "
                  f"of a {detected} source.")
            return 2
    if kind == "auto":
        kind = classify_source(source)
    stable_path = persist_source(source, keep_source)
    if stable_path is not None:
        source.source_path = stable_path
    print(f"Resolved source: {source.label or source.kind}")
    if source.pinned_ref:
        print(f"Pinned/source ref: {source.pinned_ref}")
    print(f"Detected type: {kind}")

    if source.kind == "pypi":
        meta: dict = {}
        with tempfile.TemporaryDirectory() as d:
            with registry_reachable(source.install_hint, "PyPI"):
                pinned = fetch_pypi(source.install_hint, Path(d), meta=meta, wheel=True)
            static_rc = run_mcp_static(Path(d))
        stages = (static_rc, package_age_verdict(meta), run_dynamic_stage("pypi", pinned, dynamic))
        rc = combine_verdicts(*stages)
        package, _, version = pinned.partition("==")
        record_receipt("pypi", package, version, meta, receipt_verdict(stages))
        if rc == 0:
            return offer_locked_mcp_install("pypi", package, version, dry_run)
        return rc

    if source.kind == "npm":
        meta = {}
        with tempfile.TemporaryDirectory() as d:
            with registry_reachable(source.install_hint, "npm"):
                pinned = fetch_npm(source.install_hint, Path(d), meta=meta)
            static_rc = run_mcp_static(Path(d))
        stages = (static_rc, package_age_verdict(meta), run_dynamic_stage("npm", pinned, dynamic))
        rc = combine_verdicts(*stages)
        package, _, version = pinned.rpartition("@")
        record_receipt("npm", package, version, meta, receipt_verdict(stages))
        if rc == 0:
            return offer_locked_mcp_install("npm", package, version, dry_run)
        return rc

    path = source.source_path
    if path is None:
        die(f"resolved source has no local path: {source}")

    if kind == "skill":
        rc = run_skill_static(path)
        if rc == 0:
            offer_skill_install(path, dry_run)
        return rc

    if kind == "skill-collection":
        worst = 0
        skills = find_skill_dirs(path)
        if not skills:
            print("[BLOCK] NO VERDICT -- no skill found in the skill collection.")
            return 2
        for d in skills:
            print(f"\n== {d} ==")
            worst = combine_verdicts(worst, run_skill_static(d))
        unscanned = files_outside_skills(path, skills)
        if unscanned:
            print("\n[BLOCK] NO VERDICT -- files outside the skill folders were not scanned:")
            for rel in unscanned[:20]:
                print(f"  {rel}")
            if len(unscanned) > 20:
                print(f"  ... and {len(unscanned) - 20} more")
            worst = combine_verdicts(worst, 2)
        print("\n" + "=" * 60)
        print(f"Scanned {len(skills)} skill(s). Worst verdict -> exit {worst} "
              f"({'all SAFE' if worst == 0 else 'BLOCK' if worst == 1 else 'NO VERDICT'}).")
        if worst == 0:
            print("Install concrete SAFE skill directories individually, for example:")
            if dry_run:
                print_skill_install_hint(skills[0], dry_run=True)
            elif interactive() and confirm_install("[SAFE] Skill collection scan passed."):
                selected = choose_install_tools()
                for skill_dir in skills:
                    install_skill(skill_dir, skill_dir.resolve().name,
                                  workspace_default(), dry=False, selected=selected)
            else:
                print_skill_install_hint(skills[0], dry_run=False)
        return worst

    if kind == "mcp-source":
        if source.kind != "github":
            rc = run_mcp_static(path)
        else:
            # uv builds a Git source from the whole checkout of the commit, and
            # a build backend can include files from outside the subdirectory,
            # so the scan and its receipt always cover the whole repository (F1).
            from _mcp_uv import git_scan_id, has_gitmodules
            repo_root = source.repo_root or path
            if has_gitmodules(p.name for p in repo_root.iterdir()):
                print("[BLOCK] NO VERDICT -- the repository has Git submodules (.gitmodules). "
                      "The GitHub archive does not contain them, but uv checks them out "
                      "for the build, so their code would run unscanned.")
                return 2
            if source.subpath:
                print(f"Scanning the whole repository, not only {source.subpath}: "
                      "uv builds from the whole checkout.")
            rc = run_mcp_static(repo_root)
            match = re.fullmatch(r"https://github\.com/([^/@]+)/([^/@]+)@([0-9a-f]{40})",
                                 (source.install_hint or "").partition("#")[0])
            if match:
                record_receipt("git", git_scan_id(match.group(1).lower(), match.group(2).lower()),
                               match.group(3), {"archive_sha256": source.archive_sha256}, rc)
        if rc == 0:
            return offer_git_mcp_install(source, dry_run)
        return rc

    if kind == "unknown":
        print("[BLOCK] NO VERDICT -- unsupported repo layout: no skill, no package "
              "manifest. A README-only check is not a verdict.")
        return 2

    if kind in {"catalog", "markdown", "file"}:
        rc = scan_catalog(path)
        if source.kind == "catalog":
            has_candidate = print_marketplace_candidate_summary(source)
            if not has_candidate:
                return 2
            if rc != 0:
                tag = "BLOCK" if rc == 1 else "NO VERDICT"
                print(f"[{tag}] Catalog scan did not end SAFE; candidate "
                      "scans and install prompts are skipped.")
                return rc
            if scan_candidates:
                candidate_rc = scan_marketplace_candidates(
                    source, sandbox=sandbox, max_candidates=max_candidates,
                    dry_run=dry_run
                )
                return combine_verdicts(rc, candidate_rc)
            print("\n[BLOCK] NO VERDICT -- --no-scan-candidates: the listed candidates "
                  "were NOT scanned, so only the listing text has a verdict:")
            for label, items in (
                ("source", source.source_urls or source.urls or []),
                ("remote MCP", source.remote_urls or []),
                ("install command", source.install_commands or []),
            ):
                for item in items:
                    print(f"  - unscanned {label} candidate: {item}")
            return combine_verdicts(rc, 2)
        return rc

    die(f"unsupported detected type: {kind}")
    return 2


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Resolve and scan a URL pointing to a skill, MCP, archive, or catalog."
    )
    parser.add_argument("url")
    parser.add_argument("--kind", choices=[
        "auto", "skill", "skill-collection", "mcp-source", "catalog", "markdown"
    ], default="auto")
    parser.add_argument("--dry-run", action="store_true",
                        help="print install command previews where applicable")
    parser.add_argument("--keep-source", type=Path, default=None,
                        help="copy the resolved pinned source to this path before scanning; "
                             "useful when you want to install the exact scanned source")
    parser.add_argument("--no-scan-candidates", action="store_true",
                        help="for marketplace/catalog pages, only scan the listing text and "
                             "print candidates instead of scanning them")
    parser.add_argument("--sandbox", action="store_true",
                        help="opt into runtime inspection of discovered remote MCPs and "
                             "live Cisco stdio scans in Docker for install commands")
    parser.add_argument("--no-dynamic", action="store_true",
                        help="skip the dynamic install analysis of PyPI/npm packages "
                             "(it needs Docker); the result is NO VERDICT "
                             "unless AGENT_GUARD_STATIC_ONLY=1")
    parser.add_argument("--max-candidates", type=int, default=10,
                        help="maximum marketplace candidates to scan automatically; "
                             "candidates left out give exit 2")
    args = parser.parse_args()

    with tempfile.TemporaryDirectory() as d:
        try:
            source = resolve_url(args.url, Path(d))
        except FetchError as e:
            die(f"{e}. Do NOT install; retry with a reachable source URL.")
        sys.exit(scan_resolved(source, args.kind, dry_run=args.dry_run,
                               keep_source=args.keep_source,
                               sandbox=args.sandbox,
                               scan_candidates=not args.no_scan_candidates,
                               max_candidates=args.max_candidates,
                               dynamic=not args.no_dynamic))


if __name__ == "__main__":
    import _console

    _console.utf8_stdio()
    main()

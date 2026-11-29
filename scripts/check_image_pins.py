#!/usr/bin/env python3
"""Report newer releases of the pinned images (scanners, MCP sandbox, analysis).

The images are pinned by digest in _pins.py and never follow a moving tag.
This check keeps the pins from freezing: it compares the pinned versions of
GuardDog, malcontent, the sandbox's uv and gVisor with the projects' GitHub
releases; Node.js and Python of the MCP sandbox and the Node.js, Debian, Go,
Ubuntu and Alpine of the dynamic analysis images with the latest patch and end
of life of their release line (endoflife.date); npm and the AWS CLI of the
analysis sandboxes with their own release sources. It says when a newer
release may be pinned (at least 7 days after publication) and reports [EOL]
when a line has ended or ends within 90 days. It changes nothing.

Usage:
  check_image_pins.py                          report; exit 0 = up to date,
                                               1 = newer release, 2 = check failed
  check_image_pins.py --actionable             the same, but a release still in
                                               its waiting time ([WAIT]) gives 0
  check_image_pins.py --malcontent-candidate V print the newest minimal build of
                                               Chainguard's malcontent image that
                                               carries version V and is at least
                                               7 days old (for the manual bump)

GuardDog bump: pin ghcr.io/datadog/guarddog:<version>@<digest of that tag>.
Chainguard rebuilds malcontent:latest daily; base-package rebuilds do not
trigger a report, only a new malcontent release does.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import io
import json
import re
import sys
import tarfile
import urllib.error
import urllib.request

import _exe

if __name__ == "__main__":
    # Before any import below can start a program (CWE-427).
    _exe.harden_environ()

import _pins
import _url_resolver

MIN_AGE = timedelta(days=7)
USER_AGENT = "agent-guard-check-image-pins"
# GitHub repo -> (display name, pinned version)
SCANNERS = {
    "DataDog/guarddog": ("GuardDog", _pins.GUARDDOG_VERSION),
    "chainguard-dev/malcontent": ("malcontent", _pins.MALCONTENT_VERSION),
    "astral-sh/uv": ("uv (MCP sandbox)", _pins.SANDBOX_UV),
    "google/gvisor": ("gVisor runsc (dynamic analysis)", _pins.DYNAMIC_GVISOR_VERSION),
}
# (endoflife.date product, display name, pinned version) of the runtimes and
# base images. Reported: a newer patch of the pinned line, and its end of life.
# A list: Node.js has two lines (MCP sandbox, dynamic analysis sandbox).
RUNTIMES = [
    ("nodejs", "Node.js (MCP sandbox)", _pins.SANDBOX_NODE),
    ("python", "Python (MCP sandbox)", _pins.SANDBOX_PYTHON),
    ("nodejs", "Node.js (dynamic sandbox)", _pins.ANALYSIS_NODE_VERSION),
    ("debian", "Debian (analysis image)", _pins.ANALYSIS_DEBIAN_VERSION),
    ("go", "Go (analysis image build)", _pins.ANALYSIS_GOLANG_VERSION),
    ("ubuntu", "Ubuntu (dynamic sandbox)", _pins.ANALYSIS_UBUNTU_VERSION),
    ("alpine-linux", "Alpine (static sandbox)", _pins.ANALYSIS_ALPINE_VERSION),
]
# Release line by product: the major version, or major.minor.
_LINE_PARTS = {"nodejs": 1, "debian": 1, "python": 2, "go": 2, "ubuntu": 2, "alpine-linux": 2}
# Tools inside the analysis sandboxes released outside GitHub releases:
# name -> (display name, pinned version); fetch_package_releases knows where.
PACKAGES = {
    "npm": ("npm (analysis sandboxes)", _pins.ANALYSIS_NPM_VERSION),
    "awscli": ("AWS CLI (dynamic sandbox)", _pins.ANALYSIS_AWSCLI_VERSION),
}
EOL_WARNING = timedelta(days=90)
# Packages that only the -dev variant (with a shell) carries.
DEV_ONLY_PACKAGES = ("busybox", "apk-tools", "bash")
_VERSION = re.compile(r"^(?:v|release-)?(\d+(?:\.\d+)*)$")


def parse_version(tag: str):
    m = _VERSION.match(tag or "")
    return tuple(int(p) for p in m.group(1).split(".")) if m else None


def _parse_time(value):
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


def newer_releases(pinned: str, releases: list, now: datetime) -> list:
    """Stable releases newer than `pinned`, newest first. A release without a
    readable publish date is reported but never eligible."""
    base = parse_version(pinned)
    if base is None:
        raise ValueError(f"pinned version {pinned!r} is not a plain version")
    found = []
    for r in releases:
        if r.get("draft") or r.get("prerelease"):
            continue
        version = parse_version(r.get("tag_name", ""))
        if version is None or version <= base:
            continue
        published = _parse_time(r.get("published_at"))
        eligible_from = published + MIN_AGE if published else None
        found.append({"version": ".".join(map(str, version)), "published": published,
                      "eligible_from": eligible_from,
                      "eligible": eligible_from is not None and eligible_from <= now})
    found.sort(key=lambda r: parse_version(r["version"]), reverse=True)
    return found


def _get_json(url: str, headers=None, timeout=30):
    req = _url_resolver.attach_github_auth(
        urllib.request.Request(url, headers={"User-Agent": USER_AGENT, **(headers or {})})
    )
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.load(r)


def fetch_releases(repo: str) -> list:
    return _get_json(f"https://api.github.com/repos/{repo}/releases?per_page=30",
                     {"Accept": "application/vnd.github+json"})


def runtime_line(product: str, version: str) -> str:
    """Release line endoflife.date files a version under: Node.js and Debian
    by major, Python, Go, Ubuntu and Alpine by major.minor."""
    if product not in _LINE_PARTS:
        raise ValueError(f"no release line rule for {product!r}")
    return ".".join(version.split(".")[:_LINE_PARTS[product]])


def fetch_line(product: str, line: str) -> dict:
    return _get_json(f"https://endoflife.date/api/v1/products/{product}/releases/{line}")["result"]


_GITHUB = {"Accept": "application/vnd.github+json"}


def fetch_package_releases(name: str) -> list:
    """Releases of a PACKAGES entry in the shape of GitHub releases (tag_name,
    published_at), only of the pinned major line and newer.

    npm: the registry's dist-tags `latest` and `next-<pinned major>`, dated by
    npm/cli's GitHub release of that version. AWS CLI v2 has no GitHub
    releases: the newest tags of aws/aws-cli, dated by their commit."""
    major = parse_version(PACKAGES[name][1])[0]
    if name == "npm":
        tags = _get_json("https://registry.npmjs.org/-/package/npm/dist-tags")
        versions = {tags.get("latest"), tags.get(f"next-{major}")} - {None}
        out = []
        for v in sorted(versions):
            if (parse_version(v) or (0,))[0] < major:
                continue
            r = _get_json(f"https://api.github.com/repos/npm/cli/releases/tags/v{v}", _GITHUB)
            out.append({"tag_name": v, "published_at": r.get("published_at"),
                        "prerelease": bool(r.get("prerelease")), "draft": bool(r.get("draft"))})
        return out
    if name == "awscli":
        tags = _get_json("https://api.github.com/repos/aws/aws-cli/tags?per_page=30", _GITHUB)
        pinned = parse_version(PACKAGES[name][1])
        newer = sorted((t for t in tags if (parse_version(t.get("name", "")) or (0,))[0] == major
                        and parse_version(t["name"]) > pinned),
                       key=lambda t: parse_version(t["name"]), reverse=True)[:10]
        out = []
        for t in newer:
            c = _get_json(f"https://api.github.com/repos/aws/aws-cli/commits/{t['commit']['sha']}",
                          _GITHUB)
            out.append({"tag_name": t["name"], "published_at": c["commit"]["committer"]["date"],
                        "prerelease": False, "draft": False})
        return out or [{"tag_name": PACKAGES[name][1], "published_at": None,
                        "prerelease": False, "draft": False}]
    raise ValueError(f"no release source for {name!r}")


def _day(value: str) -> datetime:
    return datetime.strptime(value, "%Y-%m-%d").replace(tzinfo=timezone.utc)


# Results of one entry: nothing to do, a release still in its waiting time,
# or something due now (a release past the wait, an end of life).
OK, WAIT, DUE = "ok", "wait", "due"


def check_runtime(name: str, product: str, pinned: str, info: dict, now: datetime) -> str:
    line = runtime_line(product, pinned)
    if info.get("name") != line:
        raise ValueError(f"answer is for line {info.get('name')!r}, not {line!r}")
    status = OK
    # Go names no end date until the release after next; isEol still counts.
    eol = _day(info["eolFrom"]) if info.get("eolFrom") is not None else None
    if info["isEol"] or (eol is not None and eol <= now):
        when = f" on {eol:%Y-%m-%d}" if eol else ""
        print(f"[EOL] {name} line {line} reached end of life{when}: "
              "move to a maintained line (scripts/_pins.py).")
        status = DUE
    elif eol is not None and eol - now <= EOL_WARNING:
        print(f"[EOL] {name} line {line} reaches end of life on {eol:%Y-%m-%d}: "
              "plan the move to a maintained line (scripts/_pins.py).")
        status = DUE
    latest = info["latest"]["name"]
    if parse_version(latest) is None or parse_version(pinned) is None:
        raise ValueError(f"unreadable version: latest {latest!r}, pinned {pinned!r}")
    if parse_version(latest) <= parse_version(pinned):
        if status == OK:
            print(f"[OK] {name} {pinned} is up to date.")
        return status
    published = _day(info["latest"]["date"])
    if published + MIN_AGE <= now:
        print(f"[UPDATE] {name} {latest} can be pinned (released {published:%Y-%m-%d}); "
              f"pinned is {pinned}.")
        return DUE
    print(f"[WAIT] {name} {latest} released {published:%Y-%m-%d}; can be pinned from "
          f"{published + MIN_AGE:%Y-%m-%d} (a security fix earlier, see scripts/_pins.py).")
    return status if status == DUE else WAIT


def _report_releases(name: str, pinned: str, releases: list, now: datetime) -> str:
    newer = newer_releases(pinned, releases, now)
    if not newer:
        print(f"[OK] {name} {pinned} is up to date.")
        return OK
    status = WAIT
    for r in newer:
        if r["eligible"]:
            print(f"[UPDATE] {name} {r['version']} can be pinned "
                  f"(released {r['published']:%Y-%m-%d}); pinned is {pinned}.")
            status = DUE
        elif r["eligible_from"]:
            print(f"[WAIT] {name} {r['version']} released {r['published']:%Y-%m-%d}; "
                  f"can be pinned from {r['eligible_from']:%Y-%m-%d %H:%M} UTC.")
        else:
            print(f"[WAIT] {name} {r['version']} has no readable release date; "
                  "check it by hand.")
    return status


def check(fetch=fetch_releases, now=None, fetch_line=fetch_line,
          fetch_package=fetch_package_releases, actionable=False) -> int:
    """0 = up to date, 1 = newer release or end of life, 2 = a check failed.
    With `actionable`, a release still in its waiting time is reported but
    does not give exit 1; only what is due now does."""
    now = now or datetime.now(timezone.utc)
    statuses, failed = [], False
    for product, name, pinned in RUNTIMES:
        try:
            statuses.append(check_runtime(name, product, pinned,
                                          fetch_line(product, runtime_line(product, pinned)), now))
        except Exception as e:  # noqa: BLE001 -- any failure is a failed check (exit 2)
            print(f"[ERROR] {name}: could not check the {product} release line: {e!r}")
            failed = True
    for repo, (name, pinned) in SCANNERS.items():
        try:
            statuses.append(_report_releases(name, pinned, fetch(repo), now))
        except Exception as e:  # noqa: BLE001 -- any failure is a failed check (exit 2)
            print(f"[ERROR] {name}: could not check releases of {repo}: {e!r}")
            failed = True
    for package, (name, pinned) in PACKAGES.items():
        try:
            statuses.append(_report_releases(name, pinned, fetch_package(package), now))
        except Exception as e:  # noqa: BLE001 -- any failure is a failed check (exit 2)
            print(f"[ERROR] {name}: could not check releases of {package}: {e!r}")
            failed = True
    if failed:
        return 2
    if DUE in statuses or (WAIT in statuses and not actionable):
        return 1
    return 0


def pick_malcontent_candidate(builds, version: str, now: datetime):
    """First build (newest first) that is at least MIN_AGE old, carries
    malcontent `version` and none of the -dev packages. `packages` may be a
    callable so that only the builds old enough are downloaded."""
    want = parse_version(version)
    for b in builds:
        if b["created"] > now - MIN_AGE:
            continue
        packages = b["packages"]() if callable(b["packages"]) else b["packages"]
        have = parse_version((packages.get("malcontent") or "").split("-r")[0])
        if have is None:
            continue
        if have < want:
            return None  # older builds only carry older versions
        if have == want and not any(p in packages for p in DEV_ONLY_PACKAGES):
            return b
    return None


# --- Chainguard registry (read-only; layers are read as data, never run) ---
_CGR = "https://cgr.dev/v2/chainguard/malcontent"
_INDEX = "application/vnd.oci.image.index.v1+json"
_MANIFEST = "application/vnd.oci.image.manifest.v1+json"
_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
# Above this share of unreadable builds the list is too incomplete to trust.
MAX_FAILED_SHARE = 0.1


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class _Registry:
    def __init__(self):
        self.token = _get_json("https://cgr.dev/token?scope=repository:chainguard/malcontent:pull")["token"]
        self.opener = urllib.request.build_opener(_NoRedirect)

    def manifest(self, ref: str, accept: str) -> dict:
        return _get_json(f"{_CGR}/manifests/{ref}",
                         {"Authorization": f"Bearer {self.token}", "Accept": accept})

    def blob(self, digest: str) -> bytes:
        # Blobs redirect to storage that rejects the registry token.
        req = urllib.request.Request(f"{_CGR}/blobs/{digest}", headers={
            "Authorization": f"Bearer {self.token}", "User-Agent": USER_AGENT})
        try:
            with self.opener.open(req, timeout=120) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            if e.code not in (301, 302, 303, 307, 308):
                raise
            location = e.headers.get("Location") or ""
            if not location.startswith("https://"):
                raise ValueError(f"unexpected blob redirect: {location[:80]!r}")
            with urllib.request.urlopen(location, timeout=120) as r:
                return r.read()

    def digests(self) -> list:
        # Every signed build keeps a cosign tag sha256-<digest>.sig.
        tags, last = [], None
        while True:
            url = f"{_CGR}/tags/list?n=1000" + (f"&last={last}" if last else "")
            page = _get_json(url, {"Authorization": f"Bearer {self.token}"}).get("tags") or []
            page = [t for t in page if t not in tags]
            if not page:
                break
            tags += page
            last = page[-1]
        found = {"sha256:" + t[len("sha256-"):-len(".sig")]
                 for t in tags if t.startswith("sha256-") and t.endswith(".sig")}
        return sorted(d for d in found if _DIGEST.match(d))

    def amd64(self, digest: str):
        index = self.manifest(digest, _INDEX)
        if index.get("mediaType") != _INDEX:
            return None
        entry = next((m for m in index.get("manifests", [])
                      if m.get("platform", {}).get("architecture") == "amd64"), None)
        return self.manifest(entry["digest"], _MANIFEST) if entry else None

    def created(self, manifest: dict):
        config = json.loads(self.blob(manifest["config"]["digest"]))
        # "2026-10-28T15:02:56Z", possibly with fractional seconds; UTC.
        return datetime.strptime(config["created"][:19], "%Y-%m-%dT%H:%M:%S").replace(
            tzinfo=timezone.utc)

    def packages(self, manifest: dict) -> dict:
        found = {}
        for layer in manifest["layers"]:
            with tarfile.open(fileobj=io.BytesIO(self.blob(layer["digest"])), mode="r:*") as t:
                for member in t.getmembers():
                    if member.isfile() and member.name.endswith("apk/db/installed"):
                        name = None
                        for line in t.extractfile(member).read().decode("utf-8", "replace").splitlines():
                            if line.startswith("P:"):
                                name = line[2:]
                            elif line.startswith("V:") and name:
                                found[name] = line[2:]
        return found


def malcontent_builds(reg):
    """All readable builds, newest first. Raises when too many builds could
    not be read: a gappy list could hide the right candidate."""
    failed = []

    def describe(digest):
        try:
            m = reg.amd64(digest)
            return (reg.created(m), digest, m) if m is not None else None
        except Exception as e:  # noqa: BLE001 -- counted below
            failed.append(e)
            return None

    digests = reg.digests()
    # ~2,000 signed builds with three small requests each: fetch in parallel.
    with ThreadPoolExecutor(max_workers=12) as pool:
        rows = [r for r in pool.map(describe, digests) if r]
    if not rows or len(failed) > MAX_FAILED_SHARE * len(digests):
        raise RuntimeError(f"{len(failed)} of {len(digests)} builds unreadable"
                           + (f", e.g. {failed[0]!r}" if failed else ""))
    rows.sort(key=lambda r: r[0], reverse=True)
    for created, digest, m in rows:
        yield {"created": created, "digest": digest,
               "packages": (lambda m=m: reg.packages(m))}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--malcontent-candidate", metavar="VERSION",
                    help="find the malcontent build to pin for VERSION")
    ap.add_argument("--actionable", action="store_true",
                    help="exit 1 only for what is due now ([UPDATE], [EOL]); "
                         "releases still in their waiting time ([WAIT]) give exit 0")
    args = ap.parse_args(argv)
    if not args.malcontent_candidate:
        return check(actionable=args.actionable)
    now = datetime.now(timezone.utc)
    try:
        build = pick_malcontent_candidate(malcontent_builds(_Registry()),
                                          args.malcontent_candidate, now)
    except Exception as e:  # noqa: BLE001 -- any failure is a failed lookup (exit 2)
        print(f"[ERROR] registry lookup failed: {e!r}")
        return 2
    if build is None:
        print(f"[WAIT] no minimal build of malcontent {args.malcontent_candidate} "
              f"that is at least {MIN_AGE.days} days old was found: the version "
              "is too new, or it does not exist (check the spelling).")
        return 1
    print(f"cgr.dev/chainguard/malcontent:latest@{build['digest']}  "
          f"(built {build['created']:%Y-%m-%d %H:%M} UTC)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

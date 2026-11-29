"""Single source for the scanner pins (SkillSpector, Cisco mcp-scanner, images).

setup.sh / setup.ps1 install exactly these commits (a test keeps them in sync);
the budget adapter and the installed-scanner tests compare against it. Bump
deliberately: the adapter patches SkillSpector internals and must be
re-verified against every new release.

The SkillSpector pin is the commit of the newest NVIDIA release tag that is at
least 7 days old; a main commit only for a fix no such release carries yet.
v2.13.7 (published 2026-11-24) is a deliberate exception to the 7 days: it is
the first release tag that is an ancestor of main (tag v2.13.7 = c323ad4), so
it carries every earlier main fix. The tags v2.13.1 to v2.13.6 sit on a branch
that diverged from main and lack most main fixes.
tests/test_pins.py checks on GitHub that the pin is the tag's commit and that
main contains it. It is installed from Git, never from the PyPI package
`skillspector`: OSV lists that name as malware campaign MAL-2026-6561.

v2.13.7 (c323ad4) carries every fix of the earlier main pins listed below and
adds #1148 (locked pyasn1, cryptography and pyjwt past published advisories),
#1127, #1118, #1130, #1161 (host Git templates stay out of URL scans), #1180,
#1183 and a large batch of parser corrections. The earlier main pins carried,
in order: concurrent TP4 batches (#731), the --remove flag reading (#697) and fewer
false parser limits behind AE1 (#627, #634, #661, #686). Since 532f67c it also
carries #704, #709, #737 (codex_cli disabled) and #738, plus the gemini provider
that signs in through Application Default Credentials. Since 2404212 it also
carries #779 (a command wrapper with no command is complete) and #810
(OpenCode keeps its internal plugins, so the ChatGPT OAuth login works without
a local shim). Since 54921c8 it also carries #855 (CLI prompts stay under the
input cap when large files are batched), #856 (security discovery shares the
LLM limiter) and #882 (code fence lines no longer merge shell lines). Since
9adb1a6 it also carries #872, #929 and #949 (a local matcher timeout no
longer stops later files). Since 6d0b7c8 it also carries #752 (info_stealer
needs a browser cookie-store path, so our corrected rule no longer applies),
#801 and #902 (fewer false parser limits from JavaScript template literals
and from backticks or apostrophes in prose), #947, #952 (locked npm
dependency contents), #955 and #957. Since e48d771 it also carries #814
(command lines inside a word that spans lines), #848 (PowerShell host syntax
no longer invents shell parse limits), #916 (locked dependencies past
published advisories), #1051 (one LLM batch admission shared across
analyzers) and #1048 (accounted refusals). Malformed LLM answers now get a
bounded field-by-field recovery; its calls go through the same patched
get_chat_model, and an unfinished recovery is reported as a partial
inspection, which still ends in no verdict. Since c816150 it also carries
#1077 (bounded token-gap compaction for mixed scripts), #1092 (an unforced
tool-call binding when a gateway rejects json_schema; it reuses the same
patched model, and a second rejection still ends the batch), #1027
(--exclude globs on Windows), #1087, #1095 (langgraph past
GHSA-3fx2-cqw9-xr3c), #980 (prompt token counting that never downloads a
vocabulary) and #1123. Since
#798 SkillSpector refuses --output on Windows, so reports are read from stdout.
"""
SKILLSPECTOR_VERSION = "2.13.7"
SKILLSPECTOR_REPO = "https://github.com/NVIDIA/SkillSpector"
SKILLSPECTOR_SHA = "c323ad4c43e3c8f2de051572cc25b2711d11e648"

# Cisco mcp-scanner (optional live MCP runtime check), pinned like SkillSpector
# to a commit on the official main branch. The newest PyPI release (4.8.7)
# still pins litellm==1.93.2, which carries published advisories
# (GHSA-7hp6-4w63-5g45, GHSA-g5ff-637f-6q2m). Main since #289 accepts any
# litellm>=1.93.2 (minus a few excluded versions) instead of pinning 1.93.2, so
# the setup adds litellm>=1.106.5 (past those advisories) and excludes the
# compromised 1.107.0 upload, independent of what the resolver would pick. A
# known vulnerability is the one case where we install ahead of an official
# release; move back to a PyPI release once one allows litellm>=1.106.5.
# 8c3cae1 is main of 2026-11-19 (package version 4.8.7).
CISCO_MCP_SCANNER_VERSION = "4.8.7"
CISCO_MCP_SCANNER_REPO = "https://github.com/cisco-ai-defense/mcp-scanner"
CISCO_MCP_SCANNER_SHA = "8c3cae130a12afb7b3abfe9c8a4e2a5e2b103735"
# Oldest commit the pin may move back to (the package version stays 4.8.7,
# so the floor is a commit; tests/test_pins.py checks it on GitHub).
CISCO_MCP_SCANNER_FLOOR_SHA = "8c3cae130a12afb7b3abfe9c8a4e2a5e2b103735"
CISCO_LITELLM_REQUIREMENT = "litellm>=1.106.5,!=1.107.0"

# Dependency window for every `uv tool install` in the setup scripts. A pinned
# commit fixes the scanner code, not its dependencies: `uv tool install git+...`
# resolves them fresh and ignores the project's uv.lock. --exclude-newer limits
# registry packages to files uploaded before this instant, so a release from
# the days before a setup run cannot slip in (git sources are not affected,
# hence the commit pins). It is a fixed date rather than "now minus 7 days" so
# a setup run is reproducible; raise it with every scanner pin bump, to a
# moment at least 7 days back (a test checks the 7 days).
UV_EXCLUDE_NEWER = "2026-11-20T00:00:00Z"

# Scanner images, pinned by digest. Docker runs the
# digest; the tag only keeps the line readable. GuardDog and malcontent carry
# their rules inside the image and fetch no signatures at run time, so a newer
# rule set only arrives with a new release. Never fall back to a moving tag:
# an unavailable digest ends in no verdict. Bump by hand once a newer release
# is at least 7 days old and the offline suite is green;
# scripts/check_image_pins.py reports newer releases and finds candidates.
#
# GuardDog 3.2.0 (released 2026-08-12): ghcr.io/datadog/guarddog:3.2.0, the
# build of DataDog's tag-release.yml that also carries :v3 and :latest.
GUARDDOG_VERSION = "3.2.0"
GUARDDOG_IMAGE = ("ghcr.io/datadog/guarddog:3.2.0@sha256:"
                  "3dbc783f65f508b95222101cb2cd84d1d5f3e3675e42d6f1329bb9b8a99c8998")
# malcontent 1.28.1 (released 2026-11-08): Chainguard's free registry only
# serves the daily rebuilt :latest, so the pin is one build of it (2026-11-08
# 20:26 UTC, the minimal variant without a shell), picked with the selection
# of `check_image_pins.py --malcontent-candidate 1.28.1` on 2026-11-15, about
# ten hours before the build turned 7 days old (bundled with the SkillSpector
# and Cisco environment bumps by the user's decision).
MALCONTENT_VERSION = "1.28.1"
MALCONTENT_IMAGE = ("cgr.dev/chainguard/malcontent:latest@sha256:"
                    "98734fbb8de4510ac4f5b6e820b74e38d5bd528884e579a2c44afa57aeba0fcf")

# Runtimes of the MCP sandbox image (scan_mcp.py), from official images pinned
# by digest. Pick a maintained line that MCP packages support and its latest
# patch, not the newest line (Python 3.14 over 3.15: same security fixes, wider
# package support; user, 2026-11-24). Docker Library rebuilds its tags daily, so
# a digest is the newest build of the version that is at least 2 days old
# (history: github.com/docker-library/repo-info, repos/<image>/remote/<tag>.md).
# check_image_pins.py reports new patches, uv releases and end of life;
# tests/test_sandbox_image.py checks the built image.
SANDBOX_NODE = "26.13.1"     # LTS, released 2026-11-10 (security release)
SANDBOX_NODE_IMAGE = ("node:26.13.1-trixie-slim@sha256:"
                      "e6bedef217677b276c591795e169840edd9096dbf13f29df8ef8d1856b8820bc")
SANDBOX_PYTHON = "3.14.10"   # released 2026-10-25
SANDBOX_PYTHON_IMAGE = ("python:3.14.10-slim-trixie@sha256:"
                        "9aaa474097d094040649f2162a627c0049b408f52138d980916788d80f04802f")
SANDBOX_UV = "0.13.9"        # released 2026-11-17, image attested by astral-sh/uv
SANDBOX_UV_IMAGE = ("ghcr.io/astral-sh/uv:0.13.9@sha256:"
                    "d3b601f0c7b118bc1753febf7c41cc80981df678445e0254284eecf84db79a7d")

# OpenSSF package-analysis (dynamic install analysis, scripts/_dynamic.py).
# Upstream rel-38 (2026-05-20) ships gVisor runsc 20260216.0, which is affected
# by CVE-2026-95702 (VFS UAF with code execution in the sentry, fixed in
# 20260831.0). We pin the base image by digest and build a thin local overlay
# that upgrades runsc from gVisor's signed APT repository to the newest release
# at least 7 days old. `analyze` names its inner sandbox images only by tag, so
# each run first pulls them by these digests, tags them as DYNAMIC_SANDBOX_TAG
# and starts `analyze -nopull` (digests of rel-38, checked 2026-11-28).
DYNAMIC_BASE_IMAGE = ("gcr.io/ossf-malware-analysis/analysis@sha256:"
                      "1f3104f3f0cfddeaf62f0952d663e129cb5efe38486766e676fb926fa84c4c27")
DYNAMIC_SANDBOX_TAG = "rel-38"
DYNAMIC_SANDBOX_IMAGES = {
    "dynamic-analysis": "sha256:d90cdfac786491580614b9cefd0d12223131528c476de331842336c145bef5a7",
    "static-analysis": "sha256:4090d93047421928630df0bd9a54ad38bdff681ff2cfb0dfd112f1d9ed1efdec",
}
DYNAMIC_GVISOR_VERSION = "20261116.0"  # release-20261116.0, published 2026-11-17

# Locally built analysis image (agent-guard#30): the build files in
# scripts/dynamic_image/ read these pins as build ARGs (_dynamic.build_args),
# so this is the only place for them. The image tag is a hash over the build
# files and these pins (_dynamic.analysis_image).
#
# Source: OpenSSF package-analysis rel-38 (tag rel-38, 2026-05-20, Apache-2.0)
# as GitHub's commit ZIP; a different checksum means no image and no verdict.
ANALYSIS_SOURCE_REPO = "ossf/package-analysis"
ANALYSIS_SOURCE_COMMIT = "98cd1130815a3b5fb1cac44661ef93fa16da6962"
ANALYSIS_SOURCE_ZIP_SHA256 = "de2090213b240268367f30372fc5fdf9e6c3089c3b5d4a970d4bc466d2aca3b5"
# Base images by digest, each with the release it carries; the build stops
# unless the image is that release (/etc/debian_version, /etc/os-release,
# /etc/alpine-release, `node --version`), and check_image_pins.py compares
# these versions with the newest ones. Debian 13 carries podman 5.4.2, netavark
# 1.14.0 and crun 1.21 from trixie/main. Go 1.27.4 (2026-11-10, security fixes)
# builds analyze/worker and the static analysis. buildpack-deps 24.04 and
# Alpine 3.24 are the bases of the two inner sandboxes (rel-38 uses the same
# lines).
ANALYSIS_DEBIAN_VERSION = "13.8"
ANALYSIS_DEBIAN_IMAGE = ("debian:13@sha256:"
                         "3cda3ca472ce45507a5109c6a3907093e24d9ae67d55954c9a07a45665dafba2")
ANALYSIS_GOLANG_VERSION = "1.27.4"
ANALYSIS_GOLANG_IMAGE = ("golang:1.27.4-trixie@sha256:"
                         "430985542100b871e108ccc00e8dcc5eef08ca14ee5825e98ebf563d8ffec4ee")
ANALYSIS_UBUNTU_VERSION = "24.04.5"
ANALYSIS_BUILDPACK_DEPS_IMAGE = ("buildpack-deps:24.04@sha256:"
                                 "924bf5a2e44d8ad64669df739cc3a7d331dfb0a5b41815f0ca71a4819a503e8a")
ANALYSIS_ALPINE_VERSION = "3.24.4"
ANALYSIS_ALPINE_IMAGE = ("alpine:3.24@sha256:"
                         "f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf")
# Node.js inside the dynamic sandbox, copied from the official image instead of
# nodesource's APT repository (whose key would be trusted for every repository).
# bookworm (glibc 2.36), never alpine (musl) or trixie (glibc 2.41): the
# binary has to run on Ubuntu 24.04 (glibc 2.39). 24.22.3 is a security release
# (2026-11-10, nodejs.org/dist/index.json); this digest was pushed 2026-11-24,
# younger than 7 days, taken because 24.22.2 has known vulnerabilities (node
# binary from 2026-11-11 inside).
ANALYSIS_NODE_VERSION = "24.22.3"
ANALYSIS_NODE_IMAGE = ("node:24.22.3-bookworm-slim@sha256:"
                       "873f586f3794f52281bd039bf02c048a0be08fde619338f9941bad1eb6b34530")
# gVisor's APT signing key, byte-identical with https://gvisor.dev/archive.key
# (scripts/dynamic_image/gvisor.key; checked 2026-11-28).
ANALYSIS_GVISOR_KEY_SHA256 = "757d2ebdf00cdc5661f88443e2bea848d3e2ded0780cbcd2d811be05e0c1d5dd"
# AWS CLI v2 inside the dynamic sandbox, as bait for credential stealers. A
# fixed release instead of the moving latest archive; the build stops before
# aws/install unless the archive matches. Raised when Grype reports a fix.
# 2.42.1 (tag 2026-11-21): PGP signature of the AWS CLI Team key
# FB5DB77FD5C118B80511ADA8A6310ACC4672475C valid, AMSI and VirusTotal clean,
# no OSV entry (checked 2026-11-29).
ANALYSIS_AWSCLI_VERSION = "2.42.1"
ANALYSIS_AWSCLI_SHA256 = "ff2631c32c5db291b099600f404bc493454ec66c125ff4604625da90480c1f47"
# npm in both inner sandboxes: the npm bundled with Node and Alpine carries
# packages with known vulnerabilities (Grype, 2026-11-29). npm 12 runs install
# scripts only when allowed; after any change the sample sharp@0.32.6 must
# still come out BLOCK (sandbox-dynamic.Dockerfile, dangerously-allow-all-scripts).
ANALYSIS_NPM_VERSION = "12.2.3"

# Lowest version each pinned tool may run with, and why. A version below its
# floor ends the scan with NO VERDICT at run time (_dynamic, _skillspector,
# _skills_cli), and tests/test_pins.py fails when a pin drops below it. Raise a
# floor with its reason; never lower one to make a pin fit.
VERSION_FLOORS = {
    "gvisor-runsc": ("20261116.0", "CVE-2026-95702 affects runsc before 20260831.0"),
    "skillspector": ("2.13.7", "first release tag on NVIDIA main; carries #1148 "
                               "(locked pyasn1, cryptography and pyjwt past advisories)"),
    "skills-cli": ("1.9.0", "VULN-16995 (symlinks dereferenced outside the skill, "
                            "fixed in 1.7.5) and deletions of agent directories before 1.8.0"),
}


def version_tuple(version) -> tuple:
    """'2.13.7', 'v2.13.7' or 'release-20261116.0' as a tuple of ints, compared
    numerically (so 2.9.0 < 2.13.7). Anything else raises ValueError."""
    text = str(version or "").strip()
    for prefix in ("release-", "v"):
        if text.startswith(prefix):
            text = text[len(prefix):]
    parts = text.split(".")
    if not text or not all(p.isdigit() for p in parts):
        raise ValueError(f"not a numeric version: {version!r}")
    return tuple(int(p) for p in parts)


def below_floor(tool: str, version) -> str | None:
    """None when `version` meets the floor of `tool`, else the reason to refuse.
    An unreadable version is refused too (fail closed)."""
    floor, reason = VERSION_FLOORS[tool]
    try:
        if version_tuple(version) >= version_tuple(floor):
            return None
    except ValueError:
        return f"{tool} version {version!r} is unreadable; at least {floor} is required ({reason})"
    return f"{tool} {version} is below the required {floor} ({reason})"

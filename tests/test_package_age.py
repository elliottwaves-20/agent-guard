"""Package age stage for npm and PyPI MCP scans (#48, Task 10a).

A package first published less than 30 days ago is a BLOCK with a receipt
(acceptable with --accept); an unreadable age is NO VERDICT without a receipt.
The age stage never short-cuts the static or dynamic stage, so a BLOCK receipt
only exists for code that was really scanned. Network and clock are fakes.
"""
import contextlib
import importlib
import io
import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
os.environ.setdefault("AGENT_GUARD_NO_USER_CONFIG", "1")
scan_mcp = importlib.import_module("scan_mcp")
scan_url = importlib.import_module("scan_url")
resolver = importlib.import_module("_url_resolver")
receipts = importlib.import_module("_mcp_receipts")
locked = importlib.import_module("_mcp_locked")
skillspector = importlib.import_module("_skillspector")

NOW = datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)


def iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def days_ago(n: float) -> datetime:
    return NOW - timedelta(days=n)


def age_of(meta: dict, now: datetime = NOW) -> tuple[int, str]:
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        rc = scan_mcp.package_age_verdict(meta, now=now)
    return rc, out.getvalue()


def npm_doc(created) -> dict:
    doc = {"dist-tags": {"latest": "1.0.0"}, "versions": {"1.0.0": {"dist": {
        "tarball": "https://registry.npmjs.org/x/-/x-1.0.0.tgz", "integrity": ""}}}}
    if created is not None:
        doc["time"] = {"created": created, "1.0.0": created}
    return doc


def pypi_info(releases: dict) -> dict:
    return {"info": {"version": "1.0.0"}, "releases": releases}


def pypi_file(uploaded) -> dict:
    f = {"packagetype": "sdist", "url": "https://files/x-1.0.0.tar.gz",
         "filename": "x-1.0.0.tar.gz"}
    if uploaded is not None:
        f["upload_time_iso_8601"] = uploaded
    return f


class AgeVerdict(unittest.TestCase):
    def test_29_days_is_a_block_that_names_age_and_rescan_date(self):
        rc, out = age_of({"first_published": days_ago(29), "latest_published": days_ago(29)})
        self.assertEqual(rc, 1, out)
        self.assertIn("first published 29 days ago", out)
        self.assertIn("2026-11-02", out)
        # 30 days after 2026-11-02 12:00 UTC is 2026-12-02 12:00, so the whole next day passes.
        self.assertIn("re-scan on or after 2026-12-03", out)
        self.assertIn("--accept", out)

    def test_rescan_date_at_midnight_is_that_day(self):
        first = datetime(2026, 11, 20, 0, 0, 0, tzinfo=timezone.utc)
        rc, out = age_of({"first_published": first, "latest_published": first})
        self.assertEqual(rc, 1)
        self.assertIn("re-scan on or after 2026-12-20", out)

    def test_exactly_30_days_and_older_is_safe(self):
        for n in (30, 31, 3000):
            with self.subTest(days=n):
                rc, out = age_of({"first_published": days_ago(n), "latest_published": days_ago(n)})
                self.assertEqual(rc, 0, out)
                self.assertIn(f"{n} days ago", out)

    def test_one_second_short_of_30_days_is_a_block(self):
        first = NOW - timedelta(days=30) + timedelta(seconds=1)
        self.assertEqual(age_of({"first_published": first, "latest_published": first})[0], 1)

    def test_unreadable_age_is_no_verdict(self):
        for meta in ({}, {"age_error": "the npm registry document has no time.created"},
                     {"first_published": days_ago(100)}):
            with self.subTest(meta=meta):
                rc, out = age_of(meta)
                self.assertEqual(rc, 2, out)
                self.assertIn("NO VERDICT", out)

    def test_a_publication_in_the_future_is_no_verdict(self):
        rc, out = age_of({"first_published": days_ago(100),
                          "latest_published": NOW + timedelta(minutes=5)})
        self.assertEqual(rc, 2, out)
        self.assertIn("future", out)

    def test_default_clock_is_utc_now(self):
        with patch.object(scan_mcp, "utc_now", return_value=NOW):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = scan_mcp.package_age_verdict(
                    {"first_published": days_ago(1), "latest_published": days_ago(1)})
        self.assertEqual(rc, 1)


class RegistryTimes(unittest.TestCase):
    def test_npm_reads_time_created_in_utc(self):
        first, latest = scan_mcp.npm_published(npm_doc("2026-11-02T14:00:00.000+02:00"))
        self.assertEqual(first, datetime(2026, 11, 2, 12, 0, tzinfo=timezone.utc))
        self.assertEqual(first.utcoffset(), timedelta(0))
        self.assertEqual(latest, first)

    def test_only_the_registry_timestamp_form_is_accepted(self):
        for good in ("2026-11-02T12:00:00Z", "2026-11-02T12:00:00.123Z",
                     "2026-11-02T12:00:00.123456Z", "2026-11-02T14:00:00+02:00"):
            with self.subTest(good=good):
                self.assertEqual(scan_mcp.npm_published(npm_doc(good))[0].year, 2026)
        for odd in ("20200101T000000Z", "2020-W01-1T00:00Z", "2020-01-01 00:00:00Z",
                    "2020-01-01T00:00:00+00:00:00.5", "2020-01-01T00Z",
                    "2020-01-01T00:00:00+05", "2020-01-01T00:00:00+0000",
                    "2020-01-01T00:00:00.1234567Z", " 2020-01-01T00:00:00Z",
                    "2020-01-01T00:00:00+00:99", "2020-01-01T00:00:00+00:60",
                    "2020-01-01T00:00:00+24:00", "2020-01-01T00:00:00-99:00"):
            with self.subTest(odd=odd), self.assertRaises(ValueError):
                scan_mcp.npm_published(npm_doc(odd))

    def test_npm_without_a_readable_created_raises(self):
        for created in (None, "", "yesterday", "2026-11-02T12:00:00", 1700000000):
            with self.subTest(created=created), self.assertRaises(ValueError):
                scan_mcp.npm_published(npm_doc(created))
        with self.assertRaises(ValueError):
            scan_mcp.npm_published({"time": "2026-11-02T12:00:00Z"})

    def test_pypi_takes_the_earliest_upload_over_all_versions(self):
        info = pypi_info({"0.1": [pypi_file(iso(days_ago(400)))],
                          "0.2": [],
                          "1.0.0": [pypi_file(iso(days_ago(5))), pypi_file(iso(days_ago(6)))]})
        first, latest = scan_mcp.pypi_published(info)
        self.assertEqual(first, days_ago(400))
        self.assertEqual(latest, days_ago(5))

    def test_pypi_skips_versions_whose_files_were_deleted(self):
        info = pypi_info({"0.1": [], "1.0.0": [pypi_file(iso(days_ago(40)))]})
        self.assertEqual(scan_mcp.pypi_published(info)[0], days_ago(40))

    def test_pypi_without_any_upload_date_raises(self):
        for releases in ({}, {"0.1": [], "1.0.0": []}):
            with self.subTest(releases=releases), self.assertRaises(ValueError):
                scan_mcp.pypi_published(pypi_info(releases))
        with self.assertRaises(ValueError):
            scan_mcp.pypi_published({"info": {}})

    def test_pypi_with_one_broken_timestamp_raises(self):
        for bad in (None, "", "garbage", "2026-01-01T00:00:00", 5):
            info = pypi_info({"0.1": [pypi_file(iso(days_ago(400)))],
                              "1.0.0": [pypi_file(bad)]})
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                scan_mcp.pypi_published(info)
        with self.assertRaises(ValueError):
            scan_mcp.pypi_published(pypi_info({"1.0.0": "not-a-list"}))


class FetchersKeepGoing(unittest.TestCase):
    """A missing or broken age field never stops the fetch: the static scan must
    still run so a malware BLOCK is not hidden behind exit 2."""

    def fetch_npm(self, doc):
        meta = {}
        with tempfile.TemporaryDirectory() as dest, \
                patch.object(scan_mcp, "http_json", lambda url: doc), \
                patch.object(scan_mcp, "http_bytes", lambda url: _tarball()), \
                contextlib.redirect_stdout(io.StringIO()):
            pinned = scan_mcp.fetch_npm("x@1.0.0", Path(dest), meta=meta)
        return pinned, meta

    def fetch_pypi(self, info):
        meta = {}
        with tempfile.TemporaryDirectory() as dest, \
                patch.object(scan_mcp, "http_json", lambda url: info), \
                patch.object(scan_mcp, "http_bytes", lambda url: _sdist()), \
                contextlib.redirect_stdout(io.StringIO()):
            pinned = scan_mcp.fetch_pypi("x==1.0.0", Path(dest), meta=meta)
        return pinned, meta

    def test_npm_records_the_age(self):
        pinned, meta = self.fetch_npm(npm_doc(iso(days_ago(50))))
        self.assertEqual(pinned, "x@1.0.0")
        self.assertEqual(meta["first_published"], days_ago(50))
        self.assertIn("archive_sha256", meta)

    def test_npm_without_time_records_the_error_and_fetches(self):
        pinned, meta = self.fetch_npm(npm_doc(None))
        self.assertEqual(pinned, "x@1.0.0")
        self.assertIn("age_error", meta)
        self.assertNotIn("first_published", meta)
        self.assertIn("archive_sha256", meta)

    def test_pypi_records_the_age(self):
        pinned, meta = self.fetch_pypi(pypi_info({"1.0.0": [pypi_file(iso(days_ago(70)))]}))
        self.assertEqual(pinned, "x==1.0.0")
        self.assertEqual(meta["first_published"], days_ago(70))

    def test_pypi_with_a_broken_timestamp_records_the_error_and_fetches(self):
        pinned, meta = self.fetch_pypi(pypi_info({"1.0.0": [pypi_file("2026-01-01T00:00:00")]}))
        self.assertEqual(pinned, "x==1.0.0")
        self.assertIn("age_error", meta)
        self.assertIn("archive_sha256", meta)


def _tarball() -> bytes:
    import tarfile
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        data = b"console.log(1);\n"
        info = tarfile.TarInfo("package/index.js")
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _sdist() -> bytes:
    import tarfile
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        data = b"print(1)\n"
        info = tarfile.TarInfo("x-1.0.0/x.py")
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


class ScanUrlStages(unittest.TestCase):
    """scan_resolved: stages = (static, age, dynamic), real receipts."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "mcp"

    def tearDown(self):
        self.tmp.cleanup()

    def scan(self, kind, *, age, static_rc=0, dynamic_rc=0, dynamic=True, static_only=False):
        spec, pinned = ("x@1.0.0", "x@1.0.0") if kind == "npm" else ("x==1.0.0", "x==1.0.0")
        fetch = "fetch_npm" if kind == "npm" else "fetch_pypi"

        def fake_fetch(hint, dest, meta=None, **kw):
            meta["archive_sha256"] = "a" * 64
            meta.update(age)
            return pinned

        env = {k: v for k, v in os.environ.items() if k != "AGENT_GUARD_STATIC_ONLY"}
        if static_only:
            env["AGENT_GUARD_STATIC_ONLY"] = "1"
        source = resolver.ResolvedSource(kind=kind, install_hint=spec, label=spec)
        out = io.StringIO()
        with patch.dict(os.environ, env, clear=True), \
                patch.dict(skillspector.USER_CONFIG, {"mcp": {"install_dir": str(self.root)}}), \
                patch.object(scan_url, fetch, side_effect=fake_fetch), \
                patch.object(scan_mcp, "utc_now", return_value=NOW), \
                patch.object(scan_url, "run_mcp_static", return_value=static_rc), \
                patch.object(scan_url._dynamic, "run", return_value=dynamic_rc) as run, \
                patch.object(scan_url, "offer_locked_mcp_install", return_value=0) as offer, \
                contextlib.redirect_stdout(out):
            rc = scan_url.scan_resolved(source, "auto", dry_run=True, dynamic=dynamic)
        return rc, out.getvalue(), run, offer

    def receipt(self, kind):
        path = receipts.receipt_path(self.root, kind, "x", "1.0.0")
        return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else None

    def young(self):
        return {"first_published": days_ago(29), "latest_published": days_ago(29)}

    def old(self):
        return {"first_published": days_ago(400), "latest_published": days_ago(3)}

    def test_young_package_is_block_with_receipt_after_full_scan(self):
        for kind in ("npm", "pypi"):
            with self.subTest(kind=kind):
                rc, out, run, offer = self.scan(kind, age=self.young())
                self.assertEqual(rc, 1, out)
                run.assert_called_once()  # no short cut before the dynamic stage
                offer.assert_not_called()
                self.assertIn("first published 29 days ago", out)
                self.assertEqual(self.receipt(kind)["verdict"], "BLOCK")

    def test_young_block_receipt_is_accepted_with_a_reason(self):
        self.scan("npm", age=self.young())
        env = {k: v for k, v in os.environ.items() if k != "AGENT_GUARD_STATIC_ONLY"}
        with patch.dict(os.environ, env, clear=True):
            with self.assertRaises(locked.Refused) as ctx:
                receipts.require_receipt(self.root, "npm", "x", "1.0.0", None)
            self.assertEqual(ctx.exception.code, 1)
            receipt, accepted = receipts.require_receipt(self.root, "npm", "x", "1.0.0",
                                                         "new package, reviewed by hand")
        self.assertEqual(receipt.verdict, "BLOCK")
        self.assertTrue(accepted)

    def test_old_package_is_safe_with_receipt(self):
        for kind in ("npm", "pypi"):
            with self.subTest(kind=kind):
                rc, out, run, offer = self.scan(kind, age=self.old())
                self.assertEqual(rc, 0, out)
                offer.assert_called_once()
                self.assertIn("400 days ago", out)
                self.assertEqual(self.receipt(kind)["verdict"], "SAFE")

    def test_unreadable_age_is_no_verdict_without_receipt(self):
        for kind in ("npm", "pypi"):
            for age in ({"age_error": "no time.created"}, {},
                        {"first_published": days_ago(400), "latest_published": NOW + timedelta(days=1)}):
                with self.subTest(kind=kind, age=age):
                    rc, out, run, offer = self.scan(kind, age=age)
                    self.assertEqual(rc, 2, out)
                    run.assert_called_once()
                    offer.assert_not_called()
                    self.assertIsNone(self.receipt(kind))

    def test_static_block_stays_visible_beside_an_unreadable_age(self):
        rc, out, run, offer = self.scan("npm", age={"age_error": "broken"}, static_rc=1)
        self.assertEqual(rc, 1, out)
        run.assert_called_once()
        self.assertIsNone(self.receipt("npm"))

    def test_no_dynamic_still_checks_the_age(self):
        rc, out, run, offer = self.scan("npm", age=self.young(), dynamic=False, static_only=True)
        self.assertEqual(rc, 1, out)
        run.assert_not_called()
        self.assertIn("first published 29 days ago", out)
        self.assertEqual(self.receipt("npm")["verdict"], "BLOCK")
        rc, out, run, offer = self.scan("pypi", age=self.old(), dynamic=False, static_only=True)
        self.assertEqual(rc, 0, out)

    def test_skills_and_git_sources_have_no_age_stage(self):
        with tempfile.TemporaryDirectory() as d:
            skill = Path(d) / "s"
            skill.mkdir()
            (skill / "SKILL.md").write_text("---\nname: s\ndescription: d\n---\n", encoding="utf-8")
            source = resolver.ResolvedSource(kind="local", source_path=skill, label="s")
            with patch.object(scan_url, "run_skill_static", return_value=0), \
                    patch.object(scan_url, "offer_skill_install"), \
                    patch.object(scan_url, "package_age_verdict") as age, \
                    contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(scan_url.scan_resolved(source, "skill", dry_run=True), 0)
            age.assert_not_called()
            mcp = Path(d) / "m"
            mcp.mkdir()
            (mcp / "pyproject.toml").write_text('[project]\nname = "m"\n', encoding="utf-8")
            source = resolver.ResolvedSource(kind="github", source_path=mcp, label="m",
                                             pinned_ref="0" * 40)
            with patch.object(scan_url, "run_mcp_static", return_value=0), \
                    patch.object(scan_url, "package_age_verdict") as age, \
                    patch.object(scan_url, "record_receipt"), \
                    contextlib.redirect_stdout(io.StringIO()):
                scan_url.scan_resolved(source, "mcp-source", dry_run=True)
            age.assert_not_called()


class ScanMcpDirect(unittest.TestCase):
    """scan_mcp.py npm/pypi gives the same verdicts as scan_url.py."""

    def main(self, argv, *, age, static_rc=0, dynamic_rc=0, static_only=False):
        fetch = "fetch_npm" if argv[1] == "npm" else "fetch_pypi"

        def fake_fetch(spec, dest, meta=None, **kw):
            meta.update(age)
            return spec

        env = {k: v for k, v in os.environ.items() if k != "AGENT_GUARD_STATIC_ONLY"}
        if static_only:
            env["AGENT_GUARD_STATIC_ONLY"] = "1"
        out = io.StringIO()
        with patch.dict(os.environ, env, clear=True), \
                patch.object(sys, "argv", argv), \
                patch.object(scan_mcp, fetch, side_effect=fake_fetch), \
                patch.object(scan_mcp, "utc_now", return_value=NOW), \
                patch.object(scan_mcp, "run_skillspector", return_value=static_rc), \
                patch.object(scan_mcp._dynamic, "run", return_value=dynamic_rc) as run, \
                contextlib.redirect_stdout(out):
            with self.assertRaises(SystemExit) as ctx:
                scan_mcp.main()
        return ctx.exception.code, out.getvalue(), run

    def test_young_is_block_after_the_dynamic_stage(self):
        for mode in ("npm", "pypi"):
            with self.subTest(mode=mode):
                rc, out, run = self.main(["scan_mcp.py", mode, "x"], age={
                    "first_published": days_ago(10), "latest_published": days_ago(10)})
                self.assertEqual(rc, 1, out)
                run.assert_called_once()
                self.assertIn("first published 10 days ago", out)

    def test_old_is_safe(self):
        rc, out, run = self.main(["scan_mcp.py", "npm", "x"], age={
            "first_published": days_ago(90), "latest_published": days_ago(90)})
        self.assertEqual(rc, 0, out)

    def test_unreadable_age_is_no_verdict_but_keeps_a_static_block(self):
        rc, out, _ = self.main(["scan_mcp.py", "pypi", "x"], age={"age_error": "x"})
        self.assertEqual(rc, 2, out)
        rc, out, _ = self.main(["scan_mcp.py", "pypi", "x"], age={"age_error": "x"}, static_rc=1)
        self.assertEqual(rc, 1, out)

    def test_no_dynamic_still_checks_the_age(self):
        rc, out, run = self.main(["scan_mcp.py", "npm", "x", "--no-dynamic"], age={
            "first_published": days_ago(1), "latest_published": days_ago(1)}, static_only=True)
        self.assertEqual(rc, 1, out)
        run.assert_not_called()


if __name__ == "__main__":
    unittest.main()

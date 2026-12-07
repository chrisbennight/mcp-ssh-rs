import copy
import json
import os
import pathlib
import subprocess
import tempfile
import tomllib
import unittest
from unittest import mock

import audit
from audit import findings, render, validate_report

LOCKFILE = {"package": [{"name": "rsa", "version": "0.10.0-rc.18"}, {"name": "wnaf", "version": "0.14.0"}]}
REPORT = {
    "database": {"advisory-count": 900},
    "lockfile": {"dependency-count": 2},
    "settings": {"target_arch": [], "target_os": [], "severity": None, "ignore": [],
                 "informational_warnings": ["unmaintained", "unsound", "notice"]},
    "vulnerabilities": {"found": True, "count": 1, "list": [{
        "advisory": {"id": "RUSTSEC-2000-0001", "title": "Timing | side channel"},
        "versions": {"patched": [">=1.0.1, <2.0.0", ">=2.0.3"]},
        "package": {"name": "rsa", "version": "0.10.0-rc.18"},
    }]},
    "warnings": {"yanked": [{"kind": "yanked", "advisory": None, "versions": None,
                             "package": {"name": "wnaf", "version": "0.14.0"}}]},
}


class AuditReportTests(unittest.TestCase):
    def test_findings_are_reported_without_failing(self):
        validate_report(REPORT, LOCKFILE)
        rows = findings(REPORT)
        self.assertEqual([row["kind"] for row in rows], ["vulnerability", "yanked"])
        summary = render(rows)
        self.assertIn("RUSTSEC-2000-0001", summary)
        self.assertIn("Timing \\| side channel", summary)
        self.assertIn("wnaf 0.14.0", summary)
        self.assertIn(">=1.0.1, <2.0.0 or >=2.0.3", summary)
        self.assertIn("No advisories", render([]))

    def test_an_audit_that_did_not_cover_this_lockfile_fails(self):
        broken = []
        for path, value in [(("database", "advisory-count"), 0),
                            (("lockfile", "dependency-count"), 1),
                            (("vulnerabilities", "list"), None),
                            (("vulnerabilities", "list"), []),
                            (("vulnerabilities", "count"), None),
                            (("vulnerabilities", "found"), False)]:
            report = copy.deepcopy(REPORT)
            report[path[0]][path[1]] = value
            broken.append(report)
        for key in ["settings", "warnings"]:
            report = copy.deepcopy(REPORT)
            del report[key]
            broken.append(report)
        stranger = copy.deepcopy(REPORT)
        stranger["warnings"]["yanked"][0]["package"]["version"] = "0.14.1"
        broken.append(stranger)
        for report in [None, {}, *broken]:
            with self.subTest(report=report), self.assertRaises(ValueError):
                validate_report(report, LOCKFILE)

    def test_settings_that_could_hide_advisories_fail(self):
        for key, value in [("ignore", ["RUSTSEC-2000-0001"]),
                           ("informational_warnings", ["unmaintained", "unsound"]),
                           ("severity", "high"),
                           ("target_arch", ["x86_64"]),
                           ("target_os", ["linux"]),
                           ("new_filter", True)]:
            report = copy.deepcopy(REPORT)
            report["settings"][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                validate_report(report, LOCKFILE)


class AuditEntryPointTests(unittest.TestCase):
    def test_findings_reach_the_job_summary_without_failing_the_job(self):
        lockfile = pathlib.Path(audit.__file__).resolve().parent.parent / "Cargo.lock"
        with lockfile.open("rb") as source:
            packages = tomllib.load(source)["package"]
        report = copy.deepcopy(REPORT)
        report["lockfile"]["dependency-count"] = len(packages)
        report["vulnerabilities"]["list"][0]["package"] = dict(packages[0])
        report["warnings"]["yanked"][0]["package"] = dict(packages[1])
        # cargo audit exits 1 when it finds vulnerabilities.
        scan = subprocess.CompletedProcess([], 1, stdout=json.dumps(report), stderr="")
        with tempfile.TemporaryDirectory() as directory:
            summary = pathlib.Path(directory) / "summary.md"
            with mock.patch.object(audit.subprocess, "run", return_value=scan), \
                    mock.patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": str(summary)}), \
                    mock.patch("sys.stdout"), mock.patch("sys.stderr"):
                self.assertEqual(audit.main(), 0)
            self.assertIn("RUSTSEC-2000-0001", summary.read_text())
        for incomplete in [subprocess.CompletedProcess([], 1, stdout="", stderr="error"),
                           subprocess.CompletedProcess([], 101, stdout=json.dumps(report), stderr="panic"),
                           subprocess.CompletedProcess([], 0, stdout=json.dumps(report), stderr="")]:
            with self.subTest(returncode=incomplete.returncode), \
                    mock.patch.object(audit.subprocess, "run", return_value=incomplete), \
                    mock.patch("sys.stdout"), mock.patch("sys.stderr"):
                self.assertEqual(audit.main(), 1)


if __name__ == "__main__":
    unittest.main()

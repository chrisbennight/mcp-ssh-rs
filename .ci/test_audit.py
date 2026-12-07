import copy
import unittest

from audit import findings, render, validate_report

LOCKFILE = {"package": [{"name": "rsa", "version": "0.10.0-rc.18"}, {"name": "wnaf", "version": "0.14.0"}]}
REPORT = {
    "database": {"advisory-count": 900},
    "lockfile": {"dependency-count": 2},
    "settings": {"ignore": [], "informational_warnings": ["unmaintained", "unsound", "notice"]},
    "vulnerabilities": {"found": True, "count": 1, "list": [{
        "advisory": {"id": "RUSTSEC-2000-0001", "title": "Timing | side channel"},
        "versions": {"patched": []},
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
        self.assertIn("No advisories", render([]))

    def test_an_audit_that_did_not_cover_this_lockfile_fails(self):
        broken = []
        for path, value in [(("database", "advisory-count"), 0),
                            (("lockfile", "dependency-count"), 1),
                            (("vulnerabilities", "list"), None),
                            (("vulnerabilities", "list"), []),
                            (("vulnerabilities", "count"), None)]:
            report = copy.deepcopy(REPORT)
            report[path[0]][path[1]] = value
            broken.append(report)
        for key in ["settings", "warnings"]:
            report = copy.deepcopy(REPORT)
            del report[key]
            broken.append(report)
        for report in [None, {}, *broken]:
            with self.subTest(report=report), self.assertRaises(ValueError):
                validate_report(report, LOCKFILE)

    def test_hidden_advisories_fail(self):
        report = copy.deepcopy(REPORT)
        report["settings"]["ignore"] = ["RUSTSEC-2000-0001"]
        quiet = copy.deepcopy(REPORT)
        quiet["settings"]["informational_warnings"] = ["notice"]
        for hidden in [report, quiet]:
            with self.subTest(settings=hidden["settings"]), self.assertRaises(ValueError):
                validate_report(hidden, LOCKFILE)


if __name__ == "__main__":
    unittest.main()

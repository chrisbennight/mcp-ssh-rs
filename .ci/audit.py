"""Report RustSec advisory findings for Cargo.lock.

Findings are reported in the job log and the GitHub job summary for a person
to decide on in the pull request or an issue. They do not fail the job. The
job fails only when the audit itself did not run against the current
lockfile, or when an advisory would be hidden from the report.
"""

import json
import os
import pathlib
import subprocess
import sys
import tomllib

# cargo-audit's default settings report every advisory for every platform.
# Any other configuration (ignored IDs, a minimum severity, platform filters,
# or fewer warning kinds) could hide findings from the person deciding on them.
DEFAULT_SETTINGS = {
    "target_arch": [],
    "target_os": [],
    "severity": None,
    "ignore": [],
    "informational_warnings": ["notice", "unmaintained", "unsound"],
}


def validate_report(report, lockfile):
    """Refuse a report that is not a complete audit of this lockfile."""
    if not isinstance(report, dict):
        raise ValueError("cargo audit did not produce a JSON report")
    advisories = report.get("database", {}).get("advisory-count")
    if not isinstance(advisories, int) or advisories <= 0:
        raise ValueError("cargo audit did not load the advisory database")
    expected = len(lockfile.get("package", []))
    audited = report.get("lockfile", {}).get("dependency-count")
    if audited != expected:
        raise ValueError(
            f"cargo audit checked {audited} packages, but Cargo.lock lists {expected}"
        )
    settings = report.get("settings")
    if isinstance(settings, dict) and isinstance(settings.get("informational_warnings"), list):
        settings = settings | {"informational_warnings": sorted(settings["informational_warnings"])}
    if settings != DEFAULT_SETTINGS:
        raise ValueError("cargo audit settings differ from its defaults and could hide advisories")
    warnings = report.get("warnings")
    if not isinstance(warnings, dict) or not all(isinstance(entries, list) for entries in warnings.values()):
        raise ValueError("cargo audit report has no warning lists")
    vulnerabilities = report.get("vulnerabilities", {})
    listed = vulnerabilities.get("list")
    if (not isinstance(listed, list) or vulnerabilities.get("count") != len(listed)
            or vulnerabilities.get("found") is not bool(listed)):
        raise ValueError("cargo audit report does not list every vulnerability it counted")
    locked = {(package.get("name"), package.get("version")) for package in lockfile.get("package", [])}
    entries = listed + [entry for group in warnings.values() for entry in group]
    for entry in entries:
        package = (entry or {}).get("package") or {}
        if (package.get("name"), package.get("version")) not in locked:
            raise ValueError("cargo audit reported a package that is not in Cargo.lock")


def findings(report):
    """Return one row per vulnerability or warning in the report."""
    rows = []
    entries = [("vulnerability", entry) for entry in report["vulnerabilities"]["list"]]
    for kind, warnings in sorted(report["warnings"].items()):
        entries.extend((kind, entry) for entry in warnings)
    for kind, entry in entries:
        package = entry.get("package") or {}
        advisory = entry.get("advisory") or {}
        rows.append({
            "kind": kind,
            "id": advisory.get("id", "-"),
            "package": f"{package.get('name', '?')} {package.get('version', '?')}",
            "title": advisory.get("title", "Yanked release" if kind == "yanked" else "-"),
            "patched": " or ".join((entry.get("versions") or {}).get("patched") or []) or "none",
        })
    return rows


def render(rows):
    """Render findings as Markdown for the log and the job summary."""
    lines = ["## RustSec advisory audit", ""]
    if not rows:
        lines.append("No advisories or warnings were reported for `Cargo.lock`.")
        return "\n".join(lines) + "\n"
    lines += [
        "These findings do not fail CI. Decide on each one in the pull request or an issue.",
        "",
        "| Kind | Advisory | Package | Title | Patched versions |",
        "| --- | --- | --- | --- | --- |",
    ]
    for row in rows:
        cells = [row[key].replace("|", "\\|") for key in ("kind", "id", "package", "title", "patched")]
        lines.append("| " + " | ".join(cells) + " |")
    return "\n".join(lines) + "\n"


def main():
    root = pathlib.Path(__file__).resolve().parent.parent
    with (root / "Cargo.lock").open("rb") as source:
        lockfile = tomllib.load(source)
    result = subprocess.run(
        ["cargo", "audit", "--json", "--file", "Cargo.lock"],
        cwd=root,
        capture_output=True,
        text=True,
        check=False,
    )
    sys.stderr.write(result.stderr)
    try:
        report = json.loads(result.stdout)
        validate_report(report, lockfile)
        # cargo audit exits 1 when it finds vulnerabilities and 0 when it finds
        # none; any other status means the scan itself went wrong.
        expected = 1 if report["vulnerabilities"]["list"] else 0
        if result.returncode != expected:
            raise ValueError(f"cargo audit exited {result.returncode}, expected {expected}")
    except ValueError as error:
        print(f"Advisory audit did not complete (exit {result.returncode}): {error}", file=sys.stderr)
        return 1
    summary = render(findings(report))
    print(summary)
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as output:
            output.write(summary)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

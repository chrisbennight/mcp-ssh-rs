"""Run the shell steps that move image tags, with stand-ins for the registry and GitHub."""

import os
from pathlib import Path
import subprocess
import tempfile
import textwrap
import unittest

ROOT = Path(__file__).resolve().parents[1]
COMMIT = "a" * 40
DIGEST = "sha256:" + "1" * 64
OTHER = "sha256:" + "2" * 64

# Each file in $STATE/tags holds the digest that tag names.
DOCKER = """#!/bin/sh
case "$1 $2 $3" in
  "buildx imagetools inspect")
    tag="$STATE/tags/${4##*:}"
    if [ -f "$STATE/registry-down" ]; then echo "connection refused" >&2; exit 1; fi
    if [ -f "$STATE/unreadable/${4##*:}" ]; then
      echo "ERROR: $4: not found" >&2; echo "ERROR: connection refused" >&2; exit 1
    fi
    if [ ! -f "$tag" ]; then echo "ERROR: $4: not found" >&2; exit 1; fi
    cat "$tag" ;;
  "buildx imagetools create") echo "$*" >> "$STATE/created" ;;
  "image inspect --format") case "$4" in *revision*) cat "$STATE/identity" ;; esac ;;
  "login "*|"pull "*|"build "*|"tag "*|"push "*) echo "$1" >> "$STATE/prepared" ;;
esac
"""
GH = """#!/bin/sh
query="repos/$GITHUB_REPOSITORY/actions/workflows/ci.yml/runs?head_sha=$GITHUB_SHA&branch=main"
[ "$1 $2 $3" = "api $query --jq" ] || exit 1
[ "$4" = '[.workflow_runs[] | select(.event != "pull_request")][0].conclusion' ] || exit 1
cat "$STATE/newest-run"
"""


def step_script(workflow, name):
    text = (ROOT / ".github/workflows" / workflow).read_text()
    step = text.split("      - name: " + name + "\n", 1)[1].split("\n      - ", 1)[0]
    return textwrap.dedent(step.split("        run: |\n", 1)[1])


class WorkflowStepTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.state = Path(directory.name)
        (self.state / "tags").mkdir()
        (self.state / "bin").mkdir()
        (self.state / "unreadable").mkdir()
        for name, source in {"docker": DOCKER, "gh": GH, "python3": "#!/bin/sh\n"}.items():
            (self.state / "bin" / name).write_text(source)
            (self.state / "bin" / name).chmod(0o755)

    def run_step(self, workflow, name, **environment):
        # The runner uses these options for a step without an explicit shell.
        # An old bash lacks ${VALUE,,}; the repository name here is already lower case.
        script = step_script(workflow, name).replace("${GITHUB_REPOSITORY,,}", "${GITHUB_REPOSITORY}")
        return subprocess.run(
            ["bash", "-e", "-c", script], cwd=self.state, capture_output=True, text=True, check=False,
            env={"PATH": f"{self.state / 'bin'}:{os.environ['PATH']}", "STATE": str(self.state),
                 "GITHUB_REPOSITORY": "chrisbennight/mcp-ssh-rs", "GITHUB_SHA": COMMIT, "GITHUB_REF_NAME": "v1.2.3",
                 "GITHUB_ACTOR": "synthetic", "GHCR_TOKEN": "synthetic", **environment})

    def created(self):
        log = self.state / "created"
        return log.read_text().splitlines() if log.exists() else []

    def release(self, *, run="success", image=DIGEST, version=None):
        (self.state / "newest-run").write_text(run)
        for tag, digest in {"sha-" + COMMIT: image, "v1.2.3": version}.items():
            if digest:
                (self.state / "tags" / tag).write_text(digest)
        return self.run_step("release.yml", "Add the version to the published image")

    def test_a_version_names_the_image_main_published(self):
        for version in (None, DIGEST):
            with self.subTest(version=version):
                result = self.release(version=version)
                self.assertEqual(result.returncode, 0, result.stderr)
                image = "ghcr.io/chrisbennight/mcp-ssh-rs"
                self.assertEqual(self.created().pop(),
                                 f"buildx imagetools create --prefer-index=false --tag {image}:v1.2.3 {image}@{DIGEST}")

    def test_a_version_needs_a_successful_run_on_main(self):
        for run in ("failure", "null", ""):
            with self.subTest(run=run):
                self.assertNotEqual(self.release(run=run).returncode, 0)
                self.assertEqual(self.created(), [])

    def test_a_version_needs_a_published_image(self):
        self.assertNotEqual(self.release(image=None).returncode, 0)
        self.assertEqual(self.created(), [])

    def test_a_version_is_not_written_when_the_lookup_is_uncertain(self):
        (self.state / "unreadable/v1.2.3").touch()
        self.assertNotEqual(self.release().returncode, 0)
        self.assertEqual(self.created(), [])

    def test_a_version_never_moves_to_another_image(self):
        self.assertNotEqual(self.release(version=OTHER).returncode, 0)
        self.assertEqual(self.created(), [])

    def commands(self, name, **environment):
        (self.state / "prepared").unlink(missing_ok=True)
        result = self.run_step("ci.yml", name, GITHUB_ENV=str(self.state / "env"), **environment)
        log = self.state / "prepared"
        return result, log.read_text().split() if log.exists() else []

    def test_a_commit_is_built_once(self):
        result, commands = self.commands("Build the publication candidate")
        self.assertEqual((result.returncode, commands), (0, ["login", "build"]))
        self.assertFalse((self.state / "env").exists())
        (self.state / "tags" / ("sha-" + COMMIT)).write_text(DIGEST)
        result, commands = self.commands("Build the publication candidate")
        self.assertEqual((result.returncode, commands), (0, ["login", "pull", "tag"]))
        self.assertEqual((self.state / "env").read_text(), "PUBLISHED=true\n")

    def test_nothing_is_built_when_the_registry_cannot_be_read(self):
        (self.state / "registry-down").touch()
        result, commands = self.commands("Build the publication candidate")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(commands, ["login"])

    def test_an_image_of_another_commit_or_platform_is_refused(self):
        for identity in ("linux/amd64 " + "b" * 40, "linux/arm64 " + COMMIT, "linux/amd64 "):
            with self.subTest(identity=identity):
                (self.state / "identity").write_text(identity)
                result, _ = self.commands("Publish to GHCR and verify the image", PUBLISHED="true")
                self.assertNotEqual(result.returncode, 0)

    def test_an_existing_image_is_not_pushed_again(self):
        (self.state / "identity").write_text("linux/amd64 " + COMMIT)
        for published, expected in (("", ["login", "tag", "push", "pull"]), ("true", ["login", "pull"])):
            with self.subTest(published=published):
                result, commands = self.commands("Publish to GHCR and verify the image", PUBLISHED=published)
                self.assertEqual((result.returncode, commands), (0, expected), result.stderr)


if __name__ == "__main__":
    unittest.main()

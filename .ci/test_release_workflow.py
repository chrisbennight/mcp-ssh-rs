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
    if [ ! -f "$tag" ]; then echo "$4: not found" >&2; exit 1; fi
    cat "$tag" ;;
  "buildx imagetools create") echo "$*" >> "$STATE/created" ;;
esac
"""
GH = """#!/bin/sh
cat "$STATE/successful-runs"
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
        for name, source in {"docker": DOCKER, "gh": GH}.items():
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

    def release(self, *, runs="1", image=DIGEST, version=None):
        (self.state / "successful-runs").write_text(runs)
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
        self.assertNotEqual(self.release(runs="0").returncode, 0)
        self.assertEqual(self.created(), [])

    def test_a_version_needs_a_published_image(self):
        self.assertNotEqual(self.release(image=None).returncode, 0)
        self.assertEqual(self.created(), [])

    def test_a_version_never_moves_to_another_image(self):
        self.assertNotEqual(self.release(version=OTHER).returncode, 0)
        self.assertEqual(self.created(), [])


if __name__ == "__main__":
    unittest.main()

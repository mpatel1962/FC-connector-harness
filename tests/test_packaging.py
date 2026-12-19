"""Packaging: exact pins, a dependency-free core, a hash-locked closure, and a CI that runs on push,
pull request and manual dispatch."""

from __future__ import annotations

import importlib.metadata
import json
import re
import shutil
import subprocess
import tempfile
import tomllib
import unittest
from pathlib import Path

from ._support import ROOT, published_files

# guard.yml, R1.5 (round 3) and R1.23: the only exempt names.
GUARD_EXEMPT_RULE = (
    "def exempt:\n"
    "              . as $raw\n"
    "              | ascii_downcase as $p\n"
    '              | ((($p | contains("/")) | not) and ($p | endswith(".md")))\n'
    '              or ($raw | startswith("src/connector_harness/") and endswith(".py")\n'
    '                  and (any(split("/")[]; . == "__pycache__") | not));\n'
)
# (changed name, previous name or None, names the guard's jq program reports as protected).
GUARD_CASES = (
    ("tests/test_read_only_scan.py", None, ("tests/test_read_only_scan.py",)),  # example 10
    ("README.md", None, ()),                                                    # example 12
    ("Notes.MD", None, ()),                                                     # top-level .md, case folded
    ("tests/test_000_helpers.py", None, ("tests/test_000_helpers.py",)),        # example 19
    ("tests/_support.py", None, ("tests/_support.py",)),                        # example 20
    ("SRC/Connector_Harness/x.py", None, ("SRC/Connector_Harness/x.py",)),      # example 24
    ("unittest/__main__.py", None, ("unittest/__main__.py",)),                  # example 25
    ("docs/notes.md", None, ("docs/notes.md",)),                                # item 27: a top-level directory
    ("src/connector_harness/__pycache__/x.py", None,
     ("src/connector_harness/__pycache__/x.py",)),                              # item 27
    ("src/connector_harness/s7.py", None, ()),
    ("src/connector_harness/S7.PY", None, ("src/connector_harness/S7.PY",)),
    ("src/connector_harness/py.typed", None, ("src/connector_harness/py.typed",)),
    ("src/other.py", None, ("src/other.py",)),
    (".github/workflows/guard.yml", None, (".github/workflows/guard.yml",)),
    ("pyproject.toml", None, ("pyproject.toml",)),
    ("requirements-lock.txt", None, ("requirements-lock.txt",)),
    ("requirements-build.txt", None, ("requirements-build.txt",)),
    (".gitignore", None, (".gitignore",)),
    ("guide.md", "tests/test_wording.py", ("tests/test_wording.py",)),          # item 14: the old name counts
    ("src/connector_harness/x.py", "tests/x.py", ("tests/x.py",)),              # item 14: out of tests/
)

PINS = {
    "enip": {"pycomm3": "1.2.16"},
    "s7": {"python-snap7": "1.4.1"},
    "opcua": {"asyncua": "1.1.8"},
    "rws": {"httpx": "0.28.1", "defusedxml": "0.7.1"},
}
LOCK_LINE = re.compile(r"^([A-Za-z0-9_.\-]+)==([A-Za-z0-9_.\-]+)( ; python_version < \"3\.12\")? \\$")
# Locked only for Python < 3.12 (asyncua needs it there); published as a source archive.
MARKED = {"wait-for2": "0.3.2"}
HASH_LINE = re.compile(r"^    --hash=sha256:([0-9a-f]{64})( \\)?$")


def canonical(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


# The build tool lock (requirements-build.txt): one entry, one hash.
BUILD_PIN = ("setuptools", "84.2.1")
BUILD_HASH = "ca140b45d5325a9478f880e351484f62fef15f336462e449ca0c03c873d589c2"
# The three install steps, in order, each with its flags.
CI_INSTALLS = (
    "python -m pip install --require-hashes --no-deps -r requirements-build.txt",
    "python -m pip install --require-hashes --no-deps --no-build-isolation -r requirements-lock.txt",
    "python -m pip install --no-deps --no-build-isolation .",
)
PIP_INSTALL = re.compile(r"\bpip3?\s+install\b")
RUN_KEY = re.compile(r"^(\s*(?:-\s+)?)run:\s*(.*)$")


def run_commands(workflow: str) -> list:
    """Every shell command of every ``run:`` step, single-line or block (``|`` or ``>``).

    Backslash continuations are joined; ``&&``, ``||`` and ``;`` split one line into commands."""
    lines = workflow.splitlines()
    logical = []
    index = 0
    while index < len(lines):
        match = RUN_KEY.match(lines[index])
        index += 1
        if not match:
            continue
        first = match.group(2).strip()
        if first and first[0] not in "|>":
            logical.append(first)
            continue
        column = len(match.group(1))  # block lines are indented past the run key
        pending = ""
        while index < len(lines) and (not lines[index].strip()
                                      or len(lines[index]) - len(lines[index].lstrip()) > column):
            text = lines[index].strip()
            index += 1
            if text.endswith("\\"):
                pending += text[:-1].rstrip() + " "
                continue
            if pending + text:
                logical.append(pending + text)
            pending = ""
        if pending.strip():
            logical.append(pending.strip())
    return [part.strip() for line in logical for part in re.split(r"&&|\|\||;", line) if part.strip()]


def pip_installs(workflow: str) -> list:
    """The ``pip install`` commands of a workflow's run steps, in order."""
    return [command for command in run_commands(workflow) if PIP_INSTALL.search(command)]


def readme_hash_checked_commands() -> list:
    """The lines of the README code block that follows the hash-checked install sentence."""
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    match = re.search(r"every dependency hash-checked instead.*?\n```\n(.*?)\n```\n", readme, re.S)
    if match is None:
        raise AssertionError("README: no hash-checked install block")
    return match.group(1).splitlines()


def read_lock(name: str = "requirements-lock.txt") -> dict:
    entries: dict = {}
    current = None
    for line in (ROOT / name).read_text(encoding="utf-8").splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        match = LOCK_LINE.match(line)
        if match:
            current = canonical(match.group(1))
            entries[current] = {"version": match.group(2), "hashes": [], "marker": bool(match.group(3))}
            continue
        match = HASH_LINE.match(line)
        if match and current:
            entries[current]["hashes"].append(match.group(1))
            continue
        raise AssertionError(f"unexpected lock line: {line!r}")
    return entries


class PackagingTest(unittest.TestCase):
    def setUp(self):
        self.project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))

    def test_metadata(self):
        project = self.project["project"]
        self.assertEqual(project["name"], "connector-harness")
        self.assertEqual(project["version"], "0.1.3")
        self.assertEqual(project["license"], "Apache-2.0")
        self.assertEqual(self.project["build-system"]["build-backend"], "setuptools.build_meta")

    def test_ce130_r5_documented_bounds(self):
        text = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("connect_timeout + read_timeout * N + 2", text)
        self.assertIn("total header time has no limit", text)
        self.assertIn("one more `read_timeout`", text)
        self.assertIn("worker thread after its budget has no upper limit", text)
        self.assertIn("phstate=absent", text)
        self.assertIn("signal state not reported", text)
        self.assertNotIn("hard", text.split("## Timeouts and polling")[1].split("## Address grammars")[0])

    def test_ce130_f6_abb_section_states_the_list_exception_and_the_cookie_scope(self):
        text = (ROOT / "README.md").read_text(encoding="utf-8")
        abb = " ".join(text.split("### ABB Robot Web Services")[1].split("\n## ")[0].split())
        # R2 rule 6: the exception to "a name not in the list is missing".
        sentence = abb.split("A name that is not in a list that ended with no `next` relation is `missing`")[1]
        self.assertTrue(sentence.startswith(", except when a list row repeats `name`:"), sentence[:80])
        self.assertIn('each name in that row and each requested name that no row holds is `failed_read` '
                      '("malformed reply")', sentence)
        # The cookie sentence states what the code masks, not every value in every form.
        self.assertNotIn("every Cookie and Set-Cookie", abb)
        self.assertIn("values that follow a Cookie or Set-Cookie header name on the same or the next line", abb)

    def test_core_has_no_dependencies_and_extras_are_exact_pins(self):
        project = self.project["project"]
        self.assertEqual(project["dependencies"], [])
        extras = project["optional-dependencies"]
        self.assertEqual(set(extras), set(PINS))
        for extra, pins in PINS.items():
            listed = {}
            for requirement in extras[extra]:
                name, sep, version = requirement.partition("==")
                self.assertEqual(sep, "==", requirement)
                listed[name] = version
            self.assertEqual(listed, pins, extra)

    def test_lock_covers_every_pin_with_hashes(self):
        lock = read_lock()
        self.assertEqual(len(lock), 22)
        for name, entry in lock.items():
            self.assertTrue(1 <= len(entry["hashes"]) <= 2)
            self.assertEqual(entry["marker"], name in MARKED, name)
        for name, version in MARKED.items():
            self.assertEqual(lock[name]["version"], version)
        for pins in PINS.values():
            for name, version in pins.items():
                self.assertIn(canonical(name), lock)
                self.assertEqual(lock[canonical(name)]["version"], version)
        self.assertNotIn("pytest", lock)
        self.assertNotIn("setuptools", lock)

    def test_build_lock_is_one_hashed_setuptools_pin(self):
        build = read_lock("requirements-build.txt")
        self.assertEqual(build, {BUILD_PIN[0]: {"version": BUILD_PIN[1], "hashes": [BUILD_HASH], "marker": False}})
        self.assertTrue((ROOT / "requirements-build.txt").read_text(encoding="utf-8").startswith("# "))
        # The pyproject build requirement is the same pin.
        self.assertEqual(self.project["build-system"]["requires"], ["==".join(BUILD_PIN)])

    def test_ci_triggers_permissions_and_hash_checked_install(self):
        ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        triggers = re.search(r"^on:\n((?:  .*\n)+)", ci, re.M)
        self.assertIsNotNone(triggers)
        self.assertEqual([t.strip() for t in triggers.group(1).splitlines()],
                         ["push:", "pull_request:", "workflow_dispatch:"])
        self.assertNotIn("pull_request_target", ci)
        self.assertRegex(ci, r"(?m)^permissions:\n  contents: read\n")
        self.assertNotIn("secrets.", ci)
        self.assertIn("--require-hashes", ci)
        self.assertIn("-r requirements-lock.txt", ci)
        # The three install steps, in this order, with exactly these flags; no other pip install,
        # in a single-line or a block run step.
        self.assertEqual(pip_installs(ci), list(CI_INSTALLS))
        self.assertEqual(len(PIP_INSTALL.findall(ci)), len(CI_INSTALLS))
        self.assertIn("python -m unittest", ci)
        self.assertNotIn("[test]", ci)
        self.assertNotIn("docker", ci.lower())
        uses = [line for line in ci.splitlines() if "uses:" in line]
        self.assertTrue(uses)
        for line in uses:
            self.assertRegex(line, r"@[0-9a-f]{40}  # pin-sha v\d+\.\d+\.\d+$")  # a full commit SHA, never a moving tag

    def test_ci_install_reader_sees_block_run_steps(self):
        """A pip install in a block run step, or chained after another command, is read too."""
        ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        extra = "python -m pip install --no-deps example"
        for name, step in (
            ("literal block", f"      - name: Extra\n        run: |\n          echo one\n          {extra}\n"),
            ("folded block", f"      - name: Extra\n        run: >\n          {extra}\n"),
            ("list item block", f"      - run: |\n          {extra}\n"),
            ("continued line", "      - run: |\n          python -m pip install \\\n            --no-deps example\n"),
            ("chained", f"      - run: echo one && {extra}\n"),
        ):
            with self.subTest(name=name):
                changed = ci.replace("      - name: Run tests\n", step + "      - name: Run tests\n", 1)
                self.assertNotEqual(changed, ci)
                self.assertEqual(pip_installs(changed), list(CI_INSTALLS) + [extra])

    def test_readme_hash_checked_block_matches_ci(self):
        """The README block lists the CI installs in the same order; only the pip prefix differs."""
        for command in CI_INSTALLS:
            self.assertTrue(command.startswith("python -m pip install "), command)
        expected = ["pip " + command[len("python -m pip "):] for command in CI_INSTALLS]
        self.assertEqual(readme_hash_checked_commands(), expected)

    def test_guard_workflow_checks_protected_paths(self):
        """The protected-paths guard: base-branch trigger, read-only token, no pull request code,
        pull request values only through the environment, every rule and every page."""
        workflows = ROOT / ".github" / "workflows"
        guard = (workflows / "guard.yml").read_text(encoding="utf-8")
        # One job, named protected-paths.
        jobs = re.search(r"(?m)^jobs:\n((?:(?:  .*)?\n)+)", guard)
        self.assertIsNotNone(jobs)
        self.assertEqual(re.findall(r"(?m)^  ([^\s#][^:]*):$", jobs.group(1)), ["protected-paths"])
        # Item 2: the trigger.
        triggers = re.search(r"^on:\n((?:  .*\n)+)", guard, re.M)
        self.assertIsNotNone(triggers)
        self.assertEqual([t.strip() for t in triggers.group(1).splitlines()],
                         ["pull_request_target:", "types: [opened, synchronize, reopened, edited, labeled, unlabeled]"])
        # Item 3: read-only permissions, once; no secret but the job's own token.
        self.assertRegex(guard, r"(?m)^permissions:\n  contents: read\n  pull-requests: read\n(?!  )")
        self.assertEqual(guard.count("permissions:"), 1)
        self.assertNotIn("secrets.", guard)
        self.assertNotIn("write", guard)
        # Item 4: nothing from the pull request is fetched or run.
        self.assertNotIn("actions/checkout", guard)
        self.assertIsNone(re.search(r"(?<![\w-])git\s", guard))
        self.assertNotIn("uses: ./", guard)
        # Item 5 (round 3): every path is protected except a top-level .md file (after case
        # folding) and a .py file under src/connector_harness/ with no __pycache__ part. Item 23:
        # the package exemption compares the unfolded name ($raw), so SRC/Connector_Harness/x.py
        # is protected.
        self.assertIn(GUARD_EXEMPT_RULE, guard)
        self.assertIn("map(select(exempt | not))", guard)
        self.assertNotIn('$p | startswith("src/connector_harness/")', guard)
        self.assertNotIn("def protected", guard)
        self.assertEqual(guard.count("$raw"), 2)
        self.assertEqual(guard.count("def exempt"), 1)
        # Items 6, 17 and 21: the label counts only in the run of its own labeled event, and only
        # while it is still on the pull request.
        self.assertIn("APPROVAL_LABEL: maintainer-approved\n", guard)
        self.assertIn('if [ "$EVENT_ACTION" = "labeled" ] && [ "$EVENT_LABEL" = "$APPROVAL_LABEL" ] \\\n'
                      '            && jq -e --arg label "$APPROVAL_LABEL" \'any(.labels[]?; .name == $label)\' '
                      '"$work/pr.json" > /dev/null; then', guard)
        self.assertNotIn("synchronize", guard.replace("types: [opened, synchronize,", "", 1))
        # Item 22: the job fails when the API head commit differs from the event's head commit.
        self.assertIn('if [ "$(jq -r \'.head.sha\' "$work/pr.json")" != "$EVENT_HEAD_SHA" ]; then', guard)
        # Item 7: each ${{ }} is an env entry, and only these values reach the shell.
        expressions = [line.strip() for line in guard.splitlines() if "${{" in line]
        for line in expressions:
            self.assertRegex(line, r"^[A-Z_]+: \$\{\{ [a-z_.]+ \}\}$")
        self.assertEqual(sorted(line.split("${{ ")[1].rstrip(" }") for line in expressions), sorted([
            "github.token", "github.repository", "github.event.pull_request.number",
            "github.event.pull_request.head.sha", "github.event.action", "github.event.label.name",
        ]))
        run_blocks = re.findall(r"(?m)^( +)run:(.*)\n((?:\1  .*\n|\n)*)", guard)
        self.assertTrue(run_blocks)
        for _, first, body in run_blocks:
            self.assertNotIn("${{", first + body)
        # Item 8: any action is pinned to a full commit.
        for line in (line for line in guard.splitlines() if "uses:" in line):
            self.assertRegex(line, r"@[0-9a-f]{40}  # pin-sha v\d+\.\d+\.\d+$")
        # Items 14 and 16: old and new names, every page, the count and its limit.
        self.assertIn(".filename, (.previous_filename // empty)", guard)
        self.assertIn("api --paginate", guard)
        self.assertIn("jq -r '.changed_files'", guard)
        self.assertIn('MAX_FILES: "3000"', guard)
        self.assertIn('if [ "$read_count" -gt "$MAX_FILES" ] || [ "$read_count" -ne "$expected" ]; then', guard)
        # No other workflow names a protected-paths job.
        others = [path for path in sorted(workflows.iterdir()) if path.name != "guard.yml"]
        self.assertTrue(others)
        for path in others:
            self.assertNotIn("protected-paths", path.read_text(encoding="utf-8"), path.name)

    def test_guard_rule_cases(self):
        """Run guard.yml's own jq program on synthetic files lists (R1.5, R1.14, R1.23, R1.27)."""
        jq = shutil.which("jq")
        if jq is None:
            self.skipTest("jq is not installed")
        guard = (ROOT / ".github" / "workflows" / "guard.yml").read_text(encoding="utf-8")
        program = re.search(r"jq -rs '\n(.*?)\n *' \"\$work/files\.json\"", guard, re.S)
        self.assertIsNotNone(program)
        for name, previous, protected in GUARD_CASES:
            with self.subTest(name=name, previous=previous):
                entry = {"filename": name, "status": "renamed" if previous else "modified"}
                if previous:
                    entry["previous_filename"] = previous
                result = subprocess.run([jq, "-rs", program.group(1)], input=json.dumps([entry]),
                                        capture_output=True, text=True, timeout=60)
                self.assertEqual(result.returncode, 0, result.stderr)
                reported = [json.loads(line) for line in result.stdout.splitlines()]
                self.assertEqual(reported, list(protected))

    def test_installed_versions_match_pins(self):
        checked = 0
        for pins in PINS.values():
            for name, version in pins.items():
                try:
                    installed = importlib.metadata.version(name)
                except importlib.metadata.PackageNotFoundError:
                    continue
                checked += 1
                self.assertEqual(installed, version, f"{name}: installed {installed}, pinned {version}")
        if not checked:
            self.skipTest("no optional library installed")


# Build output a package install from the source tree leaves (CI installs, then tests, in one checkout).
BUILD_OUTPUT_DIRS = ("build/lib/connector_harness", "src/connector_harness.egg-info", "x.egg-info")


class BuildOutputTreeTest(unittest.TestCase):
    def test_planted_tree_copy_on_a_tree_holding_build_output(self):
        """R5: planting reuses build/lib and *.egg-info directories; the scans skip them and still
        catch every normal file."""
        from unittest import mock

        from . import test_wording
        from .test_fixtures_synthetic import routable_hits
        from .test_read_only_scan import env_scan

        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "checkout"
            shutil.copytree(ROOT, source, ignore=shutil.ignore_patterns("__pycache__", "*.pyc", ".git"))
            for directory in BUILD_OUTPUT_DIRS:
                (source / directory).mkdir(parents=True, exist_ok=True)
                (source / directory / "PKG-INFO").write_text("Name: connector-harness\n", encoding="utf-8")
            with mock.patch.object(test_wording, "ROOT", source):
                copy = test_wording.planted_tree_copy(str(Path(tmp) / "planted"))
            for directory in BUILD_OUTPUT_DIRS:
                self.assertTrue((copy / directory / "PKG-INFO").is_file(), directory)  # the build output was copied
            self.assertTrue((copy / "build" / "lib" / "planted.py").is_file())  # and planted over
            self.assertTrue((copy / "x.egg-info" / "planted.py").is_file())
            self.assertEqual(published_files(copy)[0], "walk")
            self.assertEqual(test_wording.banned_hits(copy), [])
            self.assertEqual(routable_hits(copy), [])
            self.assertEqual(env_scan(copy), [])
            test_wording.plant_normal_files(copy)
            expected = sorted(str(Path(name)) for name in test_wording.NORMAL_PLANTS)
            self.assertEqual(sorted(path for path, _ in test_wording.banned_hits(copy)), expected)
            self.assertEqual(sorted(path for path, _ in routable_hits(copy)), expected)


if __name__ == "__main__":
    unittest.main()

"""Packaging: exact pins, a dependency-free core, a hash-locked closure, and a CI that runs on push,
pull request and manual dispatch."""

from __future__ import annotations

import importlib.metadata
import re
import tomllib
import unittest

from ._support import ROOT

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


def read_lock() -> dict:
    entries: dict = {}
    current = None
    for line in (ROOT / "requirements-lock.txt").read_text(encoding="utf-8").splitlines():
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
        self.assertEqual(project["version"], "0.1.0")
        self.assertEqual(project["license"], "Apache-2.0")
        self.assertEqual(self.project["build-system"]["build-backend"], "setuptools.build_meta")

    def test_core_has_no_dependencies_and_extras_are_exact_pins(self):
        project = self.project["project"]
        self.assertEqual(project["dependencies"], [])
        extras = project["optional-dependencies"]
        self.assertEqual(set(extras), set(PINS) | {"test"})
        self.assertEqual(extras["test"], ["pytest==9.0.2"])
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
        self.assertIn("python -m unittest", ci)
        self.assertNotIn("[test]", ci)
        self.assertNotIn("docker", ci.lower())
        uses = [line for line in ci.splitlines() if "uses:" in line]
        self.assertTrue(uses)
        for line in uses:
            self.assertRegex(line, r"@[0-9a-f]{40}  # pin-sha v\d+\.\d+\.\d+$")  # a full commit SHA, never a moving tag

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


if __name__ == "__main__":
    unittest.main()

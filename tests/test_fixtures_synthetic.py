"""Every IPv4 literal in the tree is loopback, 0.0.0.0 or a documentation (TEST-NET) range."""

from __future__ import annotations

import ipaddress
import re
import shutil
import tempfile
import unittest
from pathlib import Path

from ._support import ROOT, published_files, split, tree_files
from .test_read_only_scan import env_scan
from .test_wording import (
    IGNORED_PLANT, NORMAL_PLANTS, PLANTED_ADDRESS, PUBLISHED_EXTRA, make_published_repo, plant_normal_files,
    plant_untracked_and_ignored, planted_tree_copy,
)

IPV4 = re.compile(r"(?<![\d.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![\d.])")
ALLOWED = [
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("0.0.0.0/32"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
]


def addresses_in(text: str):
    for match in IPV4.finditer(text):
        parts = [int(p) for p in match.groups()]
        if all(0 <= p <= 255 for p in parts):
            yield ipaddress.ip_address(".".join(str(p) for p in parts))


def routable_hits(root: Path = ROOT, files=None) -> list:
    """Routable addresses in the published files of ``root`` (or in ``files``, when given)."""
    bad = []
    for path in published_files(root)[1] if files is None else files:
        if path.suffix == ".pyc":
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        for address in addresses_in(text):
            if not any(address in network for network in ALLOWED):
                bad.append((str(path.relative_to(root)), str(address)))
    return bad


class SyntheticFixtureTest(unittest.TestCase):
    def test_only_loopback_or_test_net(self):
        self.assertEqual(routable_hits(), [])

    def test_address_scan_with_a_git_directory_present(self):
        """CI checks out a real .git: the scan must skip it and still catch every normal file."""
        with tempfile.TemporaryDirectory() as tmp:
            copy = planted_tree_copy(tmp)
            object_text = (copy / ".git" / "objects" / "ab" / "cdef0123").read_text(encoding="ascii")
            self.assertEqual([str(a) for a in addresses_in(object_text)], [PLANTED_ADDRESS])  # the plant is live
            self.assertEqual(published_files(copy)[0], "walk")
            self.assertEqual(routable_hits(copy), [])
            plant_normal_files(copy)
            expected = sorted((str(Path(name)), PLANTED_ADDRESS) for name in NORMAL_PLANTS)
            self.assertEqual(sorted(routable_hits(copy)), expected)

    def test_address_scan_in_git_mode_reads_what_git_would_publish(self):
        """A scratch repo: the walk's hits plus untracked and force-tracked files; never ignored files or .git."""
        if shutil.which("git") is None:
            self.skipTest("git is not installed")
        with tempfile.TemporaryDirectory() as tmp:
            copy = planted_tree_copy(tmp)  # under a parent directory named build
            plant_normal_files(copy)
            self.assertEqual(published_files(copy)[0], "walk")
            walk_hits = sorted(routable_hits(copy))
            self.assertEqual(len(walk_hits), len(NORMAL_PLANTS))
            make_published_repo(copy)
            self.assertEqual(published_files(copy)[0], "git")
            self.assertEqual(sorted(routable_hits(copy)), walk_hits)
            plant_untracked_and_ignored(copy)
            walked = routable_hits(copy, list(tree_files(copy)))
            self.assertIn((IGNORED_PLANT, PLANTED_ADDRESS), walked)  # the ignored plant is live
            expected = sorted(walk_hits + [(str(Path(name)), PLANTED_ADDRESS) for name in PUBLISHED_EXTRA])
            self.assertEqual(sorted(routable_hits(copy)), expected)

    def test_environment_scan_reads_the_published_files(self):
        """The environment scan uses the same file list: walk mode, then git mode in a scratch repo."""
        token = split("get", "env")
        with tempfile.TemporaryDirectory() as tmp:
            copy = planted_tree_copy(tmp)
            for name in (".git/planted.py", "build/planted_env.py"):  # skipped in walk mode
                (copy / name).write_text(f"X = {token}\n", encoding="utf-8")
            plant_normal_files(copy)
            for name in NORMAL_PLANTS:
                with open(copy / name, "a", encoding="utf-8") as handle:
                    handle.write(f"X = {token}\n")
            expected = sorted((str(Path(name)), token) for name in NORMAL_PLANTS)
            self.assertEqual(published_files(copy)[0], "walk")
            self.assertEqual(sorted(env_scan(copy)), expected)
            if shutil.which("git") is None:
                self.skipTest("git is not installed: walk mode checked only")
            make_published_repo(copy)
            self.assertEqual(published_files(copy)[0], "git")
            self.assertEqual(sorted(env_scan(copy)), expected)
            plant_untracked_and_ignored(copy)
            for name in PUBLISHED_EXTRA + (IGNORED_PLANT,):
                with open(copy / name, "a", encoding="utf-8") as handle:
                    handle.write(f"X = {token}\n")
            self.assertEqual(sorted(env_scan(copy)), sorted(expected + [(str(Path(n)), token) for n in PUBLISHED_EXTRA]))

    def test_detector_catches_a_routable_address(self):
        routable = ".".join(["10", "1", "2", "3"])  # built from parts so this file stays clean
        found = [str(a) for a in addresses_in(f"host {routable} and 127.0.0.1")]
        self.assertEqual(found, [routable, "127.0.0.1"])
        self.assertFalse(any(ipaddress.ip_address(routable) in network for network in ALLOWED))


if __name__ == "__main__":
    unittest.main()

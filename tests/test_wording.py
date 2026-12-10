"""Public wording: no status claims, safety notice first, roadmap lines exact.

Banned phrases are held as split fragments so this file never matches itself.
"""

from __future__ import annotations

import os
import re
import shutil
import tempfile
import unittest
from pathlib import Path

from ._support import (
    ROOT, git_ignored, make_scratch_repo, plant_vcs_and_build_dirs, published_files, run_git, split, tree_files,
)

# Connectors held back from a release (none in this version). Their library names must not
# appear in README or NOTICE.
HELD: tuple = ()
CONNECTOR_LIBRARIES = {
    "enip": ("pycomm3",),
    "s7": ("python-snap7", "libsnap7"),
    "opcua": ("asyncua",),
    "rws": ("httpx", "defusedxml"),
}

BANNED_PHRASES = (
    split("field", "-validated"), split("field ", "validated"), split("production", "-ready"),
    split("production ", "ready"), split("certi", "fied"), split("works ", "on"), split("works ", "with"),
    split("compatible ", "with"), split("supported ", "on"), split("validated ", "on"), split("proven ", "on"),
    split("safe to ", "use"),
)
ROADMAP = (
    "Planned: Fanuc robot (read-only)",
    "Planned: MQTT / Sparkplug B subscriber (read-only, subscribe only; publishes nothing, including NCMD, DCMD, "
    "NBIRTH, DBIRTH, DDATA, and STATE)",
    "Planned (v0.2): read-only MCP server over the harness (read tools only; the poll floor applies to agent calls)",
)
TEXT_SUFFIXES = {".md", ".py", ".toml", ".txt", ".yml", ".yaml", ".typed", ""}

# Normal files every tree scan must still read: the scanned source directories, a hidden
# directory that is not skipped, and directories whose names only resemble skipped ones.
NORMAL_PLANTS = (
    "notes.md", "src/planted.py", "tests/planted.py", ".github/planted.yml", ".hidden/planted.md",
    "builder/planted.md", "distro/planted.md", "my.git/planted.md", "venvs/planted.md",
    "pytest_cache/planted.md", "egg-info/planted.md",
)


def planted_tree_copy(tmp: str) -> Path:
    """Copy the tree under a parent directory named ``build`` and fill its skipped directories."""
    copy = Path(tmp) / "build" / "tree"
    shutil.copytree(ROOT, copy, ignore=shutil.ignore_patterns("__pycache__", "*.pyc", ".git"))
    plant_vcs_and_build_dirs(copy)
    return copy


PLANTED_PHRASE = split("works ", "with")
PLANTED_ADDRESS = ".".join(["10", "1", "2", "3"])  # routable; built from parts so this file stays clean


def plant_normal_files(copy: Path) -> None:
    """Write a banned phrase and a routable address into each of NORMAL_PLANTS in the copy."""
    for name in NORMAL_PLANTS:
        path = copy / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"This package {PLANTED_PHRASE} it; host {PLANTED_ADDRESS}\n", encoding="utf-8")


UNTRACKED_PLANT = "untracked/planted.md"  # never staged: git add -A would still publish it
IGNORED_PLANT = ".env"  # matched by the tree's .gitignore: never published
FORCED_PLANT = "dist/forced.md"  # tracked with add -f inside an ignored, skip-named directory: published


def make_published_repo(copy: Path) -> None:
    """Make a planted tree copy a scratch git repository and plant text git never lists in .git."""
    make_scratch_repo(copy)
    git = copy / ".git"
    (git / "info").mkdir(exist_ok=True)
    for name in ("planted.md", "info/planted.md"):
        (git / name).write_text(f"This package {PLANTED_PHRASE} it; host {PLANTED_ADDRESS}\n", encoding="utf-8")


def plant_untracked_and_ignored(copy: Path) -> None:
    """In a scratch repo: an untracked file, an ignored file and a force-tracked file."""
    for name in (UNTRACKED_PLANT, IGNORED_PLANT, FORCED_PLANT):
        path = copy / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"This package {PLANTED_PHRASE} it; host {PLANTED_ADDRESS}\n", encoding="utf-8")
    run_git(copy, "add", "-f", "--", FORCED_PLANT)


PUBLISHED_EXTRA = (UNTRACKED_PLANT, FORCED_PLANT)  # what git mode adds to the walk-mode hits


def text_files(root: Path = ROOT, files=None):
    for path in published_files(root)[1] if files is None else files:
        if path.suffix == ".pyc":
            continue
        if path.name == "LICENSE":  # the verbatim Apache-2.0 text is exempt from the phrase scan only
            continue
        if path.suffix in TEXT_SUFFIXES or path.name == "NOTICE":
            yield path


def normalise(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def banned_hits(root: Path = ROOT, files=None) -> list:
    """Banned phrases in the published files of ``root`` (or in ``files``, when given)."""
    hits = []
    for path in text_files(root, files):
        text = normalise(path.read_text(encoding="utf-8")).lower()
        for phrase in BANNED_PHRASES:
            if phrase.lower() in text:
                hits.append((str(path.relative_to(root)), phrase))
    return hits


class WordingTest(unittest.TestCase):
    def test_no_banned_status_phrases(self):
        self.assertEqual(banned_hits(), [])

    def test_phrase_scan_with_a_git_directory_present(self):
        """CI checks out a real .git: the scan must skip it and still catch every normal file."""
        with tempfile.TemporaryDirectory() as tmp:
            copy = planted_tree_copy(tmp)
            with self.assertRaises(UnicodeDecodeError):  # the plant is live: an unskipped read fails
                (copy / ".git" / "index").read_text(encoding="utf-8")
            self.assertEqual(published_files(copy)[0], "walk")
            self.assertEqual(banned_hits(copy), [])
            plant_normal_files(copy)
            expected = sorted((str(Path(name)), PLANTED_PHRASE) for name in NORMAL_PLANTS)
            self.assertEqual(sorted(banned_hits(copy)), expected)

    def test_phrase_scan_in_git_mode_reads_what_git_would_publish(self):
        """A scratch repo: the walk's hits plus untracked and force-tracked files; never ignored files or .git."""
        if shutil.which("git") is None:
            self.skipTest("git is not installed")
        with tempfile.TemporaryDirectory() as tmp:
            copy = planted_tree_copy(tmp)  # under a parent directory named build
            plant_normal_files(copy)
            self.assertEqual(published_files(copy)[0], "walk")
            walk_hits = sorted(banned_hits(copy))
            self.assertEqual(len(walk_hits), len(NORMAL_PLANTS))
            make_published_repo(copy)
            self.assertEqual(published_files(copy)[0], "git")
            self.assertEqual(sorted(banned_hits(copy)), walk_hits)
            plant_untracked_and_ignored(copy)
            walked = banned_hits(copy, list(tree_files(copy)))
            self.assertIn((IGNORED_PLANT, PLANTED_PHRASE), walked)  # the ignored plant is live
            expected = sorted(walk_hits + [(str(Path(name)), PLANTED_PHRASE) for name in PUBLISHED_EXTRA])
            self.assertEqual(sorted(banned_hits(copy)), expected)

    def test_published_files_in_git_mode_agree_with_the_walk(self):
        """Every git-listed file is walked; every walked file git does not list is ignored by git."""
        mode, files = published_files(ROOT)
        if mode != "git":
            self.skipTest("walk mode here (no git, or no file of this tree in a git index): nothing to compare")
        walk = set(tree_files(ROOT))
        listed = set(files)
        self.assertEqual(sorted(str(p.relative_to(ROOT)) for p in listed - walk), [])
        missing = sorted(str(p.relative_to(ROOT)) for p in walk - listed)
        self.assertEqual(sorted(set(missing) - git_ignored(ROOT, missing)), [])

    def test_a_tracked_subdirectory_tree_is_in_git_mode_and_reads_a_force_tracked_file(self):
        """The tree inside a larger scratch repository (as in the private checkout)."""
        if shutil.which("git") is None:
            self.skipTest("git is not installed")
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            tree = repo / "sub" / "tree"
            shutil.copytree(ROOT, tree, ignore=shutil.ignore_patterns("__pycache__", "*.pyc", ".git"))
            make_scratch_repo(repo)
            forced = tree / FORCED_PLANT
            forced.parent.mkdir(parents=True, exist_ok=True)
            forced.write_text(f"This package {PLANTED_PHRASE} it\n", encoding="utf-8")
            self.assertNotIn(forced, list(tree_files(tree)))  # the walk skips this directory
            run_git(repo, "add", "-f", "--", str(forced.relative_to(repo)))
            mode, files = published_files(tree)
            self.assertEqual(mode, "git")
            self.assertIn(forced, files)
            self.assertEqual(banned_hits(tree), [(str(Path(FORCED_PLANT)), PLANTED_PHRASE)])

    def test_git_ignored_returns_exactly_the_ignored_paths(self):
        if shutil.which("git") is None:
            self.skipTest("git is not installed")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "tree"
            root.mkdir()
            (root / ".gitignore").write_text("*.log\nhidden_dir/\n", encoding="utf-8")
            names = {"keep.md": "published", "sub/keep.py": "published", "untracked.md": "published",
                     "a.log": "ignored", "sub/b.log": "ignored", "hidden_dir/x.md": "ignored",
                     "forced.log": "published"}
            for name in names:
                (root / name).parent.mkdir(parents=True, exist_ok=True)
                (root / name).write_text("text\n", encoding="utf-8")
            (root / "untracked.md").unlink()
            make_scratch_repo(root)
            (root / "untracked.md").write_text("text\n", encoding="utf-8")
            run_git(root, "add", "-f", "--", "forced.log")  # tracked: published although it matches *.log
            ignored = {name for name, kind in names.items() if kind == "ignored"}
            self.assertEqual(git_ignored(root, sorted(names)), ignored)
            self.assertEqual(git_ignored(root, sorted(n for n in names if n not in ignored)), set())
            self.assertEqual(git_ignored(root, []), set())

    def test_git_mode_that_lists_nothing_fails_closed(self):
        if shutil.which("git") is None:
            self.skipTest("git is not installed")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "tree"
            root.mkdir()
            (root / "staged.md").write_text("text\n", encoding="utf-8")
            make_scratch_repo(root)
            (root / "staged.md").unlink()  # still in the index, gone from disk
            (root / ".git" / "info").mkdir(exist_ok=True)
            (root / ".git" / "info" / "exclude").write_text("excluded.md\n", encoding="utf-8")
            (root / "excluded.md").write_text("text\n", encoding="utf-8")
            with self.assertRaises(RuntimeError):
                published_files(root)
            run_git(root, "rm", "-q", "--cached", "staged.md")  # nothing tracked: walk mode
            self.assertEqual(published_files(root), ("walk", [root / "excluded.md"]))

    def test_a_failing_git_command_falls_back_to_the_walk(self):
        walk = ("walk", list(tree_files(ROOT)))
        self.assertEqual(published_files(ROOT, git="no-such-git-command"), walk)  # cannot start
        if shutil.which("false") is not None:
            self.assertEqual(published_files(ROOT, git="false"), walk)  # starts, then fails

    @unittest.skipUnless(os.name == "posix", "the stand-in git is an executable script")
    def test_a_git_that_fails_on_the_full_listing_falls_back_to_the_walk(self):
        """The index check lists a file, the full listing fails: walk mode, never an empty list."""
        with tempfile.TemporaryDirectory() as tmp:
            stand_in = Path(tmp) / "git-stand-in"
            stand_in.write_text(
                "#!/bin/sh\n"
                'for arg in "$@"; do [ "$arg" = "--others" ] && exit 1; done\n'
                "printf 'README.md\\000'\n",
                encoding="utf-8",
            )
            stand_in.chmod(0o700)
            self.assertEqual(published_files(ROOT, git=str(stand_in)), ("walk", list(tree_files(ROOT))))

    def test_no_simulator_headline(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        headings = [line for line in readme.splitlines() if line.startswith("#")]
        self.assertFalse(any(split("simulator", "-tested") in h.lower() for h in headings))
        self.assertNotIn(split("simulator", "-tested"), readme.lower())

    def test_readme_leads_with_status_and_safety_link_before_code(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        status = readme.index("## Status")
        first_code = readme.index("```")
        safety_link = readme.index("(SAFETY.md)")
        self.assertLess(status, first_code)
        self.assertLess(safety_link, first_code)
        block = readme[status:readme.index("##", status + 3)].lower()
        self.assertIn("read-only", block)
        self.assertIn("tested in ci against local simulators and mocks", normalise(block))
        self.assertIn("issue", block)

    def test_roadmap_lines_exact(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        section = readme[readme.index("## Roadmap"):]
        lines = [normalise(line[2:]) for line in section.splitlines() if line.startswith("- ")]
        self.assertEqual(tuple(lines), tuple(normalise(line) for line in ROADMAP))
        self.assertIsNone(re.search(r"\b20\d\d\b|\bQ[1-4]\b", section))

    def test_safety_points(self):
        text = normalise((ROOT / "SAFETY.md").read_text(encoding="utf-8")).lower()
        for needle in ("read-only by design", "site permission", "change control",
                       "not for safety functions or control decisions", "operator responsibility",
                       "forks that add writes are not this project"):
            self.assertIn(needle, text)

    def test_security_and_contributing(self):
        security = normalise((ROOT / "SECURITY.md").read_text(encoding="utf-8")).lower()
        self.assertIn("private vulnerability reporting", security)
        self.assertIn("must never be filed as public issues", security)
        contributing = normalise((ROOT / "CONTRIBUTING.md").read_text(encoding="utf-8")).lower()
        for word in ("writing values", "forcing", "downloading", "changing controller, robot or server modes"):
            self.assertIn(word, contributing)

    def test_licence_statements(self):
        for name in ("README.md", "NOTICE"):
            text = normalise((ROOT / name).read_text(encoding="utf-8"))
            self.assertRegex(text, r"Apache License(,)? (Version )?2\.0")
            self.assertIn("asyncua", text)
            self.assertIn("libsnap7", text)
            self.assertIn("LGPL", text)
            self.assertRegex(text.lower(), r"not (vendored|part of)")
        license_text = (ROOT / "LICENSE").read_text(encoding="utf-8")
        self.assertIn("Apache License", license_text)
        self.assertIn("Version 2.0, January 2004", license_text)
        self.assertIn("END OF TERMS AND CONDITIONS", license_text)

    def test_held_connector_libraries_absent(self):
        for connector in HELD:
            for library in CONNECTOR_LIBRARIES[connector]:
                for name in ("README.md", "NOTICE"):
                    self.assertNotIn(library, (ROOT / name).read_text(encoding="utf-8"))

    def test_phrase_scan_catches_a_planted_hit(self):
        planted = "This package " + split("works ", "with") + " every controller."
        self.assertTrue(any(p.lower() in planted.lower() for p in BANNED_PHRASES))


if __name__ == "__main__":
    unittest.main()

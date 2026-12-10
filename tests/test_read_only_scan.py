"""Source scan: the package contains no write, force, download or mode-change call.

Every banned name is held here as split fragments, so this file never matches itself.
The scan reads code tokens (names, operators, numbers), and, through the syntax tree, every
string literal and every getattr/setattr/delattr/hasattr, operator.attrgetter or
operator.methodcaller argument that can be folded to a constant string. Comments are not
scanned.
"""

from __future__ import annotations

import ast
import io
import re
import shutil
import tempfile
import tokenize
import unittest
from pathlib import Path

from ._support import ROOT, split

PACKAGE = ROOT / "src" / "connector_harness"

# Names that must never appear as code in the package, any file.
BANNED_NAMES = frozenset({
    # pycomm3
    split("generic", "_message"), split("set_plc", "_time"),
    # snap7
    split("db", "_write"), split("write", "_area"), split("write_multi", "_vars"), split("db", "_fill"),
    split("plc", "_stop"), split("plc_hot", "_start"), split("plc_cold", "_start"), split("down", "load"),
    split("copy_ram", "_to_rom"), split("ab", "_write"), split("eb", "_write"), split("mb", "_write"),
    split("tm", "_write"), split("ct", "_write"), split("set_plc", "_datetime"),
    split("set_plc_system", "_datetime"), split("com", "press"), split("de", "lete"),
    # asyncua
    split("write", "_value"), split("write", "_values"), split("set", "_value"), split("write", "_attribute"),
    split("call", "_method"), split("write", "_params"), split("set", "_writable"), split("set_attr", "_bit"),
    split("write_array", "_dimensions"), split("write_value", "_rank"), split("set_event", "_notifier"),
    split("delete", "_nodes"), split("history", "_update"),
})
# Name prefixes that are banned (snap7 async write variants, asyncua node creation).
BANNED_PATTERNS = (
    re.compile("^" + split("as", "_") + ".*" + split("wri", "te")),
    re.compile("^" + split("ad", "d_")),
)
# The one allowed name that matches a banned prefix: the x509 certificate builder method
# used by the explicit client-certificate helper (not an OPC UA node operation).
ALLOWED_NAMES = frozenset({split("add", "_extension")})

# Attribute calls banned after a dot, in rws.py: any HTTP method other than GET.
HTTP_BANNED_ATTRS = frozenset({
    split("po", "st"), split("p", "ut"), split("pat", "ch"), split("de", "lete"), split("req", "uest"),
    split("str", "eam"), split("se", "nd"),
})
# Modbus function codes that write (5, 6, 15, 16, 21, 22, 23), as numbers in modbus.py.
MODBUS_WRITE_CODES = frozenset({5, 6, 15, 16, 21, 22, 23})
WRITE_ATTR = split("wri", "te")


HTTP_BANNED_METHODS = frozenset(name.upper() for name in HTTP_BANNED_ATTRS if name != split("se", "nd")) | {
    split("HE", "AD"), split("OPT", "IONS"),
}
DYNAMIC_ACCESS = frozenset({
    split("get", "attr"), split("set", "attr"), split("del", "attr"), split("has", "attr"),
    split("attr", "getter"), split("method", "caller"),
})
_WORD = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def _tokens(text: str):
    return [tok for tok in tokenize.generate_tokens(io.StringIO(text).readline)
            if tok.type in (tokenize.NAME, tokenize.OP, tokenize.NUMBER)]


def _banned_name(name: str) -> bool:
    if name in ALLOWED_NAMES:
        return False
    return name in BANNED_NAMES or name == WRITE_ATTR or any(p.match(name) for p in BANNED_PATTERNS)


def _fold(node) -> object:
    """A constant string from a literal, a + concatenation, or an f-string of literals."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = _fold(node.left), _fold(node.right)
        if isinstance(left, str) and isinstance(right, str):
            return left + right
        return None
    if isinstance(node, ast.JoinedStr):
        parts = [_fold(value) for value in node.values]
        return "".join(parts) if all(isinstance(p, str) for p in parts) else None
    return None


def _string_hits(path: Path, text: str) -> list:
    hits = []
    tree = ast.parse(text)
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            value = node.value.strip()
            # A literal that is exactly a banned name (a getattr target or a lookup key), or
            # holds a banned compound name (with an underscore) as a word.
            if _banned_name(value) or any(
                "_" in word and _banned_name(word) for word in _WORD.findall(node.value)
            ):
                hits.append((path.name, node.lineno, "string " + value[:40]))
            if path.name == "rws.py" and value.upper() in HTTP_BANNED_METHODS:
                hits.append((path.name, node.lineno, "string " + value))
        elif isinstance(node, ast.Call):
            func = node.func
            name = func.id if isinstance(func, ast.Name) else func.attr if isinstance(func, ast.Attribute) else ""
            if name not in DYNAMIC_ACCESS:
                continue
            for arg in node.args:
                folded = _fold(arg)
                if isinstance(folded, str) and _banned_name(folded.strip()):
                    hits.append((path.name, node.lineno, name + " " + folded))
    return hits


def scan(package_dir: Path) -> list:
    """Return a list of (file, line, finding) for every banned construct."""
    hits = []
    for path in sorted(package_dir.rglob("*.py")):
        text = path.read_text(encoding="utf-8")
        hits.extend(_string_hits(path, text))
        tokens = _tokens(text)
        for index, tok in enumerate(tokens):
            prev = tokens[index - 1] if index else None
            prev2 = tokens[index - 2] if index > 1 else None
            if tok.type == tokenize.NAME:
                name = tok.string
                if name in ALLOWED_NAMES:
                    continue
                if name in BANNED_NAMES or any(p.match(name) for p in BANNED_PATTERNS):
                    hits.append((path.name, tok.start[0], name))
                # A bare ".write(" on anything except the os module (used to write a new key file).
                if name == WRITE_ATTR and prev is not None and prev.string == ".":
                    if not (prev2 is not None and prev2.string == "os"):
                        hits.append((path.name, tok.start[0], name))
                if path.name == "rws.py" and name in HTTP_BANNED_ATTRS and prev is not None and prev.string == ".":
                    hits.append((path.name, tok.start[0], name))
            elif tok.type == tokenize.NUMBER and path.name == "modbus.py":
                try:
                    value = int(tok.string, 0)
                except ValueError:
                    continue
                if value in MODBUS_WRITE_CODES:
                    hits.append((path.name, tok.start[0], tok.string))
    return hits


class ReadOnlyScanTest(unittest.TestCase):
    def test_package_is_clean(self):
        self.assertEqual(scan(PACKAGE), [])

    def test_each_family_is_caught_by_a_planted_hit(self):
        plants = {
            "modbus": ("modbus.py", "\n_PLANTED = " + "0x" + "06" + "\n"),
            "pycomm3": ("enip.py", "\ndef _planted(d):\n    return d." + split("generic", "_message") + "()\n"),
            "snap7": ("s7.py", "\ndef _planted(c):\n    return c." + split("db", "_write") + "(1, 0, b'')\n"),
            "asyncua": ("opcua.py", "\ndef _planted(n):\n    return n." + split("write", "_value") + "(1)\n"),
            "http": ("rws.py", "\ndef _planted(c):\n    return c." + split("po", "st") + "('/x')\n"),
            "bare write": ("enip.py", "\ndef _planted(d):\n    return d." + split("wri", "te") + "('T', 1)\n"),
            "string literal": ("s7.py", "\n_PLANTED = '" + split("db", "_write") + "'\n"),
            "dynamic getattr": ("opcua.py", "\ndef _planted(n):\n    return getattr(n, 'write' + '_value')(1)\n"),
            "dynamic setattr": ("enip.py", "\ndef _planted(d):\n    setattr(d, '" + split("wri", "te") + "', None)\n"),
            "methodcaller": ("s7.py", "\nimport operator\n_P = operator.methodcaller(f'" + split("plc", "_stop") + "')\n"),
            "http method literal": ("rws.py", "\n_PLANTED = '" + split("PO", "ST") + "'\n"),
        }
        for family, (filename, planted) in plants.items():
            with self.subTest(family=family):
                with tempfile.TemporaryDirectory() as tmp:
                    copy = Path(tmp) / "connector_harness"
                    shutil.copytree(PACKAGE, copy)
                    with open(copy / filename, "a", encoding="utf-8") as handle:
                        handle.write(planted)
                    hits = scan(copy)
                    self.assertTrue(hits, family)
                    self.assertTrue(all(hit[0] == filename for hit in hits))

    def test_no_environment_or_env_file_reading_anywhere_in_the_tree(self):
        self.assertEqual(env_scan(ROOT), [])

    def test_environment_scan_catches_a_planted_hit(self):
        for token in ENV_TOKENS:
            with self.subTest(token=token):
                with tempfile.TemporaryDirectory() as tmp:
                    (Path(tmp) / "planted.py").write_text("import os\nX = " + token + "\n", encoding="utf-8")
                    self.assertTrue(env_scan(Path(tmp)))


ENV_TOKENS = (split("os.en", "viron"), split("get", "env"), split("dot", "env"))


def env_scan(root: Path) -> list:
    """Environment reads in the published files of ``root`` (see ``published_files``)."""
    from ._support import published_files

    hits = []
    for path in published_files(root)[1]:
        if path.suffix == ".pyc":
            continue
        text = path.read_text(encoding="utf-8", errors="ignore").lower()
        for token in ENV_TOKENS:
            if token.lower() in text:
                hits.append((str(path.relative_to(root)), token))
    return hits


if __name__ == "__main__":
    unittest.main()

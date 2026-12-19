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


# ---------------------------------------------------------------- allow-list layer
#
# The scan above refuses names that are known to change a device. The layer below refuses
# every name that is not listed: each package file may use only the attribute names, the
# imports and the builtin calls listed for it in ALLOW_LISTS. Names used on a protocol
# library object, a socket or an httpx object (the "device" list) also carry their number of
# uses; modbus.py also lists every integer literal with its number of uses. A connector
# change therefore also changes these lists, so every new name shows in the diff. Static
# rules on imports, builtins, dynamic attribute access and denied names hold even when a list
# names the module, builtin or attribute. Names that look like a write are split fragments.

import builtins as _builtins  # noqa: E402
import collections  # noqa: E402
import hashlib  # noqa: E402
import sys  # noqa: E402
from typing import NamedTuple  # noqa: E402

BUILTIN_NAMES = frozenset(dir(_builtins))
BASE_FILES = frozenset({
    "__init__.py", "_errors.py", "_record.py", "_redact.py", "_settings.py", "_target.py", "enip.py", "modbus.py",
    "opcua.py", "py.typed", "rws.py", "s7.py",
})
# Each protocol library, and the standard network modules, may be imported only here.
LIBRARY_HOME = {
    "pycomm3": frozenset({"enip.py"}), "snap7": frozenset({"s7.py"}), "asyncua": frozenset({"opcua.py"}),
    "cryptography": frozenset({"opcua.py"}), "httpx": frozenset({"rws.py"}), "defusedxml": frozenset({"rws.py"}),
}
STDLIB_HOME = {
    "socket": frozenset({"modbus.py", "s7.py", "enip.py"}), "ssl": frozenset({"rws.py"}),
    "asyncio": frozenset({"opcua.py"}),
}
BANNED_IMPORTS = ("requests", "urllib.request", "http", "ctypes", "subprocess", "importlib", "multiprocessing",
                  "pickle", "marshal", "sys")
BANNED_BUILTINS = frozenset({"__import__", "eval", "exec", "compile", "vars", "globals", "locals", "breakpoint"})
BANNED_ATTRS = frozenset({"__dict__", "__subclasses__", "__globals__", "__builtins__", "__code__", "__class__",
                          "__bases__", "__mro__", "__getattribute__"})
# Functions that reach an attribute by a name given as data.
NAME_ARG_FUNCS = frozenset({split("get", "attr"), split("set", "attr"), split("del", "attr"), split("has", "attr")})
OBJECT_NAME_ARG_METHODS = frozenset({"__setattr__", "__getattribute__"})
ALL_ARG_FUNCS = frozenset({split("attr", "getter"), split("method", "caller")})
# The only places where such a function takes a name that is not a constant string: the
# file, the enclosing function, and the number of such calls in it.
VARIABLE_NAME_SITES = {
    ("_record.py", "ReadingRecord.as_dict"): 1,
    ("_redact.py", "install_log_redaction"): 2,
    ("_settings.py", "_set"): 1,
    ("_settings.py", "OpcUaSettings.__post_init__"): 2,
    ("opcua.py", "_session"): 2,
}
# Deny overlay: a denied name fails even when an allow-list names it. It holds the banned
# names of the scan above plus write-capable or state-changing library operations.
R5_DENIED = BANNED_NAMES | frozenset({
    # snap7
    split("as_down", "load"), split("as_com", "press"), split("as_db", "_fill"), split("as_copy_ram", "_to_rom"),
    split("iso_exchange", "_buffer"), split("set_session", "_password"), split("clear_session", "_password"),
    split("as_ab", "_write"), split("as_db", "_write"), split("as_eb", "_write"), split("as_mb", "_write"),
    split("as_tm", "_write"), split("as_ct", "_write"), split("as_write", "_area"),
    # asyncua
    split("ca", "ll"), split("write", "_attributes"), split("write_data_type", "_definition"),
    split("register", "_namespace"), split("add", "_nodes"), split("add", "_references"),
    split("delete", "_references"),
    # pycomm3
    split("se", "nd"), split("wri", "te"),
    # httpx
    split("po", "st"), split("p", "ut"), split("pat", "ch"), split("de", "lete"), split("req", "uest"),
    split("str", "eam"),
})
# Raw socket sends: denied everywhere except the one Modbus send in _Connection.request.
SEND_NAMES = frozenset({
    split("se", "nd"), split("send", "all"), split("send", "to"), split("send", "msg"), split("send", "file"),
})
# Device operations that stop, start, write, upload, download or create, named one by one, so
# the overlay holds even where the base scan's name list changes.
R7_DENIED = frozenset({
    # snap7
    split("plc", "_stop"), split("plc_cold", "_start"), split("plc_hot", "_start"), split("db", "_write"),
    split("write", "_area"), split("ab", "_write"), split("eb", "_write"), split("mb", "_write"),
    split("tm", "_write"), split("ct", "_write"), split("set_plc", "_datetime"), split("set_plc_system", "_datetime"),
    split("de", "lete"), split("full", "_upload"), split("up", "load"), split("down", "load"),
    # asyncua
    split("write", "_value"), split("set", "_value"), split("set", "_attribute"), split("delete", "_nodes"),
    split("add", "_variable"), split("add", "_object"), split("add", "_method"), split("add", "_folder"),
    split("add", "_property"), split("set", "_writable"), split("call", "_method"),
    # pycomm3
    split("generic", "_message"), split("write", "_tag"),
})
DENIED_NAMES = R5_DENIED | SEND_NAMES | R7_DENIED
# The only uses of a denied name in the package: (file, function, name) -> number of uses.
# os.write in the exclusive key-file writer, the Modbus request method (its definition and
# its one call), and the one Modbus socket send inside it. A definition is keyed by its own
# qualified name.
DENY_EXEMPT = {
    ("opcua.py", "_write_exclusive", split("wri", "te")): 1,
    ("modbus.py", "_Connection.request", split("req", "uest")): 1,
    ("modbus.py", "_read_one", split("req", "uest")): 1,
    ("modbus.py", "_Connection.request", split("send", "all")): 1,
}


def _deny_rules(name: str) -> tuple:
    """Every rule that denies ``name`` (R5.3, R6.4, R7.2); a name on several lists fails under each."""
    rules = []
    if name in R5_DENIED:
        rules.append("R5.3")
    if name in SEND_NAMES and name != split("se", "nd"):
        rules.append("R6.4")
    if name in R7_DENIED:
        rules.append("R7.2")
    return tuple(rules)
_MATCH_CLASS = getattr(ast, "MatchClass", None)  # Python 3.10 and later


class Failure(NamedTuple):
    rule: str  # "R1.4" ... "R2.7", "R5.2", "R5.3", "R6.2", "R6.4", "R7.1", "R7.2"
    file: str  # path relative to the package directory
    lines: tuple  # every source line involved; empty when the failure has no source line
    names: tuple  # every offending name
    detail: str


class Inventory(NamedTuple):
    attrs: dict  # attribute name -> [line, ...] (one entry per use)
    imports: dict  # "module" or "module:name" (relative dots kept) -> [line, ...]
    modules: list  # (module name, line); a from-import also gives "module.name" and "name"
    builtins: dict  # builtin name called -> [line, ...]
    variable_sites: list  # (function, line, enclosing function) for a name that is not constant
    bare_loads: list  # (name, line): a dynamic-access function or banned builtin not called
    ints: dict  # integer literal -> [line, ...]
    name_sites: list  # (name, line, function): attribute uses, definitions and imported names
    builtins_reach: list  # (name, line): a name taken from the builtins module


def _qualnames(tree) -> dict:
    """Map id(node) to the qualified name of its enclosing function (``Class.method``)."""
    owner: dict = {}

    def visit(node, qual: str) -> None:
        for child in ast.iter_child_nodes(node):
            owner[id(child)] = qual
            inner = qual
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                inner = (qual + "." if qual else "") + child.name
            visit(child, inner)

    visit(tree, "")
    return owner


def _dynamic_call(call: ast.Call):
    """``("one", name)`` when the call takes an attribute name as its second argument,
    ``("all", name)`` when every argument is an attribute name, else None."""
    func = call.func
    if isinstance(func, ast.Name) and func.id in NAME_ARG_FUNCS:
        return ("one", func.id)
    if (isinstance(func, ast.Attribute) and func.attr in OBJECT_NAME_ARG_METHODS
            and isinstance(func.value, ast.Name) and func.value.id == "object"):
        return ("one", "object." + func.attr)
    name = func.id if isinstance(func, ast.Name) else func.attr if isinstance(func, ast.Attribute) else ""
    if name in ALL_ARG_FUNCS:
        return ("all", name)
    return None


def inventory(path: Path) -> Inventory:
    """Every attribute name, import, builtin call and dynamic-access site in one source file."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    owner = _qualnames(tree)
    attrs: dict = collections.defaultdict(list)
    imports: dict = collections.defaultdict(list)
    called: dict = collections.defaultdict(list)
    ints: dict = collections.defaultdict(list)
    modules: list = []
    variable_sites: list = []
    name_sites: list = []
    builtins_reach: list = []
    call_funcs = {id(node.func) for node in ast.walk(tree) if isinstance(node, ast.Call)}
    bare_loads: list = []
    watched = BANNED_BUILTINS | NAME_ARG_FUNCS | {"__builtins__"}
    # Names bound to the builtins module (import builtins, import builtins as b).
    builtins_aliases = {alias.asname or alias.name for node in ast.walk(tree) if isinstance(node, ast.Import)
                        for alias in node.names if alias.name == "builtins"}

    def use(name: str, node) -> None:
        attrs[name].append(node.lineno)
        name_sites.append((name, node.lineno, owner.get(id(node), "")))

    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute):
            use(node.attr, node)
            if isinstance(node.value, ast.Name) and node.value.id in builtins_aliases:
                builtins_reach.append((node.attr, node.lineno))
        elif _MATCH_CLASS is not None and isinstance(node, _MATCH_CLASS):
            for name in node.kwd_attrs:  # case C(name=pattern) reads C().name
                use(name, node)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            parent = owner.get(id(node), "")
            name_sites.append((node.name, node.lineno, (parent + "." if parent else "") + node.name))
        elif isinstance(node, ast.Constant) and type(node.value) is int:
            ints[node.value].append(node.lineno)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                imports[alias.name].append(node.lineno)
                modules.append((alias.name, node.lineno))
                for name in alias.name.split(".") + ([alias.asname] if alias.asname else []):
                    name_sites.append((name, node.lineno, owner.get(id(node), "")))
        elif isinstance(node, ast.ImportFrom):
            module = "." * node.level + (node.module or "")
            for alias in node.names:
                imports[module + ":" + alias.name].append(node.lineno)
                # The imported name itself may be a module (from . import x, from .m import socket).
                modules.append((alias.name, node.lineno))
                if node.level == 0:
                    modules.append((module, node.lineno))
                    modules.append((module + "." + alias.name, node.lineno))
                    if module == "builtins":
                        builtins_reach.append((alias.name, node.lineno))
                for name in [alias.name] + ([alias.asname] if alias.asname else []):
                    name_sites.append((name, node.lineno, owner.get(id(node), "")))
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in BUILTIN_NAMES:
                called[node.func.id].append(node.lineno)
            dynamic = _dynamic_call(node)
            if dynamic is not None:
                mode, func_name = dynamic
                args = node.args[1:2] if mode == "one" else node.args
                if mode == "one" and len(node.args) < 2:
                    args = [None]
                target = node.args[0] if mode == "one" and node.args else None
                for arg in args:
                    folded = None if arg is None or isinstance(arg, ast.Starred) else _fold(arg)
                    if isinstance(folded, str):
                        for part in folded.split(".") if mode == "all" else [folded]:
                            use(part, node)
                            if isinstance(target, ast.Name) and target.id in builtins_aliases:
                                builtins_reach.append((part, node.lineno))
                    else:
                        variable_sites.append((func_name, node.lineno, owner.get(id(node), "")))
        elif isinstance(node, ast.Name) and node.id in watched:
            if node.id == "__builtins__" or (isinstance(node.ctx, ast.Load) and id(node) not in call_funcs):
                bare_loads.append((node.id, node.lineno))
    return Inventory(dict(attrs), dict(imports), modules, dict(called), variable_sites, bare_loads, dict(ints),
                     name_sites, builtins_reach)


def package_files(package_dir: Path) -> list:
    """Every file under ``package_dir`` (relative POSIX paths, sorted), except in __pycache__."""
    out = []
    for path in sorted(package_dir.rglob("*")):
        relative = path.relative_to(package_dir)
        if path.is_file() and "__pycache__" not in relative.parts:
            out.append(relative.as_posix())
    return out


class _Bucket:
    """Collects at most one failure per (rule, file), with every line and name involved."""

    def __init__(self) -> None:
        self._found: dict = {}

    def add(self, rule: str, file: str, lines, name: str, detail: str) -> None:
        entry = self._found.setdefault((rule, file), (set(), [], []))
        entry[0].update(line for line in lines if line is not None)
        if name not in entry[1]:
            entry[1].append(name)
        entry[2].append(detail)

    def failures(self) -> list:
        return [
            Failure(rule, file, tuple(sorted(lines)), tuple(names), "; ".join(details))
            for (rule, file), (lines, names, details) in sorted(self._found.items())
        ]


def allow_list_failures(package_dir: Path, lists=None) -> list:
    """R1 and R5.2: every file is a base file, and each file uses exactly what its list holds.

    Device names and (in modbus.py) integer literals must match their counts; every other
    attribute name is checked by membership."""
    lists = ALLOW_LISTS if lists is None else lists
    bucket = _Bucket()
    present = package_files(package_dir)
    for name in present:
        if name not in BASE_FILES:
            bucket.add("R1.6", name, (), name, "file is not one of the base files")
    for name in present:
        if name.endswith(".py") and name in BASE_FILES and name not in lists:
            bucket.add("R1.4", name, (), name, "file has no allow-list")
    for name in sorted(lists):
        expected = lists[name]
        path = package_dir / name
        if not path.is_file():
            bucket.add("R1.5", name, (), name, "listed file is not in the package")
            continue
        found = inventory(path)
        for attr, lines in sorted(found.attrs.items()):
            want = expected["device"].get(attr)
            if want is not None and want != len(lines):
                bucket.add("R1.4", name, lines, attr,
                           f"device name {attr!r} used {len(lines)} times, expected {want}, at lines {lines}")
            elif want is None and attr not in expected["attrs"]:
                bucket.add("R1.4", name, lines, attr, f"new attribute name {attr!r} at lines {lines}")
        if "ints" in expected:
            for value, lines in sorted(found.ints.items()):
                want = expected["ints"].get(value)
                if want is None:
                    bucket.add("R5.2", name, lines, value, f"new integer literal {value} at lines {lines}")
                elif want != len(lines):
                    bucket.add("R5.2", name, lines, value,
                               f"integer literal {value} used {len(lines)} times, expected {want}, at lines {lines}")
        for kind, used, allowed in (("import", found.imports, expected["imports"]),
                                    ("builtin call", found.builtins, expected["builtins"])):
            for entry, lines in sorted(used.items()):
                if entry not in allowed:
                    bucket.add("R1.4", name, lines, entry, f"new {kind} {entry!r} at lines {lines}")
        for kind, used, allowed in (("device name", found.attrs, expected["device"]),
                                    ("attribute name", found.attrs, expected["attrs"]),
                                    ("import", found.imports, expected["imports"]),
                                    ("builtin call", found.builtins, expected["builtins"]),
                                    ("integer literal", found.ints, expected.get("ints", {}))):
            for entry in sorted(allowed):
                if entry not in used:
                    bucket.add("R1.5", name, (), entry, f"listed {kind} {entry!r} is not used")
    return bucket.failures()


def deny_failures(package_dir: Path) -> list:
    """R5.3 and R6.4: a denied name is used only at its exempt sites. Never reads ALLOW_LISTS."""
    bucket = _Bucket()
    for name in package_files(package_dir):
        if not name.endswith(".py"):
            continue
        sites: dict = collections.defaultdict(list)
        for used, line, qual in inventory(package_dir / name).name_sites:
            if used in DENIED_NAMES:
                sites[(qual, used)].append(line)
        for (file, qual, used), count in DENY_EXEMPT.items():
            if file == name and (qual, used) not in sites:
                for rule in _deny_rules(used):
                    bucket.add(rule, name, (), used, f"{qual}: exempt use of {used!r} not found")
        for (qual, used), lines in sorted(sites.items()):
            allowed = DENY_EXEMPT.get((name, qual, used), 0)
            if len(lines) != allowed:
                for rule in _deny_rules(used):
                    bucket.add(rule, name, lines, used,
                               f"denied name {used!r} in {qual or 'module level'}: {len(lines)} uses, expected "
                               f"{allowed}, at lines {lines}")
    return bucket.failures()


def _module_matches(module: str, root: str) -> bool:
    return module == root or module.startswith(root + ".")


def static_rule_failures(package_dir: Path) -> list:
    """R2: imports (relative ones included), builtins (also through the builtins module) and
    dynamic access. Never reads ALLOW_LISTS (R2.6)."""
    bucket = _Bucket()
    for name in package_files(package_dir):
        if not name.endswith(".py"):
            continue
        found = inventory(package_dir / name)
        for module, line in found.modules:
            for homes, rule in ((LIBRARY_HOME, "R2.1"), (STDLIB_HOME, "R2.2")):
                for root, allowed in homes.items():
                    if _module_matches(module, root) and name not in allowed:
                        bucket.add(rule, name, [line], root, f"{module!r} imported outside {sorted(allowed)}")
            for root in BANNED_IMPORTS:
                if _module_matches(module, root):
                    bucket.add("R2.3", name, [line], root, f"banned import {module!r}")
        for builtin, lines in sorted(found.builtins.items()):
            if builtin in BANNED_BUILTINS:
                bucket.add("R2.4", name, lines, builtin, f"banned builtin call {builtin!r}")
        for builtin, line in found.builtins_reach:
            if builtin in BANNED_BUILTINS:
                bucket.add("R2.4", name, [line], builtin, f"banned builtin {builtin!r} taken from the builtins module")
        for attr, lines in sorted(found.attrs.items()):
            if attr in BANNED_ATTRS:
                bucket.add("R2.5", name, lines, attr, f"banned attribute name {attr!r}")
        for bare, line in found.bare_loads:
            if bare == "__builtins__":
                bucket.add("R2.5", name, [line], bare, "the name __builtins__")
            elif bare in BANNED_BUILTINS:
                bucket.add("R2.4", name, [line], bare, f"banned builtin {bare!r} used without a call")
            else:
                bucket.add("R2.7", name, [line], bare, f"{bare!r} used without a call (an alias)")
        sites: dict = collections.defaultdict(list)
        for func_name, line, qual in found.variable_sites:
            sites[qual].append((func_name, line))
        for (file, qual), count in VARIABLE_NAME_SITES.items():
            if file == name and qual not in sites:
                bucket.add("R2.7", name, (), qual, f"{qual}: expected {count} variable-name sites, found 0")
        for qual, entries in sorted(sites.items()):
            allowed = VARIABLE_NAME_SITES.get((name, qual), 0)
            if len(entries) != allowed:
                lines = [line for _, line in entries]
                for func_name, _ in entries:
                    bucket.add("R2.7", name, lines, func_name,
                               f"{qual or 'module level'}: {len(entries)} variable-name sites, expected {allowed}")
    return bucket.failures()


# ---------------------------------------------------------------- pins
#
# Every function, every class body and every module body in the device-facing files is pinned
# by a hash of its syntax tree. Any edit to that code, even one that keeps every name, literal
# and list above, changes a pin, and the test fails until the pins are regenerated in the same
# pull request, so the diff names each changed function.

# Every .py file the R1.6 walk finds is pinned (R7.1). A pin failure in one of the six files the
# first pin rule named is labelled R6.2; in any other file, a new one included, R7.1.
R6_PIN_FILES = frozenset({"modbus.py", "s7.py", "enip.py", "opcua.py", "rws.py", "_target.py"})
PIN_COMMAND = "python -m tests.test_read_only_scan --print-pins"
_DEFS = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)


def _canon(node, root) -> str:
    """``ast.dump`` of ``node`` without line and column attributes, with fields that are empty
    or None left out (as on Python 3.13 and later, so Python 3.11 and 3.14 give the same text).
    A function or class nested in ``root`` stands as a marker with its name: it has its own pin."""
    if isinstance(node, ast.AST):
        if node is not root and isinstance(node, _DEFS):
            return "Nested(" + type(node).__name__ + "," + node.name + ")"
        parts = []
        for field in node._fields:
            value = getattr(node, field, None)
            if value is None or (isinstance(value, list) and not value):
                continue
            parts.append(field + "=" + _canon(value, root))
        return type(node).__name__ + "(" + ",".join(parts) + ")"
    if isinstance(node, list):
        return "[" + ",".join(_canon(item, root) for item in node) + "]"
    return type(node).__name__ + ":" + repr(node)


def _pin(node) -> str:
    return hashlib.sha256(_canon(node, node).encode("utf-8")).hexdigest()


def pin_prefix(name: str) -> str:
    """The key prefix of a package file: ``modbus.py`` gives ``modbus``, ``a/b.py`` gives ``a.b``."""
    return name[:-3].replace("/", ".")


def python_files(package_dir: Path) -> list:
    """Every .py file of the R1.6 walk (relative POSIX paths, sorted)."""
    return [name for name in package_files(package_dir) if name.endswith(".py")]


def file_pins(path: Path, stem: str = "") -> dict:
    """``{qualified name: (pin, line)}`` for the module body (``<stem>.<module>``), each class
    body and each function in one file. A repeated qualified name gets ``#2``, ``#3``..."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    stem = stem or path.stem
    pins = {stem + ".<module>": (_pin(tree), 1)}

    def visit(node, qual: str) -> None:
        for child in ast.iter_child_nodes(node):
            inner = qual
            if isinstance(child, _DEFS):
                inner = qual + "." + child.name
                key, number = inner, 1
                while key in pins:
                    number += 1
                    key = f"{inner}#{number}"
                pins[key] = (_pin(child), child.lineno)
            visit(child, inner)

    visit(tree, stem)
    return pins


def package_pins(package_dir: Path) -> dict:
    """``{qualified name: (pin, file, line)}`` over every .py file of the R1.6 walk (R7.1)."""
    out = {}
    for name in python_files(package_dir):
        for key, (pin, line) in file_pins(package_dir / name, pin_prefix(name)).items():
            out[key] = (pin, name, line)
    return out


def _pin_rule(file: str) -> str:
    return "R6.2" if file in R6_PIN_FILES else "R7.1"


def _pinned_file(key: str, files) -> str:
    """The file a pin key belongs to: the longest file prefix that the key starts with."""
    owners = [name for name in files if key.startswith(pin_prefix(name) + ".")]
    return max(owners, key=len) if owners else key.split(".", 1)[0] + ".py"


def pin_failures(package_dir: Path, pins=None) -> list:
    """R6.2 and R7.1: a changed pin, a new function, class or file, or a removed one, by
    qualified name, over every .py file in the package."""
    pins = PINS if pins is None else pins
    bucket = _Bucket()
    found = package_pins(package_dir)
    hint = f"if the change is intended, run {PIN_COMMAND!r} in the package root and replace PINS"
    for key, (pin, file, line) in sorted(found.items()):
        if key not in pins:
            bucket.add(_pin_rule(file), file, [line], key,
                       f"new function, class or file {key} at line {line}; {hint}")
        elif pins[key] != pin:
            bucket.add(_pin_rule(file), file, [line], key, f"{key} changed (line {line}); {hint}")
    files = set(BASE_FILES) | set(python_files(package_dir))
    for key in sorted(set(pins) - set(found)):
        file = _pinned_file(key, [name for name in files if name.endswith(".py")])
        bucket.add(_pin_rule(file), file, (), key, f"pinned {key} is not in the package; {hint}")
    return bucket.failures()


def format_pins(package_dir: Path) -> str:
    """The PINS literal for ``package_dir``, ready to paste."""
    lines = ["PINS: dict = {"]
    for key, (pin, _, _) in sorted(package_pins(package_dir).items()):
        lines.append(f'    "{key}": "{pin}",')
    lines.append("}")
    return "\n".join(lines)


ALLOW_LISTS: dict = {
    "__init__.py": {
        "device": {},
        "attrs": frozenset(),
        "imports": frozenset({
            "._errors:ConfigError", "._errors:DependencyMissingError", "._errors:HarnessError",
            "._record:FORCE_STATES", "._record:ReadingRecord", "._record:SCHEMA_VERSION", "._record:STATES",
            "._record:VALUE_TYPES", "._redact:Secret", "._redact:install_log_redaction", "._settings:EnipSettings",
            "._settings:ModbusSettings", "._settings:OpcUaSettings", "._settings:RwsSettings",
            "._settings:S7Settings",
        }),
        "builtins": frozenset(),
    },
    "_errors.py": {
        "device": {},
        "attrs": frozenset(),
        "imports": frozenset({
            "__future__:annotations",
        }),
        "builtins": frozenset(),
    },
    "_record.py": {
        "device": {},
        "attrs": frozenset({
            "address", "error", "force_state", "get", "hex", "isoformat", "name", "now", "quality_raw",
            "received_at", "schema_version", "source_id", "source_timestamp", "state", "total_seconds", "tzinfo",
            "utc", "utcoffset", "value", "value_type",
        }),
        "imports": frozenset({
            "._errors:ConfigError", "._redact:redact", "__future__:annotations", "dataclasses:dataclass",
            "dataclasses:fields", "datetime:datetime", "datetime:timedelta", "datetime:timezone", "typing:Optional",
            "typing:Union",
        }),
        "builtins": frozenset({
            "frozenset", "getattr", "isinstance", "type",
        }),
    },
    "_redact.py": {
        "device": {},
        "attrs": frozenset({
            "Filter", "Formatter", "Lock", "LogRecord", "Logger", "__setattr__", "_value", "add", "append", "args",
            "b64encode", "compile", "decode", "dumps", "encode", "exc_info", "exc_text",
            "end", "find", "finditer", "formatException", "getMessage", "group", "handle", "isalnum", "isascii",
            "join", "msg", "name", "reveal", "search", "split", "stack_info", "start", "startswith", "sub", "update",
        }),
        "imports": frozenset({
            "__future__:annotations", "base64", "json", "logging", "re", "threading", "urllib.parse:quote",
            "urllib.parse:quote_plus",
        }),
        "builtins": frozenset({
            "AttributeError", "TypeError", "bool", "bytearray", "getattr", "hash", "isinstance", "len", "repr", "set",
            "setattr", "sorted", "str",
        }),
    },
    "_settings.py": {
        "device": {},
        "attrs": frozenset({
            "PathLike", "S_ISLNK", "S_ISREG", "__setattr__", "allow_fast_poll", "allow_insecure", "application_uri",
            "auth_scheme", "ca_bundle", "client_key", "compile", "compressed", "connect_timeout", "connection_type",
            "endpoint_path", "endpoint_url", "fspath", "getLogger", "host", "ip_address", "isfinite", "join",
            "lower", "lstat", "match", "max_age", "name", "password", "poll_interval", "port", "rack",
            "read_timeout", "replace", "reveal", "rws_version", "security_mode", "security_policy", "slot", "split",
            "st_mode", "startswith", "strip", "unit_id", "use_https", "username", "warning",
        }),
        "imports": frozenset({
            "._errors:ConfigError", "._redact:Secret", "._redact:register_pair", "__future__:annotations",
            "dataclasses:dataclass", "dataclasses:field", "ipaddress", "logging", "math", "os", "re", "stat",
            "typing:Optional", "typing:Union",
        }),
        "builtins": frozenset({
            "float", "getattr", "isinstance", "len", "type",
        }),
    },
    "_target.py": {
        "device": {},
        "attrs": frozenset({
            "Lock", "Thread", "append", "get", "is_alive", "join", "monotonic", "sleep", "start",
        }),
        "imports": frozenset({
            "._errors:ConfigError", "__future__:annotations", "contextlib:contextmanager", "threading", "time",
            "typing:Any", "typing:Callable", "typing:Iterator", "typing:Optional", "typing:Sequence",
            "typing:TypeVar",
        }),
        "builtins": frozenset({
            "isinstance", "len", "list",
        }),
    },
    "enip.py": {
        "device": {
            "LogixDriver": 1, "__cause__": 1, "__context__": 1, "_sock": 1, "close": 2, "error": 1, "open": 2,
            "read": 2, "settimeout": 2, "shutdown": 1, "sock": 1, "socket_timeout": 2, "type": 1, "value": 1,
        },
        "attrs": frozenset({
            "SHUT_RDWR", "__setattr__", "_driver", "append", "compile", "connect_timeout", "get", "host", "lower",
            "match", "max_age", "poll_interval", "port", "read_timeout", "slot", "source_id", "strip", "target_key",
            "timeout", "upper",
        }),
        "imports": frozenset({
            "._errors:ConfigError", "._errors:DependencyMissingError", "._record:ReadingRecord", "._record:make",
            "._record:utc_now", "._redact:install_log_redaction", "._settings:EnipSettings", "._settings:url_host",
            "._target:check_addresses", "._target:parse_all", "._target:run_bounded", "._target:target_session",
            "__future__:annotations", "pycomm3", "re", "socket", "typing:Any", "typing:Optional",
        }),
        "builtins": frozenset({
            "AttributeError", "any", "callable", "enumerate", "float", "frozenset", "getattr", "isinstance", "len",
            "str", "type", "zip",
        }),
    },
    "modbus.py": {
        "device": {
            "close": 1, "create_connection": 1, "recv": 1, "sendall": 1, "settimeout": 1,
        },
        "attrs": frozenset({
            "IGNORECASE", "__init__", "_arm", "_deadline", "_read_timeout", "_recv_exact", "_sock", "_tid",
            "_unit_id", "append", "compile", "connect_timeout", "count", "dtype", "error", "function_code", "group",
            "host", "join", "lower", "match", "max_age", "monotonic", "offset", "pack", "poll_interval", "port",
            "read_timeout", "reason", split("req", "uest"), "socket", "source_id", "state", "target_key", "timeout",
            "unit_id", "unpack", "value",
        }),
        "imports": frozenset({
            "._errors:ConfigError", "._record:ReadingRecord", "._record:make", "._record:utc_now",
            "._settings:ModbusSettings", "._target:check_addresses", "._target:parse_all",
            "._target:target_session", "__future__:annotations", "dataclasses:dataclass", "re", "socket", "struct",
            "time", "typing:Optional",
        }),
        "builtins": frozenset({
            "bool", "enumerate", "float", "frozenset", "int", "isinstance", "len", "super",
        }),
        "ints": {
            0: 12, 1: 20, 2: 13, 3: 4, 4: 2, 7: 1, 128: 1, 254: 1, 65535: 1, 65536: 1,
        },
    },
    "opcua.py": {
        "device": {
            "Boolean": 1, "Byte": 1, "ByteString": 1, "Client": 1, "Dimensions": 1, "Double": 1, "Float": 1,
            "Int16": 1, "Int32": 1, "Int64": 1, "MessageSecurityMode": 1, "NodeId": 1, "SByte": 1,
            "SourceTimestamp": 1, "StatusCode": 2, "String": 1, "UInt16": 1, "UInt32": 1, "UInt64": 1, "UaError": 1,
            "UaStatusCodeError": 1, "Value": 2, "VariantType": 2, "application_uri": 3, "args": 1, "code": 1,
            "connect": 1, "description": 1, "disconnect": 1, "disconnect_socket": 1, "from_string": 1,
            "get_node": 1, "is_array": 1, "is_good": 1, "name": 3, "product_uri": 1, "read_data_value": 2,
            "secure_channel_timeout": 1, "session_timeout": 1, "set_password": 1, "set_security": 1, "set_user": 1,
            "ua": 3, "value": 3,
        },
        "attrs": frozenset({
            "AbstractEventLoop", "CLIENT_AUTH", "COMMON_NAME", "CancelledError", "CertificateBuilder", "Encoding",
            "ExtendedKeyUsage", "KeyUsage", "Name", "NameAttribute", "NoEncryption", "O_CREAT", "O_EXCL",
            "O_NOFOLLOW", "O_WRONLY", "PEM", "PKCS8", "PathLike", "PrivateFormat", "SHA256",
            "SubjectAlternativeName", "TimeoutError", "UniformResourceIdentifier", "__name__", "_client",
            split("add_ex", "tension"), "all_tasks", "append", "astimezone", "call_soon_threadsafe", "cancel",
            "client_certificate", "client_key", "close", "compile", "connect_timeout", "create_task", "done",
            "endpoint_url", "error", "fspath", "gather", "generate_private_key", "get", "is_closed", "isdir",
            "issuer_name", "join", "lexists", "lower", "match", "max_age", "new_event_loop", "not_valid_after",
            "not_valid_before", "now", "open", "password", "path", "poll_interval", "pop", "private_bytes",
            "public_bytes", "public_key", "quality_raw", "random_serial_number", "read_timeout", "received_at",
            "replace", "reveal", "run_until_complete", "secured", "security_mode", "security_policy",
            "serial_number", "server_certificate", "shutdown_asyncgens", "sign", "source_id", "source_timestamp",
            "state", "strip", "subject_name", "target_key", "tzinfo", "username", "utc", "wait_for",
            split("wr", "ite"),
        }),
        "imports": frozenset({
            "._errors:ConfigError", "._errors:DependencyMissingError", "._record:ReadingRecord", "._record:make",
            "._record:utc_now", "._redact:install_log_redaction", "._settings:OpcUaSettings",
            "._settings:check_private_key_file", "._target:check_addresses", "._target:parse_all",
            "._target:run_bounded", "._target:target_session", "__future__:annotations", "asyncio", "asyncua",
            "asyncua.crypto:security_policies", "asyncua:ua", "cryptography.hazmat.primitives.asymmetric:rsa",
            "cryptography.hazmat.primitives:hashes", "cryptography.hazmat.primitives:serialization",
            "cryptography.x509.oid:ExtendedKeyUsageOID", "cryptography.x509.oid:NameOID", "cryptography:x509",
            "datetime:datetime", "datetime:timedelta", "datetime:timezone", "os", "re", "typing:Any",
            "typing:Optional",
        }),
        "builtins": frozenset({
            "bool", "enumerate", "getattr", "int", "isinstance", "len", "max", "memoryview", "str", "type",
        }),
    },
    "rws.py": {
        "device": {
            "BaseTransport": 1, "BasicAuth": 1, "Client": 1, "DigestAuth": 1, "HTTPTransport": 1, "Response": 1,
            "SSLContext": 2, "SyncByteStream": 1, "Timeout": 1, "TimeoutException": 1, "close": 6, "content": 2,
            "cookies": 1, "extensions": 2, "get": 33, "handle_request": 1, "headers": 2, "is_stream_consumed": 1,
            "iter_raw": 1, "load_verify_locations": 2, "method": 1, "status_code": 2,
        },
        "attrs": frozenset({
            "CERT_REQUIRED", "PROTOCOL_TLS_CLIENT", "TLSVersion", "TLSv1_2", "__init__", "_budget", "_cache",
            "_cached", "_client", "_deadline", "_et", "_host", "_httpx", "_last", "_next_page", "_parse", "_port",
            "_response", "_scheme", "_signal_list", "_stop", "add", "answered", "append", "attrib", "auth_scheme",
            "base", "base_url", "broken", "ca_bundle", "check_hostname", "children", "compile", "connect_timeout", "decode",
            "extend", "fromstring", "fullmatch", "get_default_verify_paths", "group", "has_cookie", "host",
            "hostname", "isdir", "isfile", "isfinite", "items", "keylog_filename", "loads", "logout", "lower",
            "match", "max_age", "minimum_version", "monotonic", "names", "netloc", "next_links", "openssl_cafile",
            "openssl_capath", "partition", "password", "path", "poll_interval", "pop", "port", "query",
            "read_timeout", "reason", "repeated", "resolve", "reveal", "rsplit", "rws_version", "scalar", "scheme", "session",
            "setdefault", "signal", "sleep", "source_id", "split", "state", "stop_reason", "strip",
            "tag", "target_key", "text", "use_https", "username", "values", "verify_mode", "version",
            "wait",
        }),
        "imports": frozenset({
            "._errors:ConfigError", "._errors:DependencyMissingError", "._record:ReadingRecord", "._record:make",
            "._record:utc_now", "._redact:install_log_redaction", "._settings:RwsSettings", "._settings:host_key",
            "._target:check_addresses", "._target:parse_all", "._target:target_session", "__future__:annotations",
            "defusedxml:ElementTree", "httpx", "json", "math", "os", "re", "ssl", "time", "typing:Any",
            "typing:Optional", "urllib.parse:urljoin", "urllib.parse:urlsplit",
        }),
        "builtins": frozenset({
            "any", "bool", "dict", "enumerate", "float", "frozenset", "int", "isinstance", "iter", "len", "list", "range",
            "reversed", "set", "str", "super", "type",
        }),
    },
    "s7.py": {
        "device": {
            "Client": 1, "DB": 1, "MK": 1, "PA": 1, "PE": 1, "client": 1, "close": 1, "connect": 2,
            "create_connection": 1, "disconnect": 3, "read_area": 2, "set_connection_type": 1, "set_param": 3,
        },
        "attrs": frozenset({
            "IGNORECASE", "__setattr__", "_client", "append", "area", "bit", "byte", "compile", "connect_timeout",
            "connection_type", "db_number", "dtype", "group", "host", "lower", "match", "max_age", "poll_interval",
            "pop", "port", "rack", "read_timeout", "setup", "size", "slot", "source_id", "target_key", "timeout",
            "unpack", "upper",
        }),
        "imports": frozenset({
            "._errors:ConfigError", "._errors:DependencyMissingError", "._record:ReadingRecord", "._record:make",
            "._record:utc_now", "._redact:install_log_redaction", "._settings:S7Settings",
            "._target:check_addresses", "._target:parse_all", "._target:run_bounded", "._target:target_session",
            "__future__:annotations", "dataclasses:dataclass", "re", "snap7", "snap7.client", "snap7.types:Areas",
            "socket", "struct", "typing:Any", "typing:Optional",
        }),
        "builtins": frozenset({
            "AttributeError", "bool", "bytes", "enumerate", "float", "int", "isinstance", "len", "max", "str",
        }),
    },
}

# Generated by PIN_COMMAND on the reviewed source; one line per function or class body.
PINS: dict = {
    "__init__.<module>": "800a5beb821c18d0c8b31e648a4707f8b068757f401f9d1852023498a15f2379",
    "_errors.<module>": "ac3a82a7f266f59b32ec27fa5fb9c9b2aae6469b8c75c4f1df916d5559431adb",
    "_errors.ConfigError": "a784d6793d56e24722c70ccdc45891c46ece352ab1a8a2c44ee195e550d47854",
    "_errors.DependencyMissingError": "50e578fe9e775851061815452b429e6fd35aa172ba9602e06470ad8458c555c1",
    "_errors.HarnessError": "d3f4f2a42290fbafc339a9aed116d505ef323f6bac78ba53ec580fd5956ebed1",
    "_record.<module>": "27695ec7596866aa7a93754d295e0000874fabf23d447ed4eba24689935894a6",
    "_record.ReadingRecord": "936dbdd3f18dbeb95928c1bac1352bfe383505c07a5bf120d4e7b43b4e1de331",
    "_record.ReadingRecord.__post_init__": "cc082abe0462425b60b7dbfaf12b311f13be73a1e36d553994689c663daebaea",
    "_record.ReadingRecord.as_dict": "76009099a6f15f97f5a612867675446e932236ff7a275d09720be95d38ef24e1",
    "_record._is_utc": "f2c58d4e536ab878fcda6868252d03bb8a5451b235f7ffafd3a71f42215707a2",
    "_record.make": "db17e4ded5885bee7b4f377641ed99aa7af22c516332c58f7697536c353b3629",
    "_record.utc_now": "d1cc33595787fccfff86beae250c66f5d7257c3081606d95137fb801584fa412",
    "_redact.<module>": "630fe644f6b51d16e271cfbbeae38f4b96082b5dd51646e9818c6b37306d93f1",
    "_redact.RedactingFilter": "791bcbd2ae3590c414645fc313d414a81e690c0feac777d412bd55b5e0e9f95e",
    "_redact.RedactingFilter.filter": "6296280acac76bde54f1f8291c837cdb6f592d0df16c7f849da52a00e4f7be3e",
    "_redact.Secret": "e7a3c16a2c8e7781d41b9e81d6682140f4a7dbc1ac50efc13abeac588e6a51fe",
    "_redact.Secret.__bool__": "712caf26e6e235453883d816e6bfef36b28857da91b1330042081f0b64ffff7d",
    "_redact.Secret.__eq__": "832273f895aba274c5cde260a162562e5fac86ed1a1059afdea19c94d38d8100",
    "_redact.Secret.__format__": "dab76b42879ebfc5300159eb770d19b4739cdd51331076769ae241687b6649ac",
    "_redact.Secret.__hash__": "b1f4da5db2bfa92eb411f424146129c8abefab59d32446c9813632865e8ac14a",
    "_redact.Secret.__init__": "f0264518b15e0b813379097421a48cef2b65d6f7a7bfd7f2be1ea4e4d7d07c34",
    "_redact.Secret.__reduce__": "c9371809f094e7b987c2532e6f854511cf22a487b227c65fe693313454d33a2b",
    "_redact.Secret.__repr__": "10783d3d4f7b68bd790faea4e90e0afc3a1c4b56cd128989201e4bf3a9ccf830",
    "_redact.Secret.__setattr__": "a1451666b0b0926debf159407cb5c565930d3c7cec3a75858f40aee1d1ace860",
    "_redact.Secret.reveal": "d52cd30a0eb52a01b95eb9c400f785d5173123a1ed32db6b9c3168cd896334f9",
    "_redact._cookie_spans": "e52f6930d859e8b22022c65335d61f8c8ce364be0a114a7fa3a8a12cb3dcac3c",
    "_redact._covered": "a2567486e7c1398f073e8226e3cfb9f717cf7433ed3117d21b938068d32cd2c3",
    "_redact._escaped_forms": "6ca032c45067e8eaebd027cd4e72e71f6018a478e1114408a52a2f3aa978e582",
    "_redact._is_edge": "b14992150da826e5704114d9018ad12407e07965876abc3d27f4d58451c587e1",
    "_redact._line_end": "42eb4217e9c8cdae0a048ed3d561fdcfb2e98e88c0c9ff2b31369eb9a1b00c5a",
    "_redact._mask_spans": "7e17e0120c004d7c9122c21aa093e35fb7e632621b04f059b862cb52be624c33",
    "_redact._quoted": "b4da9650a55e04fb7436a1a9c646363e6f7a59a51da57e23e59ced7097b6582e",
    "_redact._secret_spans": "d3ef880e169f8dbd0009cb9cb2cdbe496946c5996b85a46c30f7d8d954043d30",
    "_redact.install_log_redaction": "689195dd4df38486350186242b3166d9b836e669e2b5fc2fb7b37aab3d40998a",
    "_redact.install_log_redaction.handle": "f05a9994d0e2d9e7baa87442f6cd529ddcfbdab75eda2f4b51b1ca6b0e8f6659",
    "_redact.redact": "db9563fa229cb8a3271c9473935011bd4b2748d1f3fc39c8222b61cb6dd0c09c",
    "_redact.register": "a99e75ad57e0445651aa5f3088715db102bdcfd6077d59c278e401bd029276b5",
    "_redact.register_pair": "04e5c91bb613c2b394a1349c0c45405848a8134d403bc81c8885cda029fa4476",
    "_redact.scrub_record": "04897e5056a77f1c7ea9dc79a0b4a4331f8bb6b8e2ef9ca621ddb39f91aac84c",
    "_settings.<module>": "0be1d52bb3d9207350260891fa5b5b11d832f71ea0bca4c7ab6781c33e0279b2",
    "_settings.EnipSettings": "94b821ad4b6d9ed6ae9c087c32a142d399d74d17905db6facc23507ee226fe65",
    "_settings.EnipSettings.__post_init__": "0a57f0cbd212f8827077552747422cfe79304081d3ea505f785cfed09d3a5daf",
    "_settings.EnipSettings.source_id": "556aac9aa914f278e083d191773e6dfda3efbed807e46915bfca370b5bfcb74a",
    "_settings.EnipSettings.target_key": "6f151301d2db237b3cb7b823275bb7554d0d1f5255ed6036e47b2bcca3ec26d4",
    "_settings.ModbusSettings": "b31475fb1af2306bb814fb20cca72c3f84acb28bf82efc8b528d29928db16b02",
    "_settings.ModbusSettings.__post_init__": "73bfe1ba70791b93b25f5b1ce57d07a3555522afd2251e6c83279f3d7bf1d366",
    "_settings.ModbusSettings.source_id": "da2ae1b9b856551920fd400e34bb4784902d116aadca3ed2e70a9dd646709caf",
    "_settings.ModbusSettings.target_key": "63cf97c56407981a04b9b9aecb4b9c59293a1a8177a0f0f0f234f6afeb63cf18",
    "_settings.OpcUaSettings": "63b77e5a11676335926a1fd4b0c88ad43d82697e9c09478f8bacd394444df88a",
    "_settings.OpcUaSettings.__post_init__": "f46f5b5f8b5eedcdded0dfed236f26b2da06c2f95464df9cd97468d104bb2f4f",
    "_settings.OpcUaSettings.endpoint_url": "1209bd017493128e77eb33aef261bfa0260cf4719c1170167e09406bd00e36ed",
    "_settings.OpcUaSettings.secured": "47078b3d5559884f47d08f76e49564fef9cf910ab8c918ba3c8c7b4123a400c4",
    "_settings.OpcUaSettings.source_id": "08e593273551a7391827333853073f758d0f0b80a6023a66b0f20a2f1236bf8c",
    "_settings.OpcUaSettings.target_key": "f61b496bcdfc76a5e5587fdc5685aecde67a58eba781596fbead5534d75ef78f",
    "_settings.RwsSettings": "2468087200cdc449b604a958ae5b6139ca906ec7e1e5ff5bfdbff2c8f95a46c2",
    "_settings.RwsSettings.__post_init__": "cc26ef47f02b381a98ca6fc051f9aea2a1878ceb5c92baf3131c8df686468784",
    "_settings.RwsSettings.base_url": "e4bdb0c1ccc29be78feef6668eb1ed2f7245181d4fa27eada21501bc785b0b42",
    "_settings.RwsSettings.source_id": "90130705c3c538ac426ee6ab8e59ec93209993dc4264e1314f8d1be2aa7c8ed0",
    "_settings.RwsSettings.target_key": "32a16cfff1acb06f98e42c2017db86415af738cc375a190d06e6d782cae9fa61",
    "_settings.S7Settings": "daf55143a9ad13f5b9119cd7e6708bddb9880f010d1b9e8ad8299ed166fc6860",
    "_settings.S7Settings.__post_init__": "530ae5d053bc2f6e05411e092c8959ccb76ea382767aa59db6f1b83b3f222115",
    "_settings.S7Settings.source_id": "6744fe8a5bc0264c29a82320a66883a67bc2b3ad41d6a07f9d59cd736fbf7beb",
    "_settings.S7Settings.target_key": "aa02c55dcc1fdc16e5be1dd590cdda3280508b4a6412beb6de2971e960a5ead0",
    "_settings._credentials": "b8d535ac0a8cf15860f29ff713b18b4b36da54e24a029dd72bd6436764132067",
    "_settings._is_number": "547945a45a716b1705fa2a452dfd609476b841a218e5e2accc31d95a533f7ed2",
    "_settings._optional_path": "32f7fac5eb08116b0bc04b0adf28accd55825cd90bda1904b250b2493a4f76c5",
    "_settings._parse_ip": "dabd8362c19c96643dcec9259670c7c0bf9a06ace09b6c908bb1dec294b08862",
    "_settings._secret": "0f25b027956c20db9403784df3874588d2a81412e55b7b14ac3dbb4e6082a436",
    "_settings._set": "c1a7ffabdfbd083da57d7579d2b993293dcc2aae28daaeb70b0687d79c4616cb",
    "_settings._timing": "e8e70f153c17f62948526d0bd1a75a112a05147d1ad7c59cdc055d1389e7ee73",
    "_settings.canonical_endpoint_path": "b7ae0f4e844412f95c4bc09a6d8c3b732579f9f3720c7a5cd55ac02727bf6f10",
    "_settings.check_bool": "7ee8865bb600f65da02512ce8e035d50f7db8d40208b3ad4a61e07275d4ff6a7",
    "_settings.check_host": "8e1c27288f124050de6c7f560504674034b2d2950fc6737ba82685fb2773e01a",
    "_settings.check_int": "8b65ca2fb7679b75be760b2f18d56e21305f89fbd336198da0c7ebb93e86d86c",
    "_settings.check_max_age": "2951f1d8647cc47d9905db8e61ce2fdc225970c9b89d5dd5ff84beddd8ccf3cd",
    "_settings.check_poll": "6de05dde1673d8858507ae4800105da5603879461109caea36a277a5049c8e37",
    "_settings.check_private_key_file": "121d5cc415dd6869f12254164e8f76327a140bc3c0b6e7447bd98f0a75ac5ed7",
    "_settings.check_timeout": "e056eba7022461b84567a31020677a496ec51ce80366da096abf41bbb7c1c320",
    "_settings.host_key": "6221bac5b562d505c3c1f9386453e7b6521010a5f77ee4197244c50f674de88c",
    "_settings.url_host": "8c96848db060ec28c640a54bcab188b7b6f1753e471689509e53d503db4139fe",
    "_target.<module>": "a554595db1375f453ef750c2593e867bdd16c1bd643a2b6f6dc97bd957efd0fa",
    "_target._lock_for": "468f489e16a149a61dcd20a4a13e1cfd6c2435d45efadbb82771221ee23051a1",
    "_target._quietly": "420f8a7b733c936a45fdbd93f2746e4df4ed55f0e4410265ff4f99d0527c0d46",
    "_target.check_addresses": "2b91eea8949b6399bdab5c34891a4c1a56a82ec5d83f40728c0bf88b3d1c6886",
    "_target.parse_all": "7601a54cc0c619be840f5f1b0041f629a7816cf6915dc7e72b3180140df8f0cc",
    "_target.run_bounded": "381c3a64b25de6c026988b2158b750877a7fac5b961a2c7971dc4969f85817cb",
    "_target.run_bounded.runner": "18866d1036f31ab0f882fa97a96e5ee8d8b82a62ba361e4f422a3ea53f823f6b",
    "_target.target_session": "766b56e6936ab900e075b930c1536f5bc20f9bd749c2194525aaf407e5ce35e1",
    "enip.<module>": "a122000f714e2b6eeebe22ccafa29160f884b4e9b929fdd2a5c378104ad7b650",
    "enip._ReadOnlyDriver": "9561ce84b23050e30ada50a19f70a1919072eb4b0d646cd895120780146cca91",
    "enip._ReadOnlyDriver.__getattr__": "72638e32ea61a6c812daedb8da28f7244176339b2cfd696a22e05acfb5fc206b",
    "enip._ReadOnlyDriver.__init__": "4ab37504af051b692de02017c93204bfa92abadc53e057031d5b955db0aee5d0",
    "enip._ReadOnlyDriver.__setattr__": "4db4ec076e3a151bd2277db0a7471bcf70d618436231a31c490fb861ba696cbd",
    "enip._ReadOnlyDriver.close": "675395e1162624e3ca94adbf359156a141c306f115cc0f318f1f8c55b940f301",
    "enip._ReadOnlyDriver.open": "0e2923c38d72a30f1ec4466783fef62bde66fe2ccd50e10e6e3e6586204abfab",
    "enip._ReadOnlyDriver.read": "5bbce394280252c908eaf7bec03dcd0a4bff55c374cb815bfb44ffe3756a202f",
    "enip._caused_by_timeout": "0213277f3431304a64c1a003b965a91726e281c55031071301c6741a23505fe2",
    "enip._classify": "48e8bae4fddabad3923a7de6ebd2b9e38a8e462d4b6d50c8d00810ce00b179f6",
    "enip._exchange": "2af2baa3bb7ca5fc218d9c98e84ad8281520505e7871f09715066a83136fcba7",
    "enip._live_socket": "c55c3b1fce51aa7f6725d1bb408a224283717b6d6276b25d1b1fb18440e771a4",
    "enip._load": "a325863daddadacdd21e0ec94c2d6bfeffc8824555a3f4b4e2622063a678762c",
    "enip._path": "e06e2b8bf49b847558961e8126346ea47a726acedbae0a30080c3fe7f6bc65d5",
    "enip._set_live_timeout": "1acec57294dfb0ddfe213cc7900e3f90864fa0580ddbf7fe52e70401d813d555",
    "enip._shutdown": "ef0758367c3055698367f240ade59296db21f8799c9669effb00022665a2dd3d",
    "enip.parse_address": "e139fac3b5c4425d4858e190841fb16b3bb974934c5b06bd22674be572ffed0a",
    "enip.read": "4f5e19c177d45a1cddc7d757eb07eded4752a25a925a55d86728fbfe0e63150c",
    "enip.read.record": "3ebf6ece820f7b3ffe22b05633c2a6d04a6073c05938b75e3247cbec6a54a14f",
    "modbus.<module>": "a06ef5588e609592e17f11a15363b7319cac000c72340bfc78813a7f1f940c35",
    "modbus._Address": "da35d3df3f061cd28ea804ff1842b39bcd7fd900695979cce51f50fc547f28f1",
    "modbus._Broken": "386d03899d652dbca4178038a91f0917f8bc2cbd7762e416d745387a5830b7af",
    "modbus._Broken.__init__": "20dc2043385454d18f02938d76318267b4fb85fdeb531ec09f1986423b96816e",
    "modbus._Connection": "d58bdea413f4e17c4357114d6ee6889ef16f7cea1b46b295d44f56d9766ceee5",
    "modbus._Connection.__init__": "08f63e020581682254a3c787949eda1d15dfcd7c57ad91e4f7669e2248d08a59",
    "modbus._Connection._arm": "cb891d1d304c36917e46fcf54d312681436068ac4205ed3afd93ed51461d30bf",
    "modbus._Connection._recv_exact": "a5652f0c50ba027908e40a37ad27588b4914c2064a145c7873a32a7fdae1d66d",
    "modbus._Connection.request": "37e01341dab20732741501f77dc751132e8f47d16e1a94de372b343846f79346",
    "modbus._Outcome": "c9fba130af4eeb6a8a4993686dee48c77cac0fc2bb5f39e686487cab5c3c2f85",
    "modbus._Outcome.__init__": "0f2232887ccc305b62964d6786a3ccc01311c2931c251e43c1527219d693899e",
    "modbus._connect": "2d13f2c6cf55f089febfb1fd11a82bcc26b099d6c08f81f894ade34a14b85e91",
    "modbus._connect_error": "8a603b2893932e0233bea495e1512f2d4a47f665b7a689fddb9bcb25295ea7c8",
    "modbus._decode": "10e9fa9f790a9282e00fcb9d593ddcae165e94fde45820d6eb2c8d69d1ab276c",
    "modbus._io_reason": "5d360125a2873e0bf2f3f7c03d5d231a200f5aa72ed59a8a0fc1cdbc5b8cc84a",
    "modbus._read_one": "9557b377f9339f6e3e3c9f12967629f7ab8ac3e5e16c7088bbcdc301a5bd65d2",
    "modbus.parse_address": "bb9507030612c5ca3a95c373967b67ab6252f0e48c36c667c759b972834661ac",
    "modbus.read": "b2a4bb75cd1188c55465dab74f050c677de8f6c8a24bfba6c526eb103ab8f679",
    "modbus.read.record": "3ebf6ece820f7b3ffe22b05633c2a6d04a6073c05938b75e3247cbec6a54a14f",
    "opcua.<module>": "734fdeb4688a1a73dc5cac17ae052f3106c16c508ab9a0ef5bc40e24c93b9c67",
    "opcua._ReadOnlySession": "57e4ea3ffbd2f9e84df122624dd9a8ed90f4de74ea9cc98c71228e21fc7880a6",
    "opcua._ReadOnlySession.__init__": "8ab4d91fc1bdeae29eec1946439c532cdb9479b2537a7b5cfc790cf274323215",
    "opcua._ReadOnlySession.read_data_value": "b5481eae863041728b34882ed17e81759acd57a682ca56f612f19ce3349af7e9",
    "opcua._Result": "990463ebd5c93c9abcaefdd8127a64ae749674ad7a390d4146429d476c3774bb",
    "opcua._Result.__init__": "ba128dea60a8ac60d024d559e3bcb090e0bab0919a459cec2bab81540927deb2",
    "opcua._SetupError": "e9acf6fd74fa1885fd23a8f1826c41aef45e2a50c234ddf1a74cf5b9c53c2cd8",
    "opcua._abort": "a036e5651bcb8ac51c96dc0f5d319381b4f6d5a3aec6c3a9a43dd6fa788c5794",
    "opcua._abort.stop": "4490152c2c53c74610ee24345cb4d96f862b3d735a8ad08fb451c74a5deaec4e",
    "opcua._cancel_leftovers": "b35ee6a7c46aa304772cf53461cbf8253bfc1a3ac882ae2c8249b1c5b68c7ad6",
    "opcua._classify": "5209dc96e0b4dedbb1dc5e0ff96244bb5ae3a36101a01657900e4d185e6ce1d0",
    "opcua._close": "89063df14a5bb3b6742ee184ebc3840c6f61dec29751164b01ff0e83d2b537d2",
    "opcua._connect_reason": "5113a368e8ae96ae8e28174f8c2399a7497a1ab901b8aee31646b94c53f265e7",
    "opcua._drop_socket": "59bab113b71c29de964338a18702da70169871262e43c095d1390066862dbea8",
    "opcua._grammar_ok": "616d890094e1b53aa4c4a07a896f698bc980a3d433485303db04eaab8bb4fca9",
    "opcua._load": "5216de1f24f4683371937f5d555cc95549b36799d1912c7fb2d1985549e7d3fb",
    "opcua._run_isolated": "8b3ee1552959064033e19e4d02dea18569ee788e76ece837163a8f67230dc0ba",
    "opcua._run_on_private_loop": "b7a2f20fe991be9a40b51c5e6d01fb422323ce2394a8fd01ed6159bac1a26be9",
    "opcua._session": "a7972bd2bc8b5b79b7b16b74a3708c19a1d95eb80148ff85b2473dc11817df7f",
    "opcua._to_utc": "416f5d9116fab49c3298ad4f6ac752949b6390e93abdb8cfbc0cd75f65ff1eab",
    "opcua._write_exclusive": "1b3832e394cbe68eb73ca0413d0be208a6023961bd1d717dcd9503a0540acbe1",
    "opcua.call_budget": "b98bb5515c49c8a73afba831e4802b16d021a9d8da49b1d44ee3cad8867313c3",
    "opcua.create_client_certificate": "8b99e96bae6334ef190364f5e33ba9abf82bcadc5f2a80ddbd3d05b7ca8ce5ae",
    "opcua.read": "6a1450bf9391c2570fa6c6ac3cf04c8d1ee04303c2ebcf147cc1dff7353dfa38",
    "opcua.read.parse": "30161b3251146ac4cd75277159751896cd49f322e456f2b2c9cdaf0b2580d76e",
    "opcua.read.record": "05069b198f79e7d1881b5c778ca488aeaa2e0cf2c413102b30115008311a5def",
    "opcua.session_lifetime_ms": "e0dd1c2cd1f040e76ac3ca83fb669f06846d375e7e290871afa9a8aba602c5e2",
    "rws.<module>": "cbdddb722d491c942deeb7324bd127cfc22f99771faa1fc318adf5fb3ce3727f",
    "rws._BodyLimit": "27d72a30049d0b9cb58c5d8dc5f991a75c5a0224bbd14bed4f4f5c980527d850",
    "rws._BodyLimit.__init__": "20dc2043385454d18f02938d76318267b4fb85fdeb531ec09f1986423b96816e",
    "rws._Doc": "12f46472d1beac94fbba2fe02168dfc2540c1342f0f6ebd6a0925070cc750a09",
    "rws._Doc.__init__": "b5c5bbb723608345f69ba40f2e7dcd6ed690fe50f46597793630c08fcb9136da",
    "rws._Fail": "56d7bc5f084eb69e2b374d1c1d6b4a2379a7167eb8b46462ffdfee8e51fa5c91",
    "rws._Fail.__init__": "461b25284334cdfec5ef28c53bda507c0d9a420e61acec2b40bff7d778ac5ae3",
    "rws._Fields": "c725778ebd999c05e9c17eb4acb0245a4ff432fb4d30c829e3d919e12ad2e31b",
    "rws._Fields.__init__": "741cda7cf4c469f74e4b392ceb07edc996170f8232a7d1d3eff1ef5f1172f50e",
    "rws._Pacer": "8697598a0795ba3aa511864b50a5e2ee5ea219976958e9724559bfe66e7883b1",
    "rws._Pacer.__init__": "4df572c812626b1bf9caa8fe8a44973846a6cc5a9fde21284ec9cfc5f261f70f",
    "rws._Pacer.wait": "8fa52d07c5c1930f80b29060cde160c97c6a18e52cc82c9ed0e2fbfe67dc6e21",
    "rws._Reader": "2f4b46ba42b85fb647a1af294e214fa275519adca28192d517738c30eb3581a5",
    "rws._Reader.__init__": "a0437299cba7cb9a1c2001a3160789ec32d3554d51faabe6c791d151fdd78956",
    "rws._Reader._cached": "2d753948c9e65578b85a5c02b6e20234df220869f40d660adab2ca37ab9fa4dd",
    "rws._Reader._next_page": "5cd1917231a5818420d784c779c7e888f596b61219a9025746e9f7823661bf39",
    "rws._Reader._signal_list": "92043a197bf6882b17e05a1dcc2a1a33ed1853222bc9419090cb7d8f37a8856b",
    "rws._Reader.scalar": "b8f18408df3515ca6f5ee293c2775b6526cbe638d080e5c2510d39716ba426e5",
    "rws._Reader.signal": "323d833ce2b8aa2397987bfa28cae70d07c05f5bf97ef6c1c2f48a0a118db6cc",
    "rws._Session": "a3f849cf9beba2d901c4300fd4fe76c5f1e6e549150597c8dca5dd70e5f92ba9",
    "rws._Session.__init__": "377234a91ace22f21ee2f1bde9d97110047c065aadff6c1518b05f781103a027",
    "rws._Session._parse": "ae81f0fa9e82c9554537de9ace016fb30804a4d2fe42a961ebffb06af48647cd",
    "rws._Session._stop": "0301b4c04e1c5e8e21d1d9f95e1cfd85532ea7c2e7c9af04706c4ad3d4cbdb21",
    "rws._Session.get": "fb83753df6b0303e0f640c62f2a8b1ee20fa22150bcfa360e18ce483265ce9fd",
    "rws._Session.has_cookie": "9bfd77ade447a1852167503904794fe4be7d215fcb4fbbb8c99e57df80e9f331",
    "rws._Session.logout": "64d54170f790129e45dbd6c5244621634061b3bdf360800fb7a04cf59bb04469",
    "rws._Session.resolve": "38b20c236ee387f25e09552ea054b356c6efbe9ba282dec655e64b586f9c5a71",
    "rws._build_client": "fd5ab09c0b316b22e266bc27ea9d443afab69e5cffe07b3a853ba6d224916d4b",
    "rws._capped_transport": "ce520336d271cc8ab85c3896a3e6e29ae74760020793b6ce41cdecbd48672570",
    "rws._capped_transport.CappedStream": "950d5912c5fdba499897fef84b71acf412959aef9ac3172512e785d78ee7a0bc",
    "rws._capped_transport.CappedStream.__init__": "2140f5d41fe704ed7bc21edbcf92aa9283aa4a392995409f7788caa3aefd5b7a",
    "rws._capped_transport.CappedStream.__iter__": "4f87c8a16f7294c2ac4543c2f4d459c2f41f4f97fdc506523b34883043c6de69",
    "rws._capped_transport.CappedStream.close": "5b2dbe114eff0eb5d73f92a5ddb4c1b2e3d6018ceb46fd85b6982271bcdeb872",
    "rws._capped_transport.CappedTransport": "8af5ce97fcc4361854432e7eec4982fae65c47e613c7bdcbfd36f123d4f08ac2",
    "rws._capped_transport.CappedTransport.close": "78621d950970d4cf7c807bd9bb7aca18af7c88e4aa8b118ef2977a5dcee19983",
    "rws._capped_transport.CappedTransport.handle_request": "609173c359c7f06d0f6702b708157a625e3d66b9ba053227f2e20728adef6770",
    "rws._check_fields": "8feb0ed2cdbbd3d57918e53a600b92a66fea7247bb13a529734ac79f5840f8ab",
    "rws._hal_links": "47393ca339a01a2bdc7c2422d3bdba0572a9a609f7ee86acc99d1d36f9cd095a",
    "rws._json_doc": "0927c95f8cdc808078677c28ce8da3d57846172f22bbc6114c7f002a01a61fa7",
    "rws._li_item": "6552398cecc7d74aa9fc57c542338a7c63cb822e733c8d713e02413665b66002",
    "rws._load": "cf9801f97e3dd3ac5b961e3de45ba62fbc9962aa848b6636bc407582a7f92f49",
    "rws._local": "3576782d8d33af882cf6dc04b14c5d583d5fbea41f220c8b8f2e7b06eb7f4b0d",
    "rws._rel_tokens": "34b7295aac3c410d5cbda3b4c04c83262f8c5fd291d8f7c3a78a549c09a171d3",
    "rws._scalar": "136d7f732e5d64bd594e17f57924567db13a4be10486947ada0ef75ab64a5569",
    "rws._signal_name": "fc391cb9aeecbbaface82c0692cad3d391c65249a82a69964c57dba749493aeb",
    "rws._signal_value": "88605df337ee8fe5ce15a5d7c09fe00fbb7be0f42d6f38894c5b7a5731b968d9",
    "rws._single_href": "84d5ae7677ec976ca74fb9fd76fcffea6df17d303109f303f34cc3a52d7a41d9",
    "rws._text": "f0b9fb351b3b3c23ab3b1e017d5069d2738c0143c3fa28963750b051836e77ed",
    "rws._tls_context": "9b71e3f6adcf9f0865e9d51c4ece91279add6860fac9a6524af5e6338ac69ed2",
    "rws._types": "1e158813406da02a5dc4db652d296bef90fa225c5d7f7111c8079873c08231aa",
    "rws._xml_doc": "bd23c80dad406e740fc4a67e8566e8cf1ab7f89ff808d3109b4e34b821157834",
    "rws.allowed_target": "87de35a463af9919a7842f9a71c5edbdb668d07fee1a94491a0ee3cbcacfb1ca",
    "rws.parse_address": "b66dec3d46890c163c451c1e68788e7711425eccab8fa3dca39881e779dd5410",
    "rws.read": "0654d851d40677f72d4c4e42a528103d05acd78a5073422b4cae1cc7a4b0f9a8",
    "rws.read.record": "0718102848cf19e8b994ffd8cce1167b7a99e589b7a9ec920a6401c038cb3494",
    "s7.<module>": "83f98ae2634f71a21746a82e8af452091285b49a383362b4c8fc6d8c5f47c31b",
    "s7._Address": "381fb2ff087f32e97a1f9d22a0858daa07d7d8584a70a31b075980a50e9e627f",
    "s7._ReadOnlyClient": "b0ba99f0e6a95063622e75cb22c2e948ce0cd1fff8167af5357b1b1b71423988",
    "s7._ReadOnlyClient.__getattr__": "24a530571e7f13c4d031c28bface19dc1d9167f20e654283778654c53a2ac025",
    "s7._ReadOnlyClient.__init__": "ec1663c92ab69cfa262490f12935a9d471831cbd63a1fac55f1ac3c982ca5164",
    "s7._ReadOnlyClient.__setattr__": "a2d86359e740405e433be16707df9ec7bcc4c1435e6aa2a668c1194fa4c4a102",
    "s7._ReadOnlyClient.connect": "f8af88be4fdcc9725272dcf8e0f9f3b140c96f32c3570e570d60c9aae90cc3fc",
    "s7._ReadOnlyClient.disconnect": "ad32a6501a0616cf9bbef2e7782fd7f753ba014f43957130efa5160e270506ef",
    "s7._ReadOnlyClient.read_area": "36a9ac3e9aa24b7a310f46a8dbbaeb1d4c5350bb8e6bff92c4c4c3999cba120a",
    "s7._ReadOnlyClient.setup": "ddd2a4d89612ed10e19bb7369688df9a2dda20f64f399cd00a4c8f806d1a8402",
    "s7._bounded_connect": "5b666da0efa3282f8a23a415f25ef27b0a5f6ed319e6e7a0b6b9d1f0bcde7ce9",
    "s7._bounded_connect.work": "c6c37dc524278abdebdc9e7c068c5e46b62fccc34e1ebd44472ab76dacff58ee",
    "s7._connect_budget": "61abedd92d002e8fc6567a59c166654bd7cde97ce40cc09547844b16370920ec",
    "s7._connect_reason": "756bda6ce41930f182295512aa90ed29df8ea79e6d84e843572c0fba40886f0c",
    "s7._decode": "7291c9c7ccc275a2fb69d60c486d8cffe95cfa09c40a2da9c3dfa6d8f35ecc1c",
    "s7._load": "13e0f0d825ed8f3b1a2219597cdf0948aad5e8c5d8b67fc8a5c7294a30aac376",
    "s7._precheck": "50f09c4028d440e0713836a1d6c35fd71ea8e0f9ece027953919b80d2c6939ea",
    "s7._text": "bf0a13457a2e7b533110742378f378e345a48a088c50875a6327190af42ac75d",
    "s7.parse_address": "6689626da66b383d8f05971712245beb5f515def6fbde9a0a3910fb1b0384d57",
    "s7.read": "543c67b4bc47df86f727123df112449a01679077157f1f3e7bfbad0122918e23",
    "s7.read.record": "3ebf6ece820f7b3ffe22b05633c2a6d04a6073c05938b75e3247cbec6a54a14f",
}


class AllowListTest(unittest.TestCase):
    def test_lists_match_the_package(self):
        self.assertEqual(allow_list_failures(PACKAGE), [])

    def test_static_rules_hold(self):
        self.assertEqual(static_rule_failures(PACKAGE), [])

    def test_denied_names_only_at_exempt_sites(self):
        self.assertEqual(deny_failures(PACKAGE), [])

    def test_pins_match_the_package(self):
        failures = pin_failures(PACKAGE)
        if failures:
            self.fail("device code changed; regenerate the pins with " + repr(PIN_COMMAND) + " (in the package "
                      "root) so the diff shows each change:\n" + "\n".join(f.detail for f in failures))

    def test_pins_cover_every_function_and_class(self):
        names = python_files(PACKAGE)
        self.assertEqual(set(names), {name for name in BASE_FILES if name.endswith(".py")})
        for name in names:
            with self.subTest(file=name):
                tree = ast.parse((PACKAGE / name).read_text(encoding="utf-8"))
                defs = [node for node in ast.walk(tree) if isinstance(node, _DEFS)]
                stem = pin_prefix(name)
                keys = [key for key in PINS if key.split(".", 1)[0] == stem]
                self.assertIn(stem + ".<module>", keys)
                self.assertEqual(len(keys), len(defs) + 1)

    def test_pin_ignores_positions_only(self):
        source = "def f(a):\n    return a + 1\n"
        moved = "\n\n# a comment\ndef f(a):\n    return (a +\n            1)\n"
        changed = "def f(a):\n    return a + a\n"
        pin = _pin(ast.parse(source).body[0])
        self.assertEqual(_pin(ast.parse(moved).body[0]), pin)
        self.assertNotEqual(_pin(ast.parse(changed).body[0]), pin)

    def test_each_rule_reports_its_plant(self):
        for plant in _plants():
            with self.subTest(plant=plant.label):
                with tempfile.TemporaryDirectory() as tmp:
                    copy, planted_lines = _plant_copy(Path(tmp), plant)
                    lists = plant.lists(ALLOW_LISTS) if plant.lists else ALLOW_LISTS
                    failures = (allow_list_failures(copy, lists) + static_rule_failures(copy) + deny_failures(copy)
                                + pin_failures(copy))
                    for rule, index, name in plant.expect:
                        matching = [f for f in failures if f.rule == rule and f.file == plant.file and name in f.names]
                        self.assertEqual(len(matching), 1, (rule, name, failures))
                        if index is not None:
                            self.assertIn(planted_lines[index], matching[0].lines, (rule, name, matching[0]))
                    if plant.absent:
                        self.assertFalse([f for f in failures if f.rule in plant.absent and f.file == plant.file],
                                         failures)
                    if plant.pinned:
                        changed = [f for f in failures if f.rule in ("R6.2", "R7.1")]
                        self.assertEqual([(f.file, f.names) for f in changed], [(plant.file, plant.pinned)], changed)
                        self.assertIn(PIN_COMMAND, changed[0].detail)

    def test_r7_denied_holds_29_names(self):
        self.assertEqual(len(R7_DENIED), 29)

    def test_each_r7_name_is_reported_under_r7_2(self):
        """Each R7_DENIED name, planted alone as a call in a function of s7.py, fails under R7.2."""
        plants = 0
        for name in sorted(R7_DENIED):
            with self.subTest(name=name):
                plant = _Plant("s7: a call to " + name, "s7.py", ("def _planted_r7(c):", "    return c." + name + "()"),
                               None, (("R7.2", 1, name),))
                with tempfile.TemporaryDirectory() as tmp:
                    copy, planted_lines = _plant_copy(Path(tmp), plant)
                    failures = (allow_list_failures(copy) + static_rule_failures(copy) + deny_failures(copy)
                                + pin_failures(copy))
                    if not [f for f in failures if f.file == plant.file and name in f.names]:
                        self.fail(f"planted name {name!r} is reported under no rule")
                    matching = [f for f in failures if f.rule == "R7.2" and f.file == plant.file and name in f.names]
                    self.assertEqual(len(matching), 1, (name, failures))
                    self.assertIn(planted_lines[1], matching[0].lines, (name, matching[0]))
                plants += 1
        self.assertEqual(plants, 29)

    def test_deny_exemption_is_keyed_by_its_file(self):
        """The os write exemption names opcua.py: the same function name and call in s7.py fails R5.3."""
        write = split("wri", "te")
        plant = _Plant("s7: an exclusive writer like the one in opcua.py", "s7.py",
                       ("def _write_exclusive(fd, data):", "    os." + write + "(fd, data)"), None,
                       (("R5.3", 1, write),))
        self.assertIn(("opcua.py", "_write_exclusive", write), DENY_EXEMPT)
        with tempfile.TemporaryDirectory() as tmp:
            copy, planted_lines = _plant_copy(Path(tmp), plant)
            failures = deny_failures(copy)
        matching = [f for f in failures if f.rule == "R5.3" and f.file == "s7.py" and write in f.names]
        self.assertEqual(len(matching), 1, failures)
        self.assertEqual(matching[0].lines, (planted_lines[1],), matching[0])
        self.assertIn(f"denied name {write!r} in _write_exclusive: 1 uses, expected 0, at lines [{planted_lines[1]}]",
                      matching[0].detail)

    def test_lists_have_one_entry_per_python_file(self):
        self.assertEqual(set(ALLOW_LISTS) | {"py.typed"}, set(BASE_FILES))
        for name, lists in ALLOW_LISTS.items():
            with self.subTest(file=name):
                keys = {"device", "attrs", "imports", "builtins"} | ({"ints"} if name == "modbus.py" else set())
                self.assertEqual(set(lists), keys)
                for counted in ("device", "ints"):
                    self.assertTrue(all(isinstance(count, int) and count > 0
                                        for count in lists.get(counted, {}).values()))
                self.assertEqual(set(lists["device"]) & set(lists["attrs"]), set())
                # A denied name is a listed device operation only where it is exempt by site.
                exempt = {used for file, _, used in DENY_EXEMPT if file == name}
                self.assertLessEqual(set(lists["device"]) & DENIED_NAMES, exempt)


class _Plant(NamedTuple):
    label: str
    file: str  # the planted file, relative to the package directory
    lines: tuple  # source lines to insert (already indented), or file content for a new file
    # None: append at the end; str: insert after the one line holding it; ("replace", str): replace
    # the one line holding it; "new": a new file
    anchor: object
    expect: tuple  # (rule, index of the planted line or None, name)
    lists: object = None  # a function that returns changed lists for this plant
    absent: tuple = ()  # rules that must not report this file
    pinned: tuple = ()  # when set: the one R6.2 failure in the package names exactly these


def _plant_copy(root: Path, plant: _Plant):
    """Copy the package, plant one case, and return (copy, planted line numbers)."""
    copy = root / "connector_harness"
    shutil.copytree(PACKAGE, copy, ignore=shutil.ignore_patterns("__pycache__"))
    path = copy / plant.file
    if plant.anchor == "new":
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes("\n".join(plant.lines).encode("utf-8"))
        return copy, ()
    source = path.read_text(encoding="utf-8").splitlines()
    replace = isinstance(plant.anchor, tuple) and plant.anchor[0] == "replace"
    anchor = plant.anchor[1] if replace else plant.anchor
    if anchor is None:
        at = len(source)
    else:
        hits = [index for index, line in enumerate(source) if anchor in line]
        if len(hits) != 1:
            raise AssertionError(f"anchor {anchor!r} found {len(hits)} times in {plant.file}")
        at = hits[0] if replace else hits[0] + 1
    new = source[:at] + list(plant.lines) + source[at + 1 if replace else at:]
    path.write_text("\n".join(new) + "\n", encoding="utf-8")
    return copy, tuple(range(at + 1, at + 1 + len(plant.lines)))


def _with(file: str, kind: str, entry, count: int = 1):
    """Lists changer: add one entry to one file's list ("device" and "ints" add ``count``)."""

    def change(lists: dict) -> dict:
        changed = {name: {key: dict(value) if isinstance(value, dict) else set(value) for key, value in v.items()}
                   for name, v in lists.items()}
        if kind in ("device", "ints"):
            changed[file][kind][entry] = changed[file][kind].get(entry, 0) + count
        else:
            changed[file][kind].add(entry)
        return changed

    return change


def _plants() -> list:
    s = split
    sendall, sock_get = s("send", "all"), s("__getattr", "ibute__")
    plants = [
        _Plant("modbus: a direct send of code 8", "modbus.py",
               ("            self._sock." + sendall + "(struct.pack('>BHH', 8, 0, 0))",), "self._sock.sendall(frame)",
               (("R1.4", 0, sendall), ("R5.2", 0, 8), ("R6.4", 0, sendall)),
               pinned=("modbus._Connection.request",)),
        _Plant("modbus: a direct send of code 43", "modbus.py",
               ("            self._sock." + sendall + "(struct.pack('>BB', 43, 14))",), "self._sock.sendall(frame)",
               (("R1.4", 0, sendall), ("R5.2", 0, 43), ("R6.4", 0, sendall))),
        # Round 3 (R6): edits that keep every name, literal and list, and a second send.
        _Plant("modbus: the code doubled for one offset and count inside request", "modbus.py",
               ("        if offset + offset == count:", "            function_code = function_code + function_code"),
               "self._tid = (self._tid + 1) % 0x10000", (("R6.2", None, "modbus._Connection.request"),),
               absent=("R1.4", "R1.5", "R5.2", "R5.3", "R6.4"), pinned=("modbus._Connection.request",)),
        AUDIT_FLOAT_PLANT,
        _Plant("s7: a send on the precheck socket", "s7.py", ("        sock." + sendall + "(b'\\x00')",),
               "sock = socket.create_connection(", (("R6.2", None, "s7._precheck"), ("R6.4", 0, sendall),
                                                     ("R1.4", 0, sendall)),
               pinned=("s7._precheck",)),
        _Plant("opcua: a second os write in another function", "opcua.py",
               ("    os." + s("wri", "te") + "(2, b'')",), 'holder["client"] = client',
               (("R5.3", 0, s("wri", "te")), ("R6.2", None, "opcua._session")), pinned=("opcua._session",)),
        _Plant("_target: a new module statement", "_target.py", ("_PLANTED = None",), None,
               (("R6.2", None, "_target.<module>"),), pinned=("_target.<module>",)),
        _Plant("s7: download on the raw client", "s7.py", ("        raw." + s("as_down", "load") + "()",),
               "client = _ReadOnlyClient(raw)", (("R1.4", 0, s("as_down", "load")), ("R5.3", 0, s("as_down", "load")))),
        _Plant("s7: copy RAM to ROM on the raw client", "s7.py", ("        raw." + s("as_copy_ram", "_to_rom") + "()",),
               "client = _ReadOnlyClient(raw)",
               (("R1.4", 0, s("as_copy_ram", "_to_rom")), ("R5.3", 0, s("as_copy_ram", "_to_rom")))),
        _Plant("s7: raw ISO exchange", "s7.py", ("        raw." + s("iso_exchange", "_buffer") + "(b'')",),
               "client = _ReadOnlyClient(raw)",
               (("R1.4", 0, s("iso_exchange", "_buffer")), ("R5.3", 0, s("iso_exchange", "_buffer")))),
        _Plant("s7: stop through the proxy's client", "s7.py", ("        self._client." + s("plc", "_stop") + "()",),
               "self._client.disconnect()", (("R1.4", 0, s("plc", "_stop")), ("R7.2", 0, s("plc", "_stop")))),
        _Plant("s7: a method caller with a constant name", "s7.py",
               ("import operator", "_PLANTED = operator." + s("method", "caller") + "('" + s("plc", "_stop") + "')"),
               None, (("R1.4", 1, s("plc", "_stop")), ("R1.4", 0, "operator"))),
        _Plant("opcua: a method call on the session layer", "opcua.py",
               ("    client.uaclient." + s("ca", "ll") + "(None)",), 'holder["client"] = client',
               (("R1.4", 0, s("ca", "ll")), ("R1.4", 0, "uaclient"), ("R5.3", 0, s("ca", "ll")))),
        _Plant("opcua: an attribute write on the session layer", "opcua.py",
               ("    client.uaclient." + s("write", "_attributes") + "([], [])",), 'holder["client"] = client',
               (("R1.4", 0, s("write", "_attributes")), ("R5.3", 0, s("write", "_attributes")))),
        _Plant("opcua: a second connection", "opcua.py",
               ("_PLANTED = asyncio." + s("open", "_connection") + "('127.0.0.1', 4840)",), None,
               (("R1.4", 0, s("open", "_connection")),)),
        _Plant("modbus: an HTTP client", "modbus.py",
               ("import " + s("ht", "tpx"), "_PLANTED = " + s("ht", "tpx") + "." + s("po", "st") + "('http://192.0.2.10/')"),
               None, (("R2.1", 0, s("ht", "tpx")), ("R1.4", 1, s("po", "st")), ("R1.4", 0, s("ht", "tpx")),
                      ("R5.3", 1, s("po", "st")))),
        _Plant("s7: a second protocol library", "s7.py", ("import " + s("pycomm", "3"),), None,
               (("R2.1", 0, s("pycomm", "3")),)),
        _Plant("enip: a raw send on the driver", "enip.py", ("    raw." + s("se", "nd") + "(b'')",), 'holder["raw"] = raw',
               (("R1.4", 0, s("se", "nd")), ("R5.3", 0, s("se", "nd")))),
        # Round 2 (R5).
        AUDIT_MODBUS_PLANT,
        _Plant("opcua: a third variable-name site (invoke by name)", "opcua.py",
               ("    method = settings.security_mode", "    " + s("get", "attr") + "(client, method)()"),
               'holder["client"] = client', (("R2.7", 1, s("get", "attr")),)),
        _Plant("s7: a denied name the list names, in a function read does not call", "s7.py",
               ("def _unused(c):", "    return c." + s("write", "_area") + "(0x84, 1, 0, b'')"), None,
               (("R5.3", 1, s("write", "_area")),), _with("s7.py", "attrs", s("write", "_area")), ("R1.4",)),
        _Plant("s7: a count decrease on a device name", "s7.py", ("        pass",),
               ("replace", "self._client.set_param(_PARAM_RECV_TIMEOUT, read_ms)"), (("R1.4", None, "set_param"),)),
        _Plant("s7: a new use of a membership-only name passes R1", "s7.py", ("        _unused = settings.host",),
               "client = _ReadOnlyClient(raw)", (), None, ("R1.4", "R1.5", "R5.2", "R5.3")),
        _Plant("s7: import http.client", "s7.py", ("import " + s("ht", "tp") + ".client",), None,
               (("R2.3", 0, s("ht", "tp")),)),
        _Plant("s7: a pycomm3 submodule", "s7.py", ("from " + s("pycomm", "3") + ".cip_driver import X",), None,
               (("R2.1", 0, s("pycomm", "3")),)),
        _Plant("s7: an attribute on the result of an unlisted call", "s7.py",
               ("        raw." + s("get_cpu", "_info") + "().upper()",), "client = _ReadOnlyClient(raw)",
               (("R1.4", 0, s("get_cpu", "_info")),)),
        _Plant("_record: a relative import of socket", "_record.py", ("from .modbus import " + s("soc", "ket"),), None,
               (("R2.2", 0, s("soc", "ket")),)),
        _Plant("modbus: a banned builtin through the builtins module", "modbus.py",
               ("import builtins", "_PLANTED = builtins." + s("ex", "ec") + "('1')"), None,
               (("R2.4", 1, s("ex", "ec")),)),
        _Plant("modbus: a banned builtin imported from builtins", "modbus.py",
               ("from builtins import " + s("ev", "al") + " as _e",), None, (("R2.4", 0, s("ev", "al")),)),
        _Plant("modbus: an unused integer literal entry", "modbus.py", (), None, (("R1.5", None, 6),),
               _with("modbus.py", "ints", 6)),
        _Plant("s7: an unused device entry", "s7.py", (), None, (("R1.5", None, s("get_cpu", "_info")),),
               _with("s7.py", "device", s("get_cpu", "_info"))),
        _Plant("_record: a socket", "_record.py",
               ("import " + s("soc", "ket"), "_PLANTED = socket.socket()." + sendall + "(b'')"), None,
               (("R2.2", 0, s("soc", "ket")), ("R1.4", 1, sendall), ("R1.4", 0, s("soc", "ket")))),
        _Plant("_record: a socket that the list names (R2.6)", "_record.py",
               ("import " + s("soc", "ket"), "_PLANTED = socket.socket()." + sendall + "(b'')"), None,
               (("R2.2", 0, s("soc", "ket")),),
               lambda lists: _with("_record.py", "attrs", "socket")(_with("_record.py", "attrs", sendall)(
                   _with("_record.py", "imports", s("soc", "ket"))(lists))),
               ("R1.4",)),
        _Plant("s7: the proxy's client through object", "s7.py",
               ("        object." + sock_get + "(client, '_client')",), "client = _ReadOnlyClient(raw)",
               (("R2.5", 0, sock_get), ("R1.4", 0, sock_get))),
        _Plant("s7: a constant getattr of a banned attribute", "s7.py",
               ("_PLANTED = getattr(len, '" + s("__di", "ct__") + "')",), None, (("R2.5", 0, s("__di", "ct__")),)),
        _Plant("enip: a variable getattr name", "enip.py", ("        getattr(self._driver, name)",),
               "def __getattr__(self, name: str) -> Any:", (("R2.7", 0, s("get", "attr")),)),
        _Plant("enip: getattr used without a call", "enip.py", ("_PLANTED = " + s("get", "attr"),), None,
               (("R2.7", 0, s("get", "attr")),)),
        _Plant("modbus: eval used without a call", "modbus.py", ("_PLANTED = " + s("ev", "al"),), None,
               (("R2.4", 0, s("ev", "al")),)),
        _Plant("modbus: __builtins__ as a name", "modbus.py", ("_PLANTED = " + s("__built", "ins__"),), None,
               (("R2.5", 0, s("__built", "ins__")),)),
        _Plant("s7: a new import", "s7.py", ("import " + s("zl", "ib"),), None, (("R1.4", 0, s("zl", "ib")),)),
        _Plant("modbus: a new builtin call", "modbus.py", ("_PLANTED = " + s("asc", "ii") + "(1)",), None,
               (("R1.4", 0, s("asc", "ii")),)),
        _Plant("opcua: an unused list entry", "opcua.py", (), None, (("R1.5", None, s("write", "_attributes")),),
               _with("opcua.py", "attrs", s("write", "_attributes"))),
        _Plant("a native module", "_native.so", ("\x7fELF",), "new", (("R1.6", None, "_native.so"),)),
        _Plant("a module in a subdirectory", "build/planted.py", ("X = 1",), "new",
               (("R1.6", None, "build/planted.py"), ("R7.1", None, "build.planted.<module>")),
               pinned=("build.planted.<module>",)),
        # Round 4 (R7): pins and the deny list cover every package file.
        _Plant("__init__: a stop function", "__init__.py",
               ("def stop_plc(client):", "    client." + s("plc", "_stop") + "()"), None,
               (("R7.1", None, "__init__.stop_plc"), ("R7.2", 1, s("plc", "_stop")), ("R5.3", 1, s("plc", "_stop")),
                ("R1.4", 1, s("plc", "_stop"))),
               pinned=("__init__.<module>", "__init__.stop_plc")),
        _Plant("_settings: a node write function", "_settings.py",
               ("def write_node(session, node, value):", "    session." + s("write", "_value") + "(node, value)"), None,
               (("R7.1", None, "_settings.write_node"), ("R7.2", 1, s("write", "_value")),
                ("R1.4", 1, s("write", "_value"))),
               pinned=("_settings.<module>", "_settings.write_node")),
        _Plant("a new module with one function", "_extra.py", ("def probe():", "    return None", ""), "new",
               (("R1.6", None, "_extra.py"), ("R7.1", None, "_extra.<module>"), ("R7.1", None, "_extra.probe")),
               pinned=("_extra.<module>", "_extra.probe")),
    ]
    for module in BANNED_IMPORTS:
        plants.append(_Plant("banned import " + module, "s7.py", ("import " + module,), None,
                             (("R2.3", 0, module),)))
    plants.append(_Plant("banned from-import urllib.request", "s7.py",
                         ("from urllib import " + s("requ", "est"),), None, (("R2.3", 0, "urllib.request"),)))
    for builtin in sorted(BANNED_BUILTINS):
        plants.append(_Plant("banned builtin " + builtin, "modbus.py", ("_PLANTED = " + builtin + "()",), None,
                             (("R2.4", 0, builtin),)))
    for attr in sorted(BANNED_ATTRS):
        plants.append(_Plant("banned attribute " + attr, "_target.py", ("_PLANTED = len." + attr,), None,
                             (("R2.5", 0, attr),)))
    if _MATCH_CLASS is not None:  # match statements need Python 3.10
        plants.append(_Plant("s7: a match class pattern", "s7.py",
                             ("def _matched(raw):", "    match raw:",
                              "        case object(" + s("as_down", "load") + "=x):", "            return x"), None,
                             (("R1.4", 2, s("as_down", "load")), ("R5.3", 2, s("as_down", "load")))))
    return plants


# The Modbus example from the round-1 review: the request method switches to a write code
# for one offset after the function-code guard. Reported statically (R5.2: a new literal and a
# changed count) and at run time (R5.1: a frame with code 6 reaches the socket).
AUDIT_MODBUS_PLANT = _Plant(
    "modbus: a write code for one offset inside request", "modbus.py",
    ("        if offset == 65535:", "            function_code = " + "6"),
    "self._tid = (self._tid + 1) % 0x10000",
    (("R5.2", 0, 65535), ("R5.2", 1, 6), ("R6.2", None, "modbus._Connection.request")),
    pinned=("modbus._Connection.request",))
# The round-2 review example: a write code built from a float, so no new integer literal.
# Reported statically by the pin only (R6.2) and at run time (a frame with code 6).
AUDIT_FLOAT_PLANT = _Plant(
    "modbus: a write code from a float inside request", "modbus.py", ("        function_code = int(6.0)",),
    "self._tid = (self._tid + 1) % 0x10000", (("R6.2", None, "modbus._Connection.request"),),
    absent=("R1.4", "R1.5", "R5.2", "R5.3", "R6.4"), pinned=("modbus._Connection.request",))


if __name__ == "__main__":
    if "--print-pins" in sys.argv[1:]:
        print(format_pins(PACKAGE))
    else:
        unittest.main()

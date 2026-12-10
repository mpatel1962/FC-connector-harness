"""The package imports with no host application and with every optional library masked."""

from __future__ import annotations

import ast
import json
import subprocess
import sys
import unittest

from ._support import ROOT, split

SRC = ROOT / "src"
MASKED = ("pycomm3", "snap7", "asyncua", "httpx", "httpcore", "defusedxml", "cryptography")
HOST_PACKAGE = split("ap", "p")

CHILD = r"""
import importlib.abc, json, sys
sys.path.insert(0, SRC)

class Block(importlib.abc.MetaPathFinder):
    def find_spec(self, name, path=None, target=None):
        if name == HOST or name.startswith(HOST + "."):
            raise ImportError("blocked")
        return None

sys.meta_path.insert(0, Block())
for name in MASKED:
    sys.modules[name] = None

import connector_harness as ch
from connector_harness import modbus, enip, s7, opcua, rws, ConfigError, DependencyMissingError

out = {"all": list(ch.__all__)}
settings = {
    "enip": ch.EnipSettings(host="127.0.0.1"),
    "s7": ch.S7Settings(host="127.0.0.1"),
    "opcua": ch.OpcUaSettings(host="127.0.0.1", security_policy="None", security_mode="None", allow_insecure=True),
    "rws": ch.RwsSettings(host="127.0.0.1", rws_version="2.0"),
}
addresses = {"enip": ["Tag"], "s7": ["DB1.DBW0"], "opcua": ["ns=2;s=x"], "rws": ["panel:opmode"]}
for name, module in (("enip", enip), ("s7", s7), ("opcua", opcua), ("rws", rws)):
    try:
        module.read(settings[name], addresses[name])
        out[name] = "no error"
    except DependencyMissingError as exc:
        out[name] = ["DependencyMissingError", exc.__cause__ is None, exc.__context__ is None]
    except Exception as exc:
        out[name] = ["other", type(exc).__name__]
import socket
probe = socket.socket(); probe.bind(("127.0.0.1", 0)); port = probe.getsockname()[1]; probe.close()
records = modbus.read(ch.ModbusSettings(host="127.0.0.1", port=port), ["hr:0"])
out["modbus"] = [r.state for r in records]
out["loaded"] = sorted(n for n in sys.modules if n.split(".")[0] in MASKED and sys.modules[n] is not None)
out["host_loaded"] = sorted(n for n in sys.modules if n == HOST or n.startswith(HOST + "."))
print(json.dumps(out))
"""


class ImportIndependenceTest(unittest.TestCase):
    def test_imports_with_host_blocked_and_libraries_masked(self):
        code = (
            f"SRC = {str(SRC)!r}\nHOST = {HOST_PACKAGE!r}\nMASKED = {MASKED!r}\n" + CHILD
        )
        result = subprocess.run(
            [sys.executable, "-I", "-c", code], capture_output=True, text=True, timeout=120, cwd=str(ROOT)
        )
        self.assertEqual(result.returncode, 0, result.stderr[-2000:])
        out = json.loads(result.stdout.strip().splitlines()[-1])
        for name in ("enip", "s7", "opcua", "rws"):
            self.assertEqual(out[name], ["DependencyMissingError", True, True], name)
        self.assertEqual(out["modbus"], ["failed_read"])
        self.assertEqual(out["loaded"], [])
        self.assertEqual(out["host_loaded"], [])
        self.assertIn("ReadingRecord", out["all"])

    def test_no_host_application_import_in_source(self):
        hits = []
        for path in sorted((SRC / "connector_harness").rglob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    names = [alias.name for alias in node.names]
                elif isinstance(node, ast.ImportFrom):
                    names = [node.module or ""] if node.level == 0 else []
                else:
                    continue
                for name in names:
                    if name == HOST_PACKAGE or name.startswith(HOST_PACKAGE + "."):
                        hits.append((path.name, node.lineno, name))
        self.assertEqual(hits, [])


if __name__ == "__main__":
    unittest.main()

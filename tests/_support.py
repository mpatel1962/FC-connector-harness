"""Shared test helpers. Synthetic data only; every address is loopback or TEST-NET."""

from __future__ import annotations

import importlib.util
import io
import logging
import os
import shutil
import socket
import socketserver
import struct
import subprocess
import sys
import threading
from contextlib import contextmanager
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

SENTINEL = "zz-sentinel-cred-01"
# A sentinel with a backslash, both quote types and a non-ASCII character: its repr, bytes
# repr, unicode_escape and JSON forms all differ from the raw text.
ESCAPED_SENTINEL = "zz-esc\\sent'q\"d-é-02"


def secret_forms(value: str) -> list:
    """The printed forms of a secret that redaction must remove."""
    import json

    return [
        value,
        repr(value)[1:-1],
        repr(value.encode("utf-8"))[2:-1],
        value.encode("unicode_escape").decode("ascii"),
        json.dumps(value)[1:-1],
    ]
LOOPBACK = "127.0.0.1"
TEST_NET_HOST = "192.0.2.10"  # TEST-NET-1, never routed


def has_module(name: str) -> bool:
    try:
        return importlib.util.find_spec(name) is not None
    except (ImportError, ValueError):
        return False


def split(*parts: str) -> str:
    """Join fragments, so banned tokens never appear whole in this tree."""
    return "".join(parts)


# Directories a tree scan never enters: version control, virtual environments, build output
# and caches. They hold binary or third-party files, not this project's text.
SKIPPED_DIRS = frozenset({".git", ".venv", "venv", "build", "dist", ".pytest_cache", "__pycache__"})


def tree_files(root: Path):
    """Every file under ``root`` (sorted), except under a skipped or ``*.egg-info`` directory."""
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        directories = path.relative_to(root).parts[:-1]
        if any(part in SKIPPED_DIRS or part.endswith(".egg-info") for part in directories):
            continue
        yield path


def _git_lines(root: Path, git: str, args: list, stdin: bytes = b""):
    """NUL-separated output of ``git -C root <args>``, or None when git cannot run or fails."""
    try:
        result = subprocess.run([git, "-C", str(root), *args], input=stdin, capture_output=True,
                                check=False, timeout=120)
    except (OSError, subprocess.SubprocessError):
        return None
    if result.returncode != 0:
        return None
    return [os.fsdecode(name) for name in result.stdout.split(b"\0") if name]


def published_files(root: Path = ROOT, git: str = "git"):
    """The files a release of ``root`` would publish, as ``(mode, sorted paths)``.

    Git mode: ``root`` holds at least one file in the git index. The files are then the tracked
    files plus the untracked files git does not ignore (what ``git add -A`` publishes) that
    exist on disk. Walk mode, otherwise (no git, no index entry under ``root``, or a failing
    git command): ``tree_files(root)``. The mode never depends on directory names. Every tree
    scan reads this list: reading too much fails loudly, reading too little would pass
    silently, so git mode that lists nothing under a root holding files raises."""
    root = Path(root)
    if _git_lines(root, git, ["ls-files", "-z", "--cached", "--", "."]):
        listed = _git_lines(root, git, ["ls-files", "-z", "--cached", "--others", "--exclude-standard", "--", "."])
        if listed is not None:
            files = sorted({root / name for name in listed if (root / name).is_file()})
            if not files and next(tree_files(root), None) is not None:
                raise RuntimeError(f"git lists no published file under {root}, which holds files")
            return "git", files
    return "walk", list(tree_files(root))


def git_ignored(root: Path, relative_paths, git: str = "git") -> set:
    """The subset of ``relative_paths`` (relative to ``root``) that git ignores."""
    names = [str(p) for p in relative_paths]
    if not names:
        return set()
    try:
        result = subprocess.run([git, "-C", str(root), "check-ignore", "-z", "--stdin"],
                                input="\0".join(names).encode(), capture_output=True, check=False, timeout=120)
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError(f"git check-ignore did not run: {exc}") from exc
    if result.returncode not in (0, 1):  # 1: none of the paths is ignored
        raise RuntimeError("git check-ignore failed: " + result.stderr.decode(errors="replace"))
    return {os.fsdecode(name) for name in result.stdout.split(b"\0") if name}


def run_git(root: Path, *args: str) -> None:
    """Run one git command in a scratch repository; raise on failure."""
    subprocess.run(["git", "-C", str(root), *args], capture_output=True, check=True, timeout=120)


def make_scratch_repo(root: Path) -> None:
    """Make ``root`` (a temporary tree copy) a scratch git repository with every file staged.

    Any planted ``.git`` directory is replaced by a real one. The user's global excludes file
    is switched off, so only the tree's own ignore rules decide what is published."""
    shutil.rmtree(root / ".git", ignore_errors=True)
    run_git(root, "init", "-q")
    run_git(root, "config", "core.excludesFile", str(root / ".git" / "no-global-excludes"))
    run_git(root, "add", "-A")


def plant_vcs_and_build_dirs(root: Path) -> None:
    """Fill the skipped directories of a temporary tree copy with files every scan would flag.

    ``.git/index`` holds bytes that are not UTF-8; the other files hold a banned status phrase
    and a routable address (both built from fragments, so this file stays clean). A directory
    that already exists (build output of a package install in the same checkout) is reused."""
    routable = ".".join(["10", "1", "2", "3"])
    phrase = split("production ", "ready")
    git = root / ".git"
    (git / "objects" / "ab").mkdir(parents=True, exist_ok=True)
    (git / "index").write_bytes(b"DIRC\x00\x00\x00\x02\xff\xfe\x80\xc3\x28" + routable.encode("ascii"))
    (git / "objects" / "ab" / "cdef0123").write_bytes(routable.encode("ascii"))
    (git / "COMMIT_EDITMSG").write_text(f"{phrase} {routable}\n", encoding="utf-8")
    for directory in (".venv/lib", "venv/lib", "build/lib", "dist", ".pytest_cache/v", "x.egg-info"):
        (root / directory).mkdir(parents=True, exist_ok=True)
        (root / directory / "planted.py").write_text(f"# {phrase} {routable}\n", encoding="utf-8")
        (root / directory / "planted.bin").write_bytes(b"\xff\xfe\x80" + routable.encode("ascii"))


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((LOOPBACK, 0))
        return sock.getsockname()[1]


@contextmanager
def capture_logs(level: int = logging.DEBUG):
    """Capture every log line (root logger at DEBUG) with full tracebacks."""
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(logging.Formatter("%(name)s %(levelname)s %(message)s"))
    handler.setLevel(level)
    root = logging.getLogger()
    old_level = root.level
    root.addHandler(handler)
    root.setLevel(level)
    try:
        yield stream
    finally:
        root.removeHandler(handler)
        root.setLevel(old_level)


def exception_chain_text(exc: BaseException) -> str:
    parts = []
    seen = 0
    current = exc
    while current is not None and seen < 10:
        parts.append(f"{type(current).__name__}: {current!s} {current!r}")
        current = current.__cause__ or current.__context__
        seen += 1
    return "\n".join(parts)


def check_records(testcase, records, addresses, force_state: str, allowed_states) -> None:
    """Assert the record contract for one read call."""
    from datetime import timedelta

    testcase.assertEqual(len(records), len(addresses))
    for record, address in zip(records, addresses):
        testcase.assertEqual(record.address, address)
        testcase.assertEqual(record.schema_version, 1)
        testcase.assertEqual(record.force_state, force_state)
        testcase.assertIn(record.state, allowed_states)
        testcase.assertEqual(record.value_type == "null", record.value is None)
        if record.state in ("failed_read", "missing", "unsupported", "bad_quality"):
            testcase.assertIsNone(record.value)
        testcase.assertIsNotNone(record.received_at.tzinfo)
        testcase.assertEqual(record.received_at.utcoffset(), timedelta(0))
        testcase.assertNotEqual(record.force_state, split("not_", "forced"))


# ---------------------------------------------------------------- Modbus test server


class ModbusServer:
    """A tiny Modbus TCP server for tests.

    It answers function codes 1-4 from in-memory tables and records every function code
    it receives, so a test can prove the client sent nothing else.
    """

    def __init__(self) -> None:
        self.coils: dict = {}
        self.discrete: dict = {}
        self.holding: dict = {}
        self.inputs: dict = {}
        self.exceptions: dict = {}  # (fc, offset) -> exception code
        self.behaviour: dict = {}  # (fc, offset) -> "stall" | "close" | "bad_tid" | "bad_fc" | "drip"
        self.seen_fc: list = []
        self.connections = 0
        self.open_connections = 0
        self.max_open = 0
        self._lock = threading.Lock()
        server = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                with server._lock:
                    server.connections += 1
                    server.open_connections += 1
                    server.max_open = max(server.max_open, server.open_connections)
                try:
                    server._serve(self.request)
                finally:
                    with server._lock:
                        server.open_connections -= 1

        socketserver.ThreadingTCPServer.allow_reuse_address = True
        self._server = socketserver.ThreadingTCPServer((LOOPBACK, 0), Handler)
        self._server.daemon_threads = True
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def __enter__(self) -> "ModbusServer":
        self._thread.start()
        return self

    def __exit__(self, *exc) -> None:
        self._server.shutdown()
        self._server.server_close()

    @staticmethod
    def _recv(sock: socket.socket, size: int) -> bytes:
        data = b""
        while len(data) < size:
            chunk = sock.recv(size - len(data))
            if not chunk:
                return b""
            data += chunk
        return data

    def _serve(self, sock: socket.socket) -> None:
        sock.settimeout(10)
        while True:
            try:
                header = self._recv(sock, 7)
            except OSError:
                return
            if not header:
                return
            tid, _pid, length, unit = struct.unpack(">HHHB", header)
            body = self._recv(sock, length - 1)
            if not body:
                return
            fc = body[0]
            with self._lock:
                self.seen_fc.append(fc)
            if fc not in (1, 2, 3, 4) or len(body) != 5:
                self._send(sock, tid, unit, struct.pack(">BB", fc | 0x80, 1))
                continue
            offset, count = struct.unpack(">HH", body[1:5])
            action = self.behaviour.get((fc, offset))
            if action == "stall":
                try:
                    sock.recv(1)  # wait until the client gives up
                except OSError:
                    pass
                return
            if action == "close":
                return
            if (fc, offset) in self.exceptions:
                self._send(sock, tid, unit, struct.pack(">BB", fc | 0x80, self.exceptions[(fc, offset)]))
                continue
            if fc in (1, 2):
                table = self.coils if fc == 1 else self.discrete
                bits = 0
                for index in range(count):
                    if table.get(offset + index, False):
                        bits |= 1 << index
                nbytes = (count + 7) // 8
                pdu = struct.pack(">BB", fc, nbytes) + bits.to_bytes(nbytes, "little")
            else:
                table = self.holding if fc == 3 else self.inputs
                regs = b"".join(struct.pack(">H", table.get(offset + i, 0) & 0xFFFF) for i in range(count))
                pdu = struct.pack(">BB", fc, len(regs)) + regs
            if action == "bad_tid":
                tid = (tid + 7) % 0x10000
            if action == "bad_fc":
                pdu = bytes([4 if fc != 4 else 3]) + pdu[1:]
            if action == "drip":
                # A slow device: one byte every 0.3 s, so each recv succeeds but the
                # whole reply takes far longer than the request deadline.
                frame = struct.pack(">HHHB", tid, 0, len(pdu) + 1, unit) + pdu
                try:
                    for byte in frame:
                        sock.sendall(bytes([byte]))
                        threading.Event().wait(0.3)
                except OSError:
                    return
                continue
            self._send(sock, tid, unit, pdu)

    @staticmethod
    def _send(sock: socket.socket, tid: int, unit: int, pdu: bytes) -> None:
        sock.sendall(struct.pack(">HHHB", tid, 0, len(pdu) + 1, unit) + pdu)


@contextmanager
def silent_listener():
    """A loopback port whose connection attempts are never completed.

    The listen backlog is filled with connections that are never accepted, so a further
    connect attempt is dropped (no SYN-ACK) on Linux and macOS. Yields the port, or None
    when this platform still completes the handshake (the caller then skips)."""
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    fillers = []
    try:
        listener.bind((LOOPBACK, 0))
        listener.listen(0)
        port = listener.getsockname()[1]
        silent = False
        for _ in range(512):  # Linux drops after a few; macOS after about 128
            probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            probe.settimeout(0.3)
            try:
                probe.connect((LOOPBACK, port))
                fillers.append(probe)
            except OSError:
                probe.close()
                silent = True
                break
        yield port if silent else None
    finally:
        for probe in fillers:
            probe.close()
        listener.close()


@contextmanager
def mute_listener(first_bytes: bytes = b""):
    """A loopback port that accepts every connection and then never answers.

    Each accepted connection is sent ``first_bytes`` (for example one partial COTP byte) and
    then held open in silence until the context ends. Yields the port."""
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind((LOOPBACK, 0))
    listener.listen(16)
    listener.settimeout(0.1)
    held = []
    stop = threading.Event()

    def serve() -> None:
        while not stop.is_set():
            try:
                conn, _ = listener.accept()
            except OSError:  # accept timeout, or the listener was closed
                continue
            held.append(conn)
            if first_bytes:
                try:
                    conn.sendall(first_bytes)
                except OSError:
                    pass

    thread = threading.Thread(target=serve, name="test-mute-listener", daemon=True)
    thread.start()
    try:
        yield listener.getsockname()[1]
    finally:
        stop.set()
        thread.join(2)
        for conn in held:
            conn.close()
        listener.close()


def put_f32(table: dict, offset: int, value: float) -> None:
    high, low = struct.unpack(">HH", struct.pack(">f", value))
    table[offset] = high
    table[offset + 1] = low


def put_u32(table: dict, offset: int, value: int, signed: bool = False) -> None:
    raw = struct.pack(">i" if signed else ">I", value)
    high, low = struct.unpack(">HH", raw)
    table[offset] = high
    table[offset + 1] = low


# ---------------------------------------------------------------- certificates


def make_cert_pair(directory: str, name: str, application_uri: str):
    """Write a self-signed PEM cert and a 0600 PEM key; return (cert_path, key_path)."""
    from datetime import datetime, timedelta, timezone

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.UniformResourceIdentifier(application_uri), x509.DNSName("localhost"), x509.DNSName(socket.gethostname())]
            ),
            critical=False,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=True, key_encipherment=True, data_encipherment=True,
                key_agreement=False, key_cert_sign=True, crl_sign=False, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH, ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
        )
        .sign(key, hashes.SHA256())
    )
    cert_path = os.path.join(directory, f"{name}_cert.pem")
    key_path = os.path.join(directory, f"{name}_key.pem")
    with open(cert_path, "wb") as handle:
        handle.write(cert.public_bytes(serialization.Encoding.PEM))
    fd = os.open(key_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(
            key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
            )
        )
    return cert_path, key_path

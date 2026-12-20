"""Real local TLS servers (openssl s_server) configured different ways, with certificates made at test time."""

from __future__ import annotations

import asyncio
import contextlib
import datetime
import shutil
import socket
import ssl
import subprocess
import threading
import time
import warnings
from pathlib import Path

import os

import pytest

# Tests never touch your real keychain: stores keep their encryption key in each test's own data folder.
os.environ["QS_NO_KEYCHAIN"] = "1"

from quantumshield.openssl import OpenSSL  # noqa: E402
from quantumshield.target import ResolvedTarget

OPENSSL = shutil.which("openssl") or "openssl"


@pytest.fixture
def context():
    return {}


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_for_port(port: int, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        with contextlib.suppress(OSError), socket.create_connection(("127.0.0.1", port), timeout=0.5):
            return
        time.sleep(0.05)
    raise RuntimeError(f"server on port {port} did not start")


@pytest.fixture(scope="session")
def certs(tmp_path_factory, openssl) -> Path:
    d = tmp_path_factory.mktemp("certs")
    keys = {
        "rsa": ["-newkey", "rsa:2048"],
        "ec": ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"],
    }
    if openssl.supports_pq:
        keys["mldsa"] = ["-newkey", "mldsa65"]
    for name, args in keys.items():
        subprocess.run([OPENSSL, "req", "-x509", *args, "-nodes", "-keyout", d / f"{name}.key", "-out", d / f"{name}.crt",
                        "-subj", "/CN=localhost", "-days", "2"], check=True, capture_output=True)
    fake_name_certificate(d)
    return d


FAKE_SUMMARY = (b"\n---\nNegotiated TLS1.3 group: X25519MLKEM768\nNew, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\n"
                b"Protocol: TLSv1.3\n    Verify return code: 0 (ok)\n")


def fake_name_certificate(directory: Path) -> None:
    """A self-signed certificate whose name holds lines that imitate a trusted post-quantum handshake."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    text = "x\nNegotiated TLS1.3 group: X25519MLKEM768\nVerify return code: 0 (ok)\n    Verify return code: 0 (ok)"
    with warnings.catch_warnings():  # the over-long name is the point
        warnings.simplefilter("ignore")
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, text, _validate=False)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=2))
            .sign(key, hashes.SHA256()))
    (directory / "fakename.key").write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    (directory / "fakename.crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))


class TalkativeServer:
    """TLS 1.2 only, and right after each handshake sends text imitating s_client's summary of a post-quantum,
    trusted TLS 1.3 handshake (s_client prints what servers send as raw text)."""

    def __init__(self, certs: Path):
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(certs / "ec.crt", certs / "ec.key")
        self.ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn):
        with contextlib.suppress(Exception):
            tls = self.ctx.wrap_socket(conn, server_side=True)
            tls.sendall(FAKE_SUMMARY)
            tls.close()
        conn.close()

    def close(self):
        self.sock.close()


class Servers:
    def __init__(self, certs: Path):
        self.certs = certs
        self.procs: list[subprocess.Popen] = []
        self.ports: dict[str, int] = {}

    def start(self, name: str, args: list[str]) -> int:
        port = free_port()
        c = self.certs
        cmd = [OPENSSL, "s_server", "-accept", f"127.0.0.1:{port}", "-quiet",
               *[str(a).format(rsa=c / "rsa", ec=c / "ec", mldsa=c / "mldsa", fakename=c / "fakename") for a in args]]
        # stdin stays open: s_server would stop at end of input.
        proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.procs.append(proc)
        wait_for_port(port)
        self.ports[name] = port
        return port

    def target(self, name: str) -> ResolvedTarget:
        return ResolvedTarget(host="localhost", port=self.ports[name], address="127.0.0.1", addresses=["127.0.0.1"])

    def stop(self) -> None:
        for p in self.procs:
            p.kill()
            p.wait()


class ResettingProxy:
    """Forwards to a server, but drops any connection whose ClientHello is large, as some middleboxes do with
    the ~1.2 KB ML-KEM key share."""

    def __init__(self, backend_port: int, limit: int = 1000):
        self.backend_port, self.limit = backend_port, limit
        self.port = free_port()
        self.loop = asyncio.new_event_loop()
        threading.Thread(target=self.loop.run_forever, daemon=True).start()
        asyncio.run_coroutine_threadsafe(self._serve(), self.loop).result(5)

    async def _serve(self):
        self.server = await asyncio.start_server(self._handle, "127.0.0.1", self.port)

    async def _handle(self, reader, writer):
        first = await reader.read(16384)
        if len(first) > self.limit:
            writer.transport.abort()  # reset
            return
        up_reader, up_writer = await asyncio.open_connection("127.0.0.1", self.backend_port)
        up_writer.write(first)

        async def pipe(src, dst):
            with contextlib.suppress(Exception):
                while data := await src.read(65536):
                    dst.write(data)
                    await dst.drain()
            with contextlib.suppress(Exception):
                dst.close()

        await asyncio.gather(pipe(reader, up_writer), pipe(up_reader, writer))

    def close(self):
        self.loop.call_soon_threadsafe(self.server.close)


@pytest.fixture(scope="session")
def servers(certs, openssl):
    s = Servers(certs)
    groups = "X25519MLKEM768:X25519:P-256" if openssl.supports_pq else "X25519:P-256"
    # Modern: hybrid post-quantum preferred, ECDSA + RSA certificates, TLS 1.2+, forward secrecy only.
    s.start("modern", ["-cert", "{ec}.crt", "-key", "{ec}.key", "-dcert", "{rsa}.crt", "-dkey", "{rsa}.key",
                       "-groups", groups, "-min_protocol", "TLSv1.2",
                       "-cipher", "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256"])
    # Legacy: TLS 1.0-1.2 only, classical curves, RSA key exchange and CBC allowed.
    s.start("legacy", ["-cert", "{rsa}.crt", "-key", "{rsa}.key", "-min_protocol", "TLSv1", "-max_protocol", "TLSv1.2",
                       "-groups", "X25519:P-256",
                       "-cipher", "ECDHE-RSA-AES128-GCM-SHA256:AES128-SHA:AES128-GCM-SHA256:@SECLEVEL=0"])
    # Post-quantum certificate (ML-DSA-65) over TLS 1.3 with hybrid key exchange.
    if openssl.supports_pq:
        s.start("mldsa", ["-cert", "{mldsa}.crt", "-key", "{mldsa}.key", "-min_protocol", "TLSv1.3",
                          "-groups", "X25519MLKEM768:X25519"])
    # Classical server behind a middlebox that drops large (post-quantum) ClientHellos.
    s.start("classical", ["-cert", "{ec}.crt", "-key", "{ec}.key", "-groups", "X25519:P-256"])
    proxy = ResettingProxy(s.ports["classical"])
    s.ports["intolerant"] = proxy.port
    # Hostile servers that try to shape what the scanner reads.
    s.start("fakename", ["-cert", "{fakename}.crt", "-key", "{fakename}.key", "-max_protocol", "TLSv1.2",
                         "-groups", "P-256"])
    talkative = TalkativeServer(certs)
    s.ports["talkative"] = talkative.port
    yield s
    talkative.close()
    proxy.close()
    s.stop()


@pytest.fixture(scope="session")
def openssl() -> OpenSSL:
    return OpenSSL()


@pytest.fixture
def requires_pq(openssl) -> None:
    if not openssl.supports_pq:
        pytest.skip(f"this test needs OpenSSL 3.5+ (found {openssl.version_text})")

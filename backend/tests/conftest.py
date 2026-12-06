"""Real local TLS servers (openssl s_server) configured different ways, with certificates made at test time."""

from __future__ import annotations

import asyncio
import contextlib
import shutil
import socket
import subprocess
import threading
import time
from pathlib import Path

import pytest

from quantumshield.openssl import OpenSSL
from quantumshield.target import ResolvedTarget

OPENSSL = shutil.which("openssl") or "openssl"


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
def certs(tmp_path_factory) -> Path:
    d = tmp_path_factory.mktemp("certs")
    for name, args in {
        "rsa": ["-newkey", "rsa:2048"],
        "ec": ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"],
        "mldsa": ["-newkey", "mldsa65"],
    }.items():
        subprocess.run([OPENSSL, "req", "-x509", *args, "-nodes", "-keyout", d / f"{name}.key", "-out", d / f"{name}.crt",
                        "-subj", "/CN=localhost", "-days", "2"], check=True, capture_output=True)
    return d


class Servers:
    def __init__(self, certs: Path):
        self.certs = certs
        self.procs: list[subprocess.Popen] = []
        self.ports: dict[str, int] = {}

    def start(self, name: str, args: list[str]) -> int:
        port = free_port()
        c = self.certs
        cmd = [OPENSSL, "s_server", "-accept", f"127.0.0.1:{port}", "-quiet",
               *[str(a).format(rsa=c / "rsa", ec=c / "ec", mldsa=c / "mldsa") for a in args]]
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
def servers(certs):
    s = Servers(certs)
    # Modern: hybrid post-quantum preferred, ECDSA + RSA certificates, TLS 1.2+, forward secrecy only.
    s.start("modern", ["-cert", "{ec}.crt", "-key", "{ec}.key", "-dcert", "{rsa}.crt", "-dkey", "{rsa}.key",
                       "-groups", "X25519MLKEM768:X25519:P-256", "-min_protocol", "TLSv1.2",
                       "-cipher", "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256"])
    # Legacy: TLS 1.0-1.2 only, classical curves, RSA key exchange and CBC allowed.
    s.start("legacy", ["-cert", "{rsa}.crt", "-key", "{rsa}.key", "-min_protocol", "TLSv1", "-max_protocol", "TLSv1.2",
                       "-groups", "X25519:P-256",
                       "-cipher", "ECDHE-RSA-AES128-GCM-SHA256:AES128-SHA:AES128-GCM-SHA256:@SECLEVEL=0"])
    # Post-quantum certificate (ML-DSA-65) over TLS 1.3 with hybrid key exchange.
    s.start("mldsa", ["-cert", "{mldsa}.crt", "-key", "{mldsa}.key", "-min_protocol", "TLSv1.3",
                      "-groups", "X25519MLKEM768:X25519"])
    # Classical server behind a middlebox that drops large (post-quantum) ClientHellos.
    s.start("classical", ["-cert", "{ec}.crt", "-key", "{ec}.key", "-groups", "X25519:P-256"])
    proxy = ResettingProxy(s.ports["classical"])
    s.ports["intolerant"] = proxy.port
    yield s
    proxy.close()
    s.stop()


@pytest.fixture(scope="session")
def openssl() -> OpenSSL:
    o = OpenSSL()
    if not o.supports_pq:
        pytest.skip(f"these tests need OpenSSL 3.5+ (found {o.version_text})")
    return o

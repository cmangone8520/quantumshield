"""Runs one TLS handshake with the `openssl s_client` command and parses what was negotiated.

Python's ssl module can't choose key-exchange groups, which post-quantum testing needs; s_client can.
Every call uses a fixed argument list (never a shell), connects to the already-checked IP address, sends no
application data, and is killed at its timeout.
"""

from __future__ import annotations

import asyncio
import re
import shutil
import subprocess
from dataclasses import dataclass, field

import certifi

from .target import ResolvedTarget

# Whole lines only: OpenSSL prints certificate names on one line with newlines escaped (\0A), so text a server puts
# in a certificate can't start a line of its own.
_CERT_RE = re.compile(r"^-----BEGIN CERTIFICATE-----\n(?:[A-Za-z0-9+/=]{1,76}\n)+-----END CERTIFICATE-----$", re.M)
# s_client prints its summary of the handshake, which ends with the first "---" line after "New, ..., Cipher is",
# and then prints whatever the server sends afterwards as raw text. Only the summary is parsed, so a server can't
# add lines of its own.
_END_RE = re.compile(r"^---$", re.M)
_MAX_OUTPUT = 2 * 1024 * 1024


@dataclass
class Handshake:
    ok: bool
    protocol: str | None = None
    cipher: str | None = None          # OpenSSL name (TLS 1.2) or IANA name (TLS 1.3)
    group: str | None = None           # negotiated key-exchange group, normalized (X25519MLKEM768, P-256, DH-2048…)
    peer_signature: str | None = None  # e.g. ecdsa_secp256r1_sha256, rsa_pss_rsae_sha256
    verify_code: int | None = None
    verify_message: str | None = None
    certs_pem: list[str] = field(default_factory=list)
    error: str | None = None           # refused, unreachable, timeout, rejected, reset, failed
    untestable: bool = False           # the local OpenSSL can't offer this option at all
    detail: str | None = None

    def to_dict(self) -> dict:
        return {k: v for k, v in self.__dict__.items() if k != "certs_pem"}


_CURVE_NAMES = {"prime256v1": "P-256", "secp256r1": "P-256", "secp384r1": "P-384", "secp521r1": "P-521"}


def normalize_group(name: str | None) -> str | None:
    if not name or name == "<NULL>":
        return None
    return _CURVE_NAMES.get(name, name)


def parse_output(text: str) -> Handshake:
    """Parses s_client's combined stdout and stderr."""
    text = text.replace("\r\n", "\n")
    m = re.search(r"^New, (\S+), Cipher is (\S+)$", text, re.M)
    cipher = m.group(2) if m else None
    if not m or cipher == "(NONE)":
        return Handshake(ok=False, **_classify_failure(text))
    end = _END_RE.search(text, m.end())
    if not end:
        # A completed handshake's summary always ends with "---"; without it, nothing here can be told apart from
        # what the server sent.
        return Handshake(ok=False, error="failed", detail="unexpected openssl output")
    text = text[: end.end()]

    protocol = m.group(1) if m.group(1) == "TLSv1.3" else None
    if pm := re.search(r"^Protocol: (\S+)", text, re.M):
        protocol = pm.group(1)
    elif pm := re.search(r"^\s+Protocol\s+: (\S+)", text, re.M):
        protocol = pm.group(1)

    group = None
    if gm := re.search(r"^Negotiated TLS1\.3 group: (\S+)", text, re.M):
        group = normalize_group(gm.group(1))
    if group is None and (tm := re.search(r"^(?:Peer|Server) Temp Key: ([^\n]+)", text, re.M)):
        # "X25519, 253 bits" | "ECDH, prime256v1, 256 bits" | "DH, 2048 bits"
        parts = [p.strip() for p in tm.group(1).split(",")]
        if parts[0] == "ECDH" and len(parts) >= 2:
            group = normalize_group(parts[1])
        elif parts[0] == "DH" and len(parts) >= 2:
            group = "DH-" + parts[1].split()[0]
        else:
            group = normalize_group(parts[0])

    verify_code = verify_message = None
    if vm := re.search(r"^\s*Verify return code: (\d+) \(([^)\n]*)\)$", text, re.M):
        verify_code, verify_message = int(vm.group(1)), vm.group(2)
    sig = re.search(r"^Peer signature type: (\S+)", text, re.M)
    return Handshake(
        ok=True,
        protocol=protocol,
        cipher=cipher,
        group=group,
        peer_signature=sig.group(1) if sig else None,
        verify_code=verify_code,
        verify_message=verify_message,
        certs_pem=[c for c in _CERT_RE.findall(text)][:10],
    )


def _classify_failure(text: str) -> dict:
    lowered = text.lower()
    if "ssl_conf_cmd" in lowered or "no cipher match" in lowered or "no ciphers available" in lowered \
            or "unknown option" in lowered or "error setting" in lowered:
        return {"error": "untestable", "untestable": True, "detail": _first_error(text)}
    if "connection refused" in lowered or "errno=61" in lowered or "errno=111" in lowered:
        return {"error": "refused"}
    if "no route to host" in lowered or "network is unreachable" in lowered or "errno=65" in lowered:
        return {"error": "unreachable"}
    if "connection reset" in lowered or "errno=54" in lowered or "errno=104" in lowered:
        return {"error": "reset"}
    if "unexpected eof" in lowered:
        return {"error": "reset", "detail": "the server closed the connection"}
    if "alert" in lowered or "no protocols available" in lowered or "wrong version number" in lowered \
            or "unsupported protocol" in lowered:
        return {"error": "rejected", "detail": _first_error(text)}
    return {"error": "failed", "detail": _first_error(text)}


def _first_error(text: str) -> str | None:
    for line in text.splitlines():
        if ":error:" in line or "failed" in line.lower():
            # Keep the readable part: "...:SSL routines:ssl3_read_bytes:tlsv1 alert protocol version:..."
            bits = line.split(":")
            return ":".join(bits[4:6])[:160] if len(bits) > 6 else line[:160]
    return None


class OpenSSL:
    def __init__(self, path: str | None = None, ca_file: str | None = None):
        self.path = path or shutil.which("openssl") or "openssl"
        self.ca_file = ca_file or certifi.where()
        self.version = self._version()

    def _version(self) -> tuple[int, int, int] | None:
        try:
            out = subprocess.run([self.path, "version"], capture_output=True, text=True, timeout=10).stdout
        except (OSError, subprocess.SubprocessError):
            return None
        m = re.match(r"OpenSSL (\d+)\.(\d+)\.(\d+)", out)
        return tuple(int(x) for x in m.groups()) if m else None  # type: ignore[return-value]

    @property
    def version_text(self) -> str:
        return ".".join(map(str, self.version)) if self.version else "unavailable"

    @property
    def supports_pq(self) -> bool:
        """ML-KEM key exchange arrived in OpenSSL 3.5."""
        return self.version is not None and self.version >= (3, 5, 0)

    def command(self, target: ResolvedTarget, options: list[str], with_certs: bool) -> list[str]:
        address = f"[{target.address}]" if ":" in target.address else target.address
        args = [self.path, "s_client", "-connect", f"{address}:{target.port}", "-CAfile", self.ca_file]
        args += ["-noservername"] if target.is_ip else ["-servername", target.host, "-verify_hostname", target.host]
        if with_certs:
            args.append("-showcerts")
        return args + options

    async def handshake(self, target: ResolvedTarget, options: list[str], *, timeout: float = 8.0,
                        with_certs: bool = False) -> Handshake:
        try:
            proc = await asyncio.create_subprocess_exec(
                *self.command(target, options, with_certs),
                stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
            )
        except OSError as e:
            return Handshake(ok=False, error="untestable", untestable=True, detail=f"couldn’t run openssl: {e.strerror}")
        async def read_all() -> bytes:
            chunks: list[bytes] = []
            size = 0
            while chunk := await proc.stdout.read(65536):  # type: ignore[union-attr]
                size += len(chunk)
                if size > _MAX_OUTPUT:  # far more than any real handshake prints
                    break
                chunks.append(chunk)
            return b"".join(chunks)

        try:
            out = await asyncio.wait_for(read_all(), timeout)
        except asyncio.TimeoutError:
            return Handshake(ok=False, error="timeout")
        finally:
            if proc.returncode is None:
                proc.kill()
            await proc.wait()
        return parse_output(out.decode("utf-8", "replace"))

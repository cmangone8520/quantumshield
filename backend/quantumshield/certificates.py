"""Describes certificates: key type and size, curve, signature algorithm, validity and names.

Certificates come from servers we don't control, so every field is read defensively: a certificate that can't
be parsed is reported as unreadable instead of failing the scan.
"""

from __future__ import annotations

import hashlib
import warnings
from datetime import datetime, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.x509.oid import ExtensionOID, NameOID

# Algorithms `cryptography` doesn't name yet.
OID_NAMES = {
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
    **{f"2.16.840.1.101.3.4.3.{n}": f"SLH-DSA ({n})" for n in range(20, 32)},
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
}
_CURVES = {"secp256r1": "P-256", "secp384r1": "P-384", "secp521r1": "P-521"}
MAX_CHAIN = 8


def _name(n: x509.Name) -> str:
    for oid in (NameOID.COMMON_NAME, NameOID.ORGANIZATION_NAME, NameOID.ORGANIZATIONAL_UNIT_NAME):
        attrs = n.get_attributes_for_oid(oid)
        if attrs:
            return str(attrs[0].value)[:200]
    return n.rfc4514_string()[:200]


def _org(n: x509.Name) -> str | None:
    attrs = n.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
    return str(attrs[0].value)[:200] if attrs else None


def key_info(cert: x509.Certificate) -> dict:
    oid = cert.public_key_algorithm_oid.dotted_string
    info = {"key_type": "unknown", "key_bits": None, "curve": None, "key_oid": oid}
    try:
        key = cert.public_key()
    except Exception:  # noqa: BLE001 - unknown or malformed key
        key = None
    if isinstance(key, rsa.RSAPublicKey):
        info.update(key_type="RSA", key_bits=key.key_size)
    elif isinstance(key, ec.EllipticCurvePublicKey):
        info.update(key_type="EC", key_bits=key.curve.key_size, curve=_CURVES.get(key.curve.name, key.curve.name))
    elif isinstance(key, ed25519.Ed25519PublicKey):
        info.update(key_type="Ed25519", key_bits=256)
    elif isinstance(key, ed448.Ed448PublicKey):
        info.update(key_type="Ed448", key_bits=456)
    elif isinstance(key, dsa.DSAPublicKey):
        info.update(key_type="DSA", key_bits=key.key_size)
    elif oid in OID_NAMES:
        info.update(key_type=OID_NAMES[oid])
    return info


def signature_name(cert: x509.Certificate) -> str:
    oid = cert.signature_algorithm_oid
    name = OID_NAMES.get(oid.dotted_string) or getattr(oid, "_name", None)
    return name if name and name != "Unknown OID" else oid.dotted_string


def signature_family(name: str) -> str:
    """Which public-key family signed it: rsa, ecdsa, eddsa, mldsa, slhdsa, dsa or other."""
    n = name.lower()
    if "ml-dsa" in n:
        return "mldsa"
    if "slh-dsa" in n:
        return "slhdsa"
    if "ecdsa" in n:
        return "ecdsa"
    if "ed25519" in n or "ed448" in n:
        return "eddsa"
    if "rsa" in n:
        return "rsa"
    if "dsa" in n:
        return "dsa"
    return "other"


def signature_hash(name: str) -> str | None:
    n = name.lower().replace("-", "")
    for h in ("md5", "sha1", "sha224", "sha256", "sha384", "sha512"):
        if h in n:
            return h.upper().replace("SHA", "SHA-") if h.startswith("sha") else "MD5"
    return None


def describe(pem: str) -> dict:
    # Servers can send malformed names (e.g. over-long ones); cryptography warns about them while reading.
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        return _describe(pem)


def _describe(pem: str) -> dict:
    try:
        cert = x509.load_pem_x509_certificate(pem.encode())
    except Exception:  # noqa: BLE001
        return {"unreadable": True}
    try:
        sig = signature_name(cert)
        try:
            san = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
            alt_names = [str(v) for v in san.get_values_for_type(x509.DNSName)][:25]
        except Exception:  # noqa: BLE001
            alt_names = []
        try:
            is_ca = bool(cert.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS).value.ca)
        except Exception:  # noqa: BLE001
            is_ca = False
        return {
            "subject": _name(cert.subject),
            "issuer": _name(cert.issuer),
            "organization": _org(cert.subject),
            **key_info(cert),
            "signature_algorithm": sig,
            "signature_family": signature_family(sig),
            "signature_hash": signature_hash(sig),
            "self_signed": cert.subject == cert.issuer,
            "is_ca": is_ca,
            "not_before": cert.not_valid_before_utc.isoformat(),
            "not_after": cert.not_valid_after_utc.isoformat(),
            "serial": format(cert.serial_number, "x")[:64],
            "fingerprint_sha256": cert.fingerprint(hashes.SHA256()).hex(),
            "alt_names": alt_names,
        }
    except Exception:  # noqa: BLE001
        return {"unreadable": True, "fingerprint_sha256": hashlib.sha256(pem.encode()).hexdigest()}


def describe_chain(pems: list[str]) -> list[dict]:
    """The chain as the server sent it, leaf first."""
    return [describe(p) for p in pems[:MAX_CHAIN]]


def days_left(cert: dict, now: datetime | None = None) -> int | None:
    if not cert.get("not_after"):
        return None
    now = now or datetime.now(timezone.utc)
    return (datetime.fromisoformat(cert["not_after"]) - now).days

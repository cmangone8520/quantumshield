"""What each test handshake offers. Every probe offers one thing, so acceptance tells us what the server supports."""

from __future__ import annotations

from dataclasses import dataclass

LEGACY = "DEFAULT:@SECLEVEL=0"  # let the client offer old options, so we learn what the server accepts


@dataclass(frozen=True)
class Group:
    id: str
    label: str
    kind: str          # hybrid | pq | classical
    pq: bool
    tls13_only: bool


GROUPS = [
    Group("X25519MLKEM768", "X25519 + ML-KEM-768 (hybrid)", "hybrid", True, True),
    Group("SecP256r1MLKEM768", "P-256 + ML-KEM-768 (hybrid)", "hybrid", True, True),
    Group("SecP384r1MLKEM1024", "P-384 + ML-KEM-1024 (hybrid)", "hybrid", True, True),
    Group("MLKEM512", "ML-KEM-512", "pq", True, True),
    Group("MLKEM768", "ML-KEM-768", "pq", True, True),
    Group("MLKEM1024", "ML-KEM-1024", "pq", True, True),
    Group("X25519", "X25519", "classical", False, False),
    Group("X448", "X448", "classical", False, False),
    Group("P-256", "NIST P-256 (secp256r1)", "classical", False, False),
    Group("P-384", "NIST P-384 (secp384r1)", "classical", False, False),
    Group("P-521", "NIST P-521 (secp521r1)", "classical", False, False),
    Group("ffdhe2048", "Finite-field DH 2048", "classical", False, True),
    Group("ffdhe3072", "Finite-field DH 3072", "classical", False, True),
]
PQ_GROUPS = [g.id for g in GROUPS if g.pq]

PROTOCOLS = [
    ("TLSv1", "TLS 1.0", ["-tls1", "-cipher", LEGACY]),
    ("TLSv1.1", "TLS 1.1", ["-tls1_1", "-cipher", LEGACY]),
    ("TLSv1.2", "TLS 1.2", ["-tls1_2", "-cipher", LEGACY]),
    ("TLSv1.3", "TLS 1.3", ["-tls1_3"]),
]


@dataclass(frozen=True)
class Suite:
    openssl: str
    iana: str
    kex: str     # ECDHE | DHE | RSA
    auth: str    # ECDSA | RSA
    enc: str
    aead: bool
    weak: bool = False

    @property
    def forward_secret(self) -> bool:
        return self.kex in ("ECDHE", "DHE")


TLS12_SUITES = [
    Suite("ECDHE-ECDSA-AES128-GCM-SHA256", "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "ECDHE", "ECDSA", "AES-128-GCM", True),
    Suite("ECDHE-ECDSA-AES256-GCM-SHA384", "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "ECDHE", "ECDSA", "AES-256-GCM", True),
    Suite("ECDHE-ECDSA-CHACHA20-POLY1305", "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", "ECDHE", "ECDSA", "ChaCha20-Poly1305", True),
    Suite("ECDHE-RSA-AES128-GCM-SHA256", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "ECDHE", "RSA", "AES-128-GCM", True),
    Suite("ECDHE-RSA-AES256-GCM-SHA384", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "ECDHE", "RSA", "AES-256-GCM", True),
    Suite("ECDHE-RSA-CHACHA20-POLY1305", "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", "ECDHE", "RSA", "ChaCha20-Poly1305", True),
    Suite("ECDHE-ECDSA-AES128-SHA", "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", "ECDHE", "ECDSA", "AES-128-CBC", False),
    Suite("ECDHE-RSA-AES128-SHA", "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", "ECDHE", "RSA", "AES-128-CBC", False),
    Suite("ECDHE-RSA-AES256-SHA", "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", "ECDHE", "RSA", "AES-256-CBC", False),
    Suite("DHE-RSA-AES128-GCM-SHA256", "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", "DHE", "RSA", "AES-128-GCM", True),
    Suite("DHE-RSA-AES256-GCM-SHA384", "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384", "DHE", "RSA", "AES-256-GCM", True),
    Suite("AES128-GCM-SHA256", "TLS_RSA_WITH_AES_128_GCM_SHA256", "RSA", "RSA", "AES-128-GCM", True),
    Suite("AES256-GCM-SHA384", "TLS_RSA_WITH_AES_256_GCM_SHA384", "RSA", "RSA", "AES-256-GCM", True),
    Suite("AES128-SHA", "TLS_RSA_WITH_AES_128_CBC_SHA", "RSA", "RSA", "AES-128-CBC", False),
    Suite("AES256-SHA", "TLS_RSA_WITH_AES_256_CBC_SHA", "RSA", "RSA", "AES-256-CBC", False),
    Suite("DES-CBC3-SHA", "TLS_RSA_WITH_3DES_EDE_CBC_SHA", "RSA", "RSA", "3DES-CBC", False, weak=True),
]
SUITE_BY_OPENSSL = {s.openssl: s for s in TLS12_SUITES}

TLS13_SUITES = [
    ("TLS_AES_128_GCM_SHA256", "AES-128-GCM"),
    ("TLS_AES_256_GCM_SHA384", "AES-256-GCM"),
    ("TLS_CHACHA20_POLY1305_SHA256", "ChaCha20-Poly1305"),
]

# Offering one family of signature algorithms at a time makes a server with several certificates show each one.
CERT_TYPES = [
    ("ecdsa", "ECDSA", "ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512", False),
    ("rsa", "RSA", "rsa_pss_rsae_sha256:rsa_pss_rsae_sha384:rsa_pss_rsae_sha512:rsa_pkcs1_sha256:rsa_pkcs1_sha384:rsa_pkcs1_sha512", False),
    ("eddsa", "EdDSA (Ed25519/Ed448)", "ed25519:ed448", False),
    ("mldsa", "ML-DSA (post-quantum)", "mldsa44:mldsa65:mldsa87", True),
]

# First handshake: like a modern browser; if that fails, without post-quantum key shares (some servers and
# middleboxes break on the large ML-KEM key share); then allowing legacy TLS.
BASELINES = [
    ("browser", ["-groups", "X25519MLKEM768:X25519:P-256:P-384"]),
    ("classical", ["-groups", "X25519:P-256:P-384:P-521"]),
    ("legacy", ["-cipher", LEGACY]),
]


@dataclass(frozen=True)
class Probe:
    kind: str       # group | protocol | tls12 | tls13 | cert
    id: str
    options: list[str]
    with_certs: bool = False


def build_plan() -> list[Probe]:
    probes: list[Probe] = []
    for g in GROUPS:
        opts = ["-groups", g.id] + (["-tls1_3"] if g.tls13_only else ["-cipher", LEGACY])
        probes.append(Probe("group", g.id, opts))
    for pid, _label, opts in PROTOCOLS:
        probes.append(Probe("protocol", pid, opts))
    for s in TLS12_SUITES:
        probes.append(Probe("tls12", s.openssl, ["-tls1_2", "-cipher", f"{s.openssl}:@SECLEVEL=0"]))
    for sid, _enc in TLS13_SUITES:
        probes.append(Probe("tls13", sid, ["-tls1_3", "-ciphersuites", sid]))
    for cid, _label, sigalgs, _pq in CERT_TYPES:
        probes.append(Probe("cert", cid, ["-sigalgs", sigalgs, "-cipher", LEGACY], with_certs=True))
    return probes

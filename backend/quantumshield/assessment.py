"""Turns raw scan results into statuses, findings, a quantum-vulnerability inventory, a score and a grade."""

from __future__ import annotations

from datetime import datetime, timezone

from .certificates import days_left
from .plan import CERT_TYPES, GROUPS, PROTOCOLS, SUITE_BY_OPENSSL, TLS12_SUITES, TLS13_SUITES

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]
_INCONCLUSIVE = {"timeout", "reset", "failed", "refused", "unreachable"}
_CERT_KEY_TYPES = {"ecdsa": ("EC",), "rsa": ("RSA",), "eddsa": ("Ed25519", "Ed448"),
                   "mldsa": ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")}
PQ_SIGNATURE_FAMILIES = {"mldsa", "slhdsa"}


def _status(result: dict | None, accepted: bool) -> str:
    """yes | no | untestable | inconclusive"""
    if not result:
        return "inconclusive"
    if result.get("untestable"):
        return "untestable"
    if result.get("ok"):
        return "yes" if accepted else "no"
    return "inconclusive" if result.get("error") in _INCONCLUSIVE else "no"


def grade_for(score: int) -> str:
    for grade, floor in (("A", 85), ("B", 70), ("C", 55), ("D", 40)):
        if score >= floor:
            return grade
    return "F"


def key_label(cert: dict) -> str:
    if cert.get("unreadable"):
        return "unreadable certificate"
    if cert.get("key_type") == "RSA":
        return f"RSA {cert.get('key_bits')}-bit"
    if cert.get("key_type") == "EC":
        return f"ECDSA {cert.get('curve')}"
    return str(cert.get("key_type"))


def assess(scan: dict, now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    res = scan["results"]
    base = scan["baseline"]
    pq_ids = {g.id for g in GROUPS if g.pq}

    # ---------- statuses for every test ----------
    groups = []
    for g in GROUPS:
        r = res["group"].get(g.id)
        groups.append({"id": g.id, "label": g.label, "kind": g.kind, "pq": g.pq,
                       "status": _status(r, bool(r and r.get("group") == g.id)),
                       "protocol": r.get("protocol") if r and r.get("ok") else None})
    protocols = []
    for pid, label, _ in PROTOCOLS:
        r = res["protocol"].get(pid)
        protocols.append({"id": pid, "label": label, "status": _status(r, bool(r and r.get("protocol") == pid)),
                          "legacy": pid in ("TLSv1", "TLSv1.1")})
    tls12 = []
    for s in TLS12_SUITES:
        r = res["tls12"].get(s.openssl)
        status = _status(r, bool(r and r.get("cipher") == s.openssl))
        tls12.append({"id": s.iana, "openssl": s.openssl, "kex": s.kex, "auth": s.auth, "enc": s.enc,
                      "aead": s.aead, "forward_secret": s.forward_secret, "weak": s.weak, "status": status,
                      "group": r.get("group") if r and status == "yes" else None})
    tls13 = []
    for sid, enc in TLS13_SUITES:
        r = res["tls13"].get(sid)
        tls13.append({"id": sid, "enc": enc, "status": _status(r, bool(r and r.get("cipher") == sid))})
    cert_types = []
    for cid, label, _sigalgs, pq in CERT_TYPES:
        r = res["cert"].get(cid)
        leaf = (r or {}).get("certs") or []
        # Some servers ignore the offered signature algorithms and send their usual certificate: only a
        # certificate of this type counts as offered.
        matches = bool(leaf) and leaf[0].get("key_type") in _CERT_KEY_TYPES[cid]
        cert_types.append({"id": cid, "label": label, "pq": pq, "status": _status(r, matches),
                           "leaf": _cert_summary(leaf[0]) if matches else None})

    chain = base.get("certs") or []
    leaf = chain[0] if chain else {}
    accepted = lambda items: [i for i in items if i["status"] == "yes"]  # noqa: E731
    yes_groups = accepted(groups)
    yes12 = accepted(tls12)
    yes13 = accepted(tls13)
    proto = {p["id"]: p["status"] for p in protocols}

    default_group = base.get("group")
    pq_default = default_group in pq_ids and scan.get("baseline_mode") == "browser"
    pq_supported = any(g["pq"] for g in yes_groups)
    pq_untestable = all(g["status"] == "untestable" for g in groups if g["pq"])
    pq_state = "default" if pq_default else "supported" if pq_supported else "untestable" if pq_untestable else "none"
    pq_intolerant = scan.get("baseline_mode") == "classical" and any(
        f["mode"] == "browser" for f in scan.get("baseline_failures", []))

    findings: list[dict] = []
    strengths: list[str] = []

    def find(fid: str, severity: str, category: str, title: str, detail: str, recommendation: str) -> None:
        findings.append({"id": fid, "severity": severity, "category": category, "title": title,
                         "detail": detail, "recommendation": recommendation})

    # ---------- post-quantum key exchange (30) ----------
    pq_points = 30 if pq_default else 20 if pq_supported else 0
    if pq_default:
        strengths.append(f"Post-quantum hybrid key exchange ({default_group}) is used by default.")
    elif pq_supported:
        hybrid = ", ".join(g["id"] for g in yes_groups if g["pq"])
        find("pq-not-default", "medium", "Post-quantum", "Post-quantum key exchange supported but not preferred",
             f"The server accepts {hybrid}, but a modern client offering it got {default_group or 'a classical group'}.",
             "Put X25519MLKEM768 first in the server's key-exchange group preference.")
    elif pq_untestable:
        find("pq-untestable", "info", "Post-quantum", "Post-quantum key exchange couldn’t be tested",
             f"This computer’s OpenSSL ({scan.get('openssl_version')}) has no ML-KEM support.",
             "Install OpenSSL 3.5 or later and scan again.")
    else:
        find("pq-none", "high", "Post-quantum", "No post-quantum key exchange",
             "Every session uses classical key exchange. Traffic recorded today could be decrypted once a large "
             "quantum computer exists (“harvest now, decrypt later”).",
             "Enable hybrid X25519MLKEM768 key exchange in TLS 1.3 (OpenSSL 3.5+, BoringSSL, or your CDN/load "
             "balancer's post-quantum option).")
    if pq_intolerant:
        find("pq-intolerant", "high", "Post-quantum", "Connections fail when a post-quantum key share is offered",
             "A browser-like handshake offering X25519MLKEM768 failed; the same handshake without it succeeded. "
             "Modern browsers send this key share by default.",
             "Update the TLS stack or middlebox that rejects large ClientHello messages.")
    if any(g["status"] == "yes" and g["kind"] == "pq" for g in groups):
        strengths.append("Pure ML-KEM key exchange is also accepted.")

    # ---------- protocols (20) ----------
    proto_points = (10 if proto.get("TLSv1.3") == "yes" else 0) \
        + (5 if proto.get("TLSv1") != "yes" else 0) + (5 if proto.get("TLSv1.1") != "yes" else 0)
    if proto.get("TLSv1.3") == "yes":
        strengths.append("TLS 1.3 is supported.")
    else:
        find("no-tls13", "high", "Protocol", "TLS 1.3 is not supported",
             "Post-quantum key exchange is only defined for TLS 1.3, and TLS 1.3 removes many legacy weaknesses.",
             "Enable TLS 1.3 on the server, CDN or load balancer.")
    legacy = [p["label"] for p in protocols if p["legacy"] and p["status"] == "yes"]
    if legacy:
        find("legacy-tls", "medium", "Protocol", f"Legacy {' and '.join(legacy)} accepted",
             "TLS 1.0 and 1.1 are deprecated (RFC 8996) and rely on SHA-1 and older constructions.",
             "Disable TLS 1.0 and 1.1; allow only TLS 1.2 and 1.3.")
    elif proto.get("TLSv1") == "no" and proto.get("TLSv1.1") == "no":
        strengths.append("TLS 1.0 and 1.1 are disabled.")

    # ---------- cipher suites (20) ----------
    static_rsa = [s["id"] for s in yes12 if not s["forward_secret"]]
    cbc = [s["id"] for s in yes12 if not s["aead"]]
    weak = [s["id"] for s in yes12 if s["weak"]]
    weak_dh = [s["id"] for s in yes12 if s["kex"] == "DHE" and s["group"] and _dh_bits(s["group"]) < 2048]
    has_256 = any("256" in s["enc"] or "ChaCha" in s["enc"] for s in yes12 + yes13)
    suite_points = (8 if not static_rsa else 0) + (5 if not cbc else 0) + (4 if not weak else 0) + (3 if has_256 else 0)
    if static_rsa:
        find("static-rsa", "medium", "Cipher suites", "RSA key exchange accepted (no forward secrecy)",
             f"{len(static_rsa)} suite(s), e.g. {static_rsa[0]}. Anyone who later obtains the server's RSA key, "
             "or breaks it with a quantum computer, can decrypt recorded sessions.",
             "Disable TLS_RSA_* suites; use ECDHE suites only.")
    elif yes12 or yes13:
        strengths.append("Every accepted cipher suite has forward secrecy.")
    if cbc:
        find("cbc", "low", "Cipher suites", "CBC-mode cipher suites accepted",
             f"{len(cbc)} suite(s), e.g. {cbc[0]}. CBC with HMAC-SHA1 has a history of padding-oracle attacks.",
             "Prefer AEAD suites (AES-GCM, ChaCha20-Poly1305) and drop CBC once old clients allow.")
    if weak:
        find("3des", "high", "Cipher suites", "3DES accepted",
             "3DES has a 64-bit block size (Sweet32) and only 112-bit security.", "Disable 3DES suites.")
    elif any(s["weak"] and s["status"] == "untestable" for s in tls12):
        find("3des-untestable", "info", "Cipher suites", "3DES couldn’t be tested",
             "This computer’s OpenSSL was built without 3DES, so it can’t offer it.", "No action needed.")
    if weak_dh:
        find("weak-dh", "medium", "Cipher suites", "Finite-field Diffie-Hellman under 2048 bits",
             f"{weak_dh[0]} uses a group smaller than 2048 bits (Logjam).", "Disable DHE suites or use 2048-bit+ groups.")

    # ---------- certificate (20) ----------
    cert_points = 0
    if leaf and not leaf.get("unreadable"):
        kt, bits = leaf.get("key_type"), leaf.get("key_bits") or 0
        if kt == "RSA":
            cert_points += 6 if bits >= 3072 else 4 if bits >= 2048 else 0
            if bits < 2048:
                find("rsa-small", "critical", "Certificate", f"RSA key is only {bits} bits",
                     "RSA keys under 2048 bits can be factored with classical computers.", "Reissue with RSA 3072+ or ECDSA P-256.")
            elif bits < 3072:
                find("rsa-2048", "low", "Certificate", "RSA 2048-bit certificate key",
                     "Acceptable today. NIST plans to deprecate 112-bit security (RSA 2048) after 2030.",
                     "Plan a move to ECDSA P-256 now, and to ML-DSA when certificate authorities offer it.")
        elif kt in ("EC", "Ed25519", "Ed448") or kt in _CERT_KEY_TYPES["mldsa"]:
            cert_points += 6
        # A root's own signature isn't checked by clients, so self-signed roots are skipped.
        sig_issues = [c for c in chain if c.get("signature_hash") in ("SHA-1", "MD5") and not c.get("self_signed")]
        if sig_issues:
            find("weak-signature", "high", "Certificate", f"{sig_issues[0]['signature_hash']} certificate signature",
                 f"{sig_issues[0].get('subject')} is signed with {sig_issues[0].get('signature_algorithm')}.",
                 "Reissue the certificate with a SHA-256 or stronger signature.")
        else:
            cert_points += 4
        if base.get("verify_code") == 0:
            cert_points += 6
            strengths.append("The certificate chain is trusted and matches the host name.")
        else:
            find("untrusted", "high", "Certificate", "Certificate is not trusted",
                 f"Verification failed: {base.get('verify_message') or 'unknown error'}.",
                 "Install a certificate from a public CA that covers this host name, with the full intermediate chain.")
        left = days_left(leaf, now)
        if left is not None and left < 0:
            find("expired", "critical", "Certificate", "Certificate has expired",
                 f"It expired on {leaf['not_after'][:10]}.", "Renew the certificate now and automate renewal.")
        elif left is not None and left < 30:
            cert_points += 2
            find("expiring", "medium", "Certificate", f"Certificate expires in {left} days",
                 f"Valid until {leaf['not_after'][:10]}.", "Renew soon and automate renewal (ACME).")
        else:
            cert_points += 4
    else:
        find("cert-unreadable", "medium", "Certificate", "The certificate couldn’t be read",
             "The server's certificate couldn't be parsed.", "Check the certificate the server presents.")

    # ---------- quantum exposure (10) ----------
    pq_cert = any(t["pq"] and t["status"] == "yes" for t in cert_types)
    exposure_points = (5 if pq_cert else 0) + (5 if pq_default and proto.get("TLSv1.2") == "no"
                                               else 2 if pq_default else 0)
    if pq_cert:
        strengths.append("A post-quantum (ML-DSA) certificate is offered.")
    else:
        find("no-pq-cert", "info", "Post-quantum", "No post-quantum certificate",
             "Authentication relies on classical signatures. This is expected today: public CAs and browsers "
             "don't yet support ML-DSA certificates. Signatures can only be attacked live, so this is less urgent "
             "than key exchange.", "Track CA and browser support for ML-DSA; keep certificate automation ready.")
    if pq_default and proto.get("TLSv1.2") == "yes":
        find("tls12-fallback", "low", "Post-quantum", "TLS 1.2 clients get classical key exchange only",
             "TLS 1.2 has no post-quantum key exchange, so older clients remain exposed to harvest-now-decrypt-later.",
             "Disable TLS 1.2 when your client base allows.")

    inventory, quantum_safe = _inventory(yes_groups, yes12, chain, cert_types, base)
    inconclusive = sum(1 for items in (groups, protocols, tls12, tls13, cert_types)
                       for i in items if i["status"] == "inconclusive")
    if inconclusive:
        find("inconclusive", "info", "Scan", f"{inconclusive} test(s) were inconclusive",
             "Some handshakes timed out or were dropped, so those results are unknown.", "Scan again later.")

    categories = [
        {"id": "pq", "label": "Post-quantum key exchange", "score": pq_points, "max": 30},
        {"id": "protocol", "label": "Protocol versions", "score": proto_points, "max": 20},
        {"id": "suites", "label": "Cipher suites", "score": suite_points, "max": 20},
        {"id": "certificate", "label": "Certificate", "score": cert_points, "max": 20},
        {"id": "exposure", "label": "Quantum exposure", "score": exposure_points, "max": 10},
    ]
    score = sum(c["score"] for c in categories)
    grade = grade_for(score)
    if any(f["severity"] == "critical" for f in findings) and grade in ("A", "B", "C"):
        grade = "D"  # an expired certificate or a breakable key caps the grade
    findings.sort(key=lambda f: SEVERITY_ORDER.index(f["severity"]))
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITY_ORDER}

    return {
        "score": score,
        "grade": grade,
        "pq_readiness": "ready" if pq_default and not pq_intolerant else "partial" if pq_supported else
                        "unknown" if pq_untestable else "not_ready",
        "risk_level": "critical" if counts["critical"] else "high" if counts["high"] else
                      "medium" if counts["medium"] else "low",
        "categories": categories,
        "summary": {
            "protocol": base.get("protocol"),
            "cipher": base.get("cipher"),
            "key_exchange": default_group,
            "pq_key_exchange": pq_state,
            "certificate": key_label(leaf) if leaf else None,
            "signature": leaf.get("signature_algorithm") if leaf else None,
            "issuer": leaf.get("issuer") if leaf else None,
            "valid_until": leaf.get("not_after") if leaf else None,
            "trusted": base.get("verify_code") == 0,
            "verify_message": base.get("verify_message"),
            "baseline_mode": scan.get("baseline_mode"),
        },
        "finding_counts": counts,
        "findings": findings,
        "strengths": strengths,
        "groups": groups,
        "protocols": protocols,
        "tls12": tls12,
        "tls13": tls13,
        "cert_types": cert_types,
        "chain": [_cert_summary(c) for c in chain],
        "inventory": inventory,
        "quantum_safe": quantum_safe,
        "inconclusive": inconclusive,
    }


def _family(key_type: str | None) -> str:
    return {"RSA": "RSA", "EC": "Elliptic curve", "Ed25519": "Elliptic curve (EdDSA)",
            "Ed448": "Elliptic curve (EdDSA)", "DSA": "Finite-field DSA"}.get(key_type or "", key_type or "unknown")


def _dh_bits(group: str) -> int:
    try:
        return int(group.split("-", 1)[1])
    except (IndexError, ValueError):
        return 4096


def _cert_summary(c: dict) -> dict:
    if c.get("unreadable"):
        return {"unreadable": True, "fingerprint_sha256": c.get("fingerprint_sha256")}
    keys = ("subject", "issuer", "organization", "key_type", "key_bits", "curve", "signature_algorithm",
            "signature_family", "signature_hash", "self_signed", "is_ca", "not_before", "not_after",
            "fingerprint_sha256", "alt_names")
    return {k: c.get(k) for k in keys} | {"key_label": key_label(c)}


def _inventory(yes_groups, yes12, chain, cert_types, base) -> tuple[list[dict], list[str]]:
    """Every quantum-vulnerable algorithm found, and what is already quantum-safe."""
    items: list[dict] = []
    safe: list[str] = []
    hybrid_on = any(g["pq"] for g in yes_groups)
    for g in yes_groups:
        if g["pq"]:
            safe.append(f"Key exchange: {g['label']}")
            continue
        family = "Finite-field DH" if g["id"].startswith("ffdhe") else "Elliptic curve (ECDH)"
        items.append({"component": "Key exchange", "algorithm": g["label"], "family": family,
                      "quantum_risk": "high", "threat": "Harvest now, decrypt later",
                      "note": "Used by clients that don't offer ML-KEM." if hybrid_on else "Protects every session today."})
    dhe = sorted({s["group"] for s in yes12 if s["kex"] == "DHE" and s["group"]})
    for d in dhe:
        items.append({"component": "Key exchange", "algorithm": f"DHE ({d})", "family": "Finite-field DH",
                      "quantum_risk": "high", "threat": "Harvest now, decrypt later", "note": "TLS 1.2 DHE suites."})
    if any(not s["forward_secret"] for s in yes12):
        items.append({"component": "Key exchange", "algorithm": "RSA key transport", "family": "RSA",
                      "quantum_risk": "high", "threat": "Harvest now, decrypt later",
                      "note": "Breaking the server's RSA key decrypts every recorded RSA-key-exchange session."})
    # Server certificates: the one a modern client gets, then any others found by the certificate tests.
    leaves = [_cert_summary(chain[0])] if chain and not chain[0].get("unreadable") else []
    leaves += [t["leaf"] for t in cert_types if t["leaf"]]
    seen = set()
    for leaf in leaves:
        if leaf["fingerprint_sha256"] in seen:
            continue
        seen.add(leaf["fingerprint_sha256"])
        if leaf.get("signature_family") in PQ_SIGNATURE_FAMILIES or str(leaf.get("key_type")).startswith(("ML-DSA", "SLH-DSA")):
            safe.append(f"Certificate: {leaf['key_label']}")
            continue
        items.append({"component": "Server certificate", "algorithm": leaf["key_label"],
                      "family": _family(leaf.get("key_type")),
                      "quantum_risk": "medium", "threat": "Future impersonation (live attack only)",
                      "note": f"Issued by {leaf.get('issuer')}."})
    for c in chain[1:]:
        if c.get("unreadable") or c.get("fingerprint_sha256") in seen:
            continue
        seen.add(c["fingerprint_sha256"])
        role = "Root CA" if c.get("self_signed") else "Intermediate CA"
        items.append({"component": f"{role} certificate", "algorithm": key_label(c), "family": _family(c.get("key_type")),
                      "quantum_risk": "medium", "threat": "Future impersonation (live attack only)",
                      "note": c.get("subject")})
    if base.get("peer_signature"):
        safe_sig = base["peer_signature"].startswith("mldsa")
        if not safe_sig:
            items.append({"component": "Handshake signature", "algorithm": base["peer_signature"],
                          "family": "RSA" if "rsa" in base["peer_signature"] else "Elliptic curve",
                          "quantum_risk": "medium", "threat": "Future impersonation (live attack only)",
                          "note": "Signs each handshake."})
    return items, safe

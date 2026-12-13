"""Runs the scan plan against one resolved target."""

from __future__ import annotations

import asyncio
import time
from datetime import datetime, timezone
from typing import Awaitable, Callable

from .certificates import describe_chain
from .openssl import Handshake, OpenSSL
from .plan import BASELINES, CERT_TYPES, PQ_GROUPS, build_plan
from .target import ResolvedTarget

HandshakeFn = Callable[..., Awaitable[Handshake]]

CONCURRENCY = 6
# Retrying dropped handshakes one at a time is skipped once a scan has run this long, so a server that stalls
# every connection can't hold a scan slot for minutes.
RETRY_DEADLINE_SECONDS = 75.0
_RETRY = {"timeout", "reset"}
_FATAL = {"refused", "unreachable"}
_PQ_CERT_TYPES = {cert_id for cert_id, _, _, pq in CERT_TYPES if pq}
FRIENDLY = {
    "refused": "the connection was refused (nothing is listening on that port)",
    "unreachable": "the host is unreachable",
    "timeout": "the server did not answer in time",
    "reset": "the server closed the connection",
    "rejected": "the server rejected every TLS handshake we offered",
    "untestable": "this computer’s OpenSSL can’t make the connection",
}


class ScanError(Exception):
    """The site couldn't be scanned at all. The message is shown to the user."""


def _result(h: Handshake) -> dict:
    return {**h.to_dict(), "certs": describe_chain(h.certs_pem) if h.certs_pem else None}


async def run_scan(target: ResolvedTarget, openssl: OpenSSL, *, timeout: float = 8.0,
                   handshake: HandshakeFn | None = None, retry_deadline: float = RETRY_DEADLINE_SECONDS) -> dict:
    """Returns the raw results of every handshake; assessment.assess turns them into findings."""
    shake = handshake or openssl.handshake
    started = datetime.now(timezone.utc)
    t0 = time.monotonic()

    baseline: Handshake | None = None
    baseline_mode = None
    failures: list[dict] = []
    for mode, options in BASELINES:
        if mode == "browser" and not openssl.supports_pq:
            continue
        result = await shake(target, options, timeout=timeout, with_certs=True)
        if not result.ok and result.error in _RETRY:  # a dropped connection may be a one-off
            result = await shake(target, options, timeout=timeout, with_certs=True)
        if result.ok:
            baseline, baseline_mode = result, mode
            break
        failures.append({"mode": mode, "error": result.error, "detail": result.detail})
        if result.error in _FATAL:
            break
    if baseline is None:
        last = failures[-1]
        why = FRIENDLY.get(last["error"] or "", f"the TLS handshake failed ({last['error']})")
        raise ScanError(f"Couldn’t make a secure (TLS) connection to {target.host}:{target.port}: {why}.")

    probes = build_plan()
    results: dict[str, dict[str, dict]] = {"group": {}, "protocol": {}, "tls12": {}, "tls13": {}, "cert": {}}
    semaphore = asyncio.Semaphore(CONCURRENCY)

    async def run(probe) -> None:
        if not openssl.supports_pq and ((probe.kind == "group" and probe.id in PQ_GROUPS)
                                        or (probe.kind == "cert" and probe.id in _PQ_CERT_TYPES)):
            results[probe.kind][probe.id] = {"ok": False, "error": "untestable", "untestable": True,
                                             "detail": f"OpenSSL {openssl.version_text} lacks post-quantum algorithms"}
            return
        async with semaphore:
            h = await shake(target, probe.options, timeout=timeout, with_certs=probe.with_certs)
        results[probe.kind][probe.id] = _result(h)

    await asyncio.gather(*(run(p) for p in probes))

    # Busy servers drop some parallel handshakes: retry those one at a time. A server that closes the
    # connection again instead of completing the handshake is refusing what was offered (older servers do this
    # instead of sending a TLS alert); a repeated timeout stays inconclusive.
    for probe in probes:
        first = results[probe.kind].get(probe.id, {})
        if first.get("error") not in _RETRY:
            continue
        if time.monotonic() - t0 > retry_deadline:
            break  # what's left stays inconclusive
        h = await shake(target, probe.options, timeout=timeout, with_certs=probe.with_certs)
        if not h.ok and h.error == "reset" and first.get("error") == "reset":
            h.error, h.detail = "rejected", "the server closed the connection instead of completing the handshake"
        results[probe.kind][probe.id] = _result(h)
    return {
        "target": {"host": target.host, "port": target.port, "address": target.address, "addresses": target.addresses},
        "started_at": started.isoformat(),
        "duration_ms": int((time.monotonic() - t0) * 1000),
        "handshakes": len(probes) + 1 + len(failures),
        "openssl_version": openssl.version_text,
        "baseline_mode": baseline_mode,
        "baseline_failures": failures,
        "baseline": _result(baseline),
        "results": results,
    }

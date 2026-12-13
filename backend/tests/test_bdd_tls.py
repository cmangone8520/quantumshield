import asyncio
import subprocess
from collections import Counter
from dataclasses import replace
from datetime import datetime, timedelta, timezone

from pytest_bdd import given, parsers, scenarios, then, when

from quantumshield.assessment import assess
from quantumshield.openssl import Handshake, OpenSSL
from quantumshield.plan import BASELINES, PQ_GROUPS, build_plan
from quantumshield.reports import to_markdown
from quantumshield.scanner import run_scan
from quantumshield.target import ResolvedTarget, Target, resolve_target
from tests.conftest import Servers

scenarios("features/tls.feature")

TARGET = ResolvedTarget("site.example", 443, "93.184.215.14", ["93.184.215.14"])
CLASSICAL = Handshake(ok=True, protocol="TLSv1.3", cipher="TLS_AES_128_GCM_SHA256", group="X25519", verify_code=0)


@given("an OpenSSL client without ML-KEM and a classical TLS server", target_fixture="scan")
def older_client(servers, openssl, monkeypatch):
    monkeypatch.setattr(openssl, "version", (3, 0, 2))
    return lambda: run_scan(servers.target("classical"), openssl, timeout=4)


@given("a server that selects classical key exchange by default but accepts hybrid probes", target_fixture="scan")
def accepts_hybrid(openssl, monkeypatch):
    monkeypatch.setattr(openssl, "version", (3, 5, 0))

    async def handshake(target, options, **kwargs):
        if options == BASELINES[0][1]:
            return CLASSICAL
        if options == ["-groups", "X25519MLKEM768", "-tls1_3"]:
            return replace(CLASSICAL, group="X25519MLKEM768")
        return Handshake(ok=False, error="rejected")

    return lambda: run_scan(TARGET, openssl, handshake=handshake)


@given("a server with a successful baseline and probes that time out twice", target_fixture="scan")
def times_out(openssl, monkeypatch, context):
    monkeypatch.setattr(openssl, "version", (3, 5, 0))
    probes = Counter()
    context["attempts"] = probes

    async def handshake(target, options, **kwargs):
        if options == BASELINES[0][1]:
            return CLASSICAL
        probes[tuple(options)] += 1
        return Handshake(ok=False, error="timeout")

    return lambda: run_scan(TARGET, openssl, handshake=handshake)


@given("a validated DNS result and an OpenSSL subprocess spy", target_fixture="scan")
def subprocess_spy(openssl, monkeypatch, context):
    context["commands"] = commands = []

    class Process:
        returncode = 0

        def __init__(self):
            self.stdout = asyncio.StreamReader()
            self.stdout.feed_data(b"New, TLSv1.3, Cipher is TLS_AES_128_GCM_SHA256\n"
                                  b"Verify return code: 0 (ok)\n---\n")
            self.stdout.feed_eof()

        async def wait(self):
            return 0

    async def run_command(*args, **kwargs):
        commands.append(args)
        return Process()

    async def resolve(host, port):
        return TARGET.addresses

    async def scan():
        target = await resolve_target(Target(TARGET.host, TARGET.port), resolver=resolve)
        return await run_scan(target, openssl)

    monkeypatch.setattr(asyncio, "create_subprocess_exec", run_command)
    return scan


@given("a local server with a generated CA chain and a DNS name on its certificate", target_fixture="chain_server")
def trusted_chain(tmp_path, openssl):
    def command(*args):
        subprocess.run([openssl.path, *args], cwd=tmp_path, check=True, capture_output=True)

    command("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "root.key", "-out", "root.pem",
            "-subj", "/CN=Fixture Root", "-days", "2", "-addext", "basicConstraints=critical,CA:TRUE")
    for name, issuer, extensions in [
        ("intermediate", "root", "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n"),
        ("localhost", "intermediate", "basicConstraints=CA:FALSE\nsubjectAltName=DNS:localhost\n"),
    ]:
        command("req", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{name}.key", "-out", f"{name}.csr",
                "-subj", f"/CN={name}")
        (tmp_path / f"{name}.ext").write_text(extensions)
        command("x509", "-req", "-in", f"{name}.csr", "-CA", f"{issuer}.pem", "-CAkey", f"{issuer}.key",
                "-CAcreateserial", "-days", "2", "-extfile", f"{name}.ext", "-out", f"{name}.pem")
    server = Servers(tmp_path)
    try:
        server.start("chain", ["-cert", str(tmp_path / "localhost.pem"), "-key", str(tmp_path / "localhost.key"),
                               "-cert_chain", str(tmp_path / "intermediate.pem")])
        yield server.target("chain"), OpenSSL(openssl.path, str(tmp_path / "root.pem"))
    finally:
        server.stop()


@given(parsers.parse("a certificate expiring {days:d} days from a fixed time"), target_fixture="expiry_scan")
def certificate_expiring(days):
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    leaf = {"key_type": "EC", "not_after": (now + timedelta(days=days)).isoformat()}
    return {"baseline": {"certs": [leaf], "verify_code": 0}, "results": {
        kind: {} for kind in ("group", "protocol", "tls12", "tls13", "cert")
    }}, now


@when("that server is scanned", target_fixture="raw")
def scan_server(scan):
    return asyncio.run(scan())


@when("the server is scanned using matching and nonmatching names", target_fixture="trust")
def scan_trust(chain_server):
    target, client = chain_server
    return [assess(asyncio.run(run_scan(replace(target, host=host), client, timeout=4)))
            for host in ("localhost", "different.example")]


@when("its scan evidence is assessed", target_fixture="assessment")
def assess_expiry(expiry_scan):
    evidence, now = expiry_scan
    return assess(evidence, now=now)


@then("post-quantum readiness is unknown, not unsupported or intolerant")
def unknown_readiness(raw):
    result = assess(raw)
    assert result["pq_readiness"] == "unknown"
    assert {g["status"] for g in result["groups"] if g["id"] in PQ_GROUPS} == {"untestable"}
    findings = {f["id"] for f in result["findings"]}
    assert "pq-untestable" in findings
    assert not {"pq-none", "pq-intolerant"} & findings
    assert raw["results"]["cert"]["mldsa"]["untestable"]


@then("its readiness is partial with a not-preferred finding")
def partial_readiness(raw):
    result = assess(raw)
    assert result["pq_readiness"] == "partial"
    assert result["summary"]["pq_key_exchange"] == "supported"
    assert "pq-not-default" in {f["id"] for f in result["findings"]}


@then("the report counts those probes as inconclusive")
def timeout_report(raw, context):
    result = assess(raw)
    assert set(context["attempts"].values()) == {2}
    assert result["inconclusive"] == len(build_plan())
    assert {g["status"] for g in result["groups"]} == {"inconclusive"}
    report = to_markdown({"target": raw["target"], "assessment": result,
                          "created_at": raw["started_at"], "openssl_version": raw["openssl_version"],
                          "duration_ms": raw["duration_ms"], "handshakes": raw["handshakes"]})
    assert f"{len(build_plan())} test\\(s\\) were inconclusive" in report


@then("every subprocess uses the approved numeric destination and the original TLS name")
def validated_endpoint(raw, context):
    assert len(context["commands"]) > 1
    for args in context["commands"]:
        assert args[args.index("-connect") + 1] == f"{TARGET.address}:{TARGET.port}"
        assert args[args.index("-servername") + 1] == TARGET.host
        assert args[args.index("-verify_hostname") + 1] == TARGET.host
    assert raw["target"]["address"] == TARGET.address


@then("only the matching name is trusted")
def check_trust(trust):
    matching, nonmatching = trust
    assert matching["summary"]["trusted"]
    assert len(matching["chain"]) == 2
    assert not nonmatching["summary"]["trusted"]
    assert "hostname mismatch" in nonmatching["summary"]["verify_message"].lower()


@then(parsers.parse("its expiry finding is {finding} and its certificate score is {score:d}"))
def check_expiry(assessment, finding, score):
    findings = {f["id"] for f in assessment["findings"]}
    assert findings & {"expired", "expiring"} == ({finding} if finding != "none" else set())
    assert next(c["score"] for c in assessment["categories"] if c["id"] == "certificate") == score

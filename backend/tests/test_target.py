import asyncio

import pytest

from quantumshield.target import Target, TargetError, is_public_address, parse_target, resolve_target


@pytest.mark.parametrize("address", ["8.8.8.8", "1.1.1.1", "2606:4700::6810:84e5", "::ffff:8.8.8.8",
                                     "::ffff:0:808:808", "64:ff9b::808:808"])
def test_public(address):
    assert is_public_address(address)


@pytest.mark.parametrize("address", [
    "10.0.0.1", "172.16.5.5", "192.168.1.1", "127.0.0.1", "169.254.169.254", "100.64.1.1", "0.0.0.0", "224.0.0.1",
    "255.255.255.255", "198.18.0.1", "::1", "::", "fe80::1", "fd12:3456::1", "ff02::1", "2001:db8::1", "2002:7f00:1::",
    "2001:0:4136:e378::1",                    # Teredo
    "::ffff:10.0.0.1", "::ffff:7f00:1",       # IPv4-mapped
    "::7f00:1", "::127.0.0.1",                # IPv4-compatible
    "::ffff:0:7f00:1", "::ffff:0:a00:1",      # IPv4-translated
    "64:ff9b::a00:1", "64:ff9b:1::7f00:1",    # NAT64
    "fe80::1%en0", "not-an-ip", "",
])
def test_not_public(address):
    assert not is_public_address(address)


def test_input_forms():
    assert parse_target("Example.COM") == Target("example.com", 443)
    assert parse_target(" https://example.com/some/path?q=1 ") == Target("example.com", 443)
    assert parse_target("example.com:8443") == Target("example.com", 8443)
    assert parse_target("http://example.com:8080/") == Target("example.com", 443), "http is scanned on the HTTPS port"
    assert parse_target("[2606:4700::1]:9443") == Target("2606:4700::1", 9443)
    assert parse_target("example.com.") == Target("example.com", 443)
    assert parse_target("bücher.de") == Target("xn--bcher-kva.de", 443)


@pytest.mark.parametrize("value", ["", None, "ftp://example.com", "localhost", "intranet", "user:pass@example.com",
                                   "exa mple.com", "x" * 301, "127.1", "0x7f.1", "2130706433", "-x.example.com",
                                   "example.com:0", "example.com:99999", "a\nb.com"])
def test_refused_input(value):
    with pytest.raises(TargetError):
        parse_target(value)


def fake(*addresses):
    async def resolver(host, port):
        return list(addresses)
    return resolver


def test_names_resolving_to_any_private_address_are_refused():
    with pytest.raises(TargetError, match="private or reserved"):
        asyncio.run(resolve_target(Target("rebind.example"), fake("93.184.215.14", "10.0.0.5")))
    with pytest.raises(TargetError, match="private or reserved"):
        asyncio.run(resolve_target(Target("169.254.169.254")))


def test_lookup_failure_and_ipv4_preference():
    async def broken(host, port):
        raise OSError("not found")
    with pytest.raises(TargetError, match="Couldn’t find"):
        asyncio.run(resolve_target(Target("nope.example"), broken))
    ok = asyncio.run(resolve_target(Target("site.example"), fake("2606:4700::1", "93.184.215.14")))
    assert ok.address == "93.184.215.14"
    assert ok.addresses == ["2606:4700::1", "93.184.215.14"]

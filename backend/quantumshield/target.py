"""Turns what the user typed into a host and port, and makes sure it resolves only to public addresses."""

from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
from dataclasses import dataclass, field
from typing import Awaitable, Callable
from urllib.parse import urlsplit


class TargetError(ValueError):
    """The address can't or mustn't be scanned. The message is shown to the user."""


@dataclass(frozen=True)
class Target:
    host: str
    port: int = 443


@dataclass(frozen=True)
class ResolvedTarget:
    host: str
    port: int
    address: str  # the checked IP every handshake connects to
    addresses: list[str] = field(default_factory=list)

    @property
    def is_ip(self) -> bool:
        return _is_ip(self.host)


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


# Ranges that are not on the public internet, or that can carry an address that isn't.
_BLOCKED_V4 = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
    "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15",
    "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
)]
_BLOCKED_V6 = [ipaddress.ip_network(n) for n in (
    "::/96",            # unspecified, loopback and IPv4-compatible
    "64:ff9b:1::/48",   # local-use NAT64
    "100::/64",         # discard
    "2001::/32",        # Teredo
    "2001:db8::/32",    # documentation
    "2002::/16",        # 6to4
    "fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8",
)]
_TRANSLATED = ipaddress.ip_network("::ffff:0:0:0/96")  # IPv4-translated (SIIT)
_NAT64 = ipaddress.ip_network("64:ff9b::/96")


def is_public_address(address: str) -> bool:
    """True only for unicast addresses on the public internet. IPv4 inside IPv6 is judged by its IPv4 part."""
    try:
        ip = ipaddress.ip_address(address)  # scoped addresses (fe80::1%en0) don't parse, so they're refused
    except ValueError:
        return False
    if ip.version == 6:
        if ip.ipv4_mapped:
            return is_public_address(str(ip.ipv4_mapped))
        if ip in _TRANSLATED or ip in _NAT64:
            return is_public_address(str(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)))
        if any(ip in net for net in _BLOCKED_V6):
            return False
    elif any(ip in net for net in _BLOCKED_V4):
        return False
    return ip.is_global and not ip.is_multicast


_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")


def parse_target(value: object) -> Target:
    """'example.com', 'https://example.com/path', 'example.com:8443', '[2606:4700::1]' -> Target."""
    raw = str(value if value is not None else "").strip()
    if not raw:
        raise TargetError("Enter a website address, for example example.com")
    if len(raw) > 300:
        raise TargetError("That address is too long")
    if any(ch.isspace() or ord(ch) < 32 for ch in raw):
        raise TargetError("That doesn’t look like a website address")
    text = raw if re.match(r"^[a-z][a-z0-9+.-]*://", raw, re.I) else f"https://{raw}"
    try:
        parts = urlsplit(text)
        port = parts.port
        host = parts.hostname or ""
    except ValueError:
        raise TargetError("That doesn’t look like a website address") from None
    if parts.scheme.lower() not in ("http", "https"):
        raise TargetError("Only website (https) addresses can be scanned")
    if parts.username or parts.password:
        raise TargetError("Leave out any user name or password")
    host = host.rstrip(".").lower()
    if not host:
        raise TargetError("That doesn’t look like a website address")

    if not _is_ip(host):
        try:
            host = host.encode("idna").decode("ascii")  # international domain names
        except UnicodeError:
            raise TargetError("That domain name isn’t valid") from None
        labels = host.split(".")
        if len(labels) < 2 or len(host) > 253 or not all(_LABEL.match(label) for label in labels):
            raise TargetError("Enter a full public domain name, for example www.example.com")
        if re.fullmatch(r"\d+|0x[0-9a-f]*", labels[-1]):
            # Numeric forms such as 127.1 or 0x7f.1 are IP addresses in disguise.
            raise TargetError("Write IP addresses in full, for example 93.184.215.14")
    # http:// addresses are scanned on the HTTPS port.
    if parts.scheme.lower() == "http" or port is None:
        port = 443
    if not 1 <= port <= 65535:
        raise TargetError("The port must be between 1 and 65535")
    return Target(host=host, port=port)


Resolver = Callable[[str, int], Awaitable[list[str]]]


async def system_resolver(host: str, port: int) -> list[str]:
    infos = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
    seen: list[str] = []
    for _family, _type, _proto, _canon, sockaddr in infos:
        if sockaddr[0] not in seen:
            seen.append(sockaddr[0])
    return seen


async def resolve_target(target: Target, resolver: Resolver = system_resolver) -> ResolvedTarget:
    """Resolves the host and refuses non-public addresses.

    Every handshake then connects to the address checked here, so a changing DNS answer can't redirect the
    scan to an internal machine (DNS rebinding)."""
    if _is_ip(target.host):
        addresses = [str(ipaddress.ip_address(target.host))]
    else:
        try:
            addresses = await resolver(target.host, target.port)
        except (OSError, UnicodeError):
            raise TargetError(f"Couldn’t find {target.host}. Check the spelling.") from None
    if not addresses:
        raise TargetError(f"Couldn’t find {target.host}. Check the spelling.")
    for address in addresses:
        if not is_public_address(address):
            what = f"{target.host} is" if _is_ip(target.host) else f"{target.host} resolves to {address}, which is"
            raise TargetError(f"{what} a private or reserved address. Only public websites can be scanned.")
    chosen = next((a for a in addresses if ":" not in a), addresses[0])  # IPv4 works on more networks
    return ResolvedTarget(host=target.host, port=target.port, address=chosen, addresses=addresses[:8])

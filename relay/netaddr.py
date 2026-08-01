"""Address classification shared by every component that gates plaintext.

There is exactly one definition of "loopback" in this tree, and it lives here.
Relay already has two bugs caused by the same rule being implemented twice with
drifting semantics — the reconnect budget in the two clients, and
composing-while-offline — so the server, both clients, the benchmark tool, and
the observability listener all import from this module rather than each writing
their own check.

Three details matter more than they look:

* **Wildcards are detected structurally**, via ``is_unspecified``, not by
  comparing against a list of strings. ``0.0.0.0``, ``::``, ``::0`` and the
  fully expanded ``0:0:0:0:0:0:0:0`` are all the same address, and a string
  list silently misses most of them.
* **Every resolved address must be loopback, not merely one of them.** A
  dual-stack host returns both ``127.0.0.1`` and ``::1`` for ``localhost``, but
  a name that resolves to a loopback *and* a routable address must be refused —
  otherwise a hostname is a way to smuggle a remote bind past the check.
* **IPv4-mapped IPv6 is unmapped explicitly.** Whether ``::ffff:127.0.0.1``
  reports ``is_loopback`` has varied across CPython versions, and CI runs a
  3.10/3.12/3.13 matrix; relying on it would let the difference be discovered
  in CI rather than here.

Every function fails closed: anything unparseable, unresolvable, or empty is
treated as remote.
"""
from __future__ import annotations

import socket
from ipaddress import IPv4Address, IPv6Address, ip_address


def parse_address(value: object) -> IPv4Address | IPv6Address | None:
    """Parse a literal address, unmapping IPv4-in-IPv6. None if not literal."""
    if isinstance(value, (IPv4Address, IPv6Address)):
        address = value
    else:
        text = str(value or "").strip()
        if text.startswith("[") and text.endswith("]"):
            text = text[1:-1]
        # A scoped literal such as fe80::1%eth0 is not loopback anyway, but
        # strip the zone so it parses rather than raising.
        text = text.split("%", 1)[0]
        try:
            address = ip_address(text)
        except ValueError:
            return None
    mapped = getattr(address, "ipv4_mapped", None)
    return mapped if mapped is not None else address


def is_wildcard_address(value: object) -> bool:
    """True for 0.0.0.0, ::, ::0 and friends — remote-reachable, not loopback."""
    address = parse_address(value)
    return address is not None and address.is_unspecified


def is_loopback_address(value: object) -> bool:
    """True only for a literal loopback address that is not a wildcard."""
    address = parse_address(value)
    if address is None or address.is_unspecified:
        return False
    return address.is_loopback


def resolve_addresses(host: str, port: int = 0) -> list[str]:
    """Every address ``host`` resolves to. Empty if it cannot be resolved."""
    try:
        infos = socket.getaddrinfo(host, port or None, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError, ValueError):
        return []
    return sorted({info[4][0] for info in infos})


def is_loopback_host(host: str, port: int = 0) -> bool:
    """True only when *every* address this host resolves to is loopback.

    An empty host means "bind everything", which is the most remote-reachable
    value there is, so it is refused rather than treated as unset.
    """
    text = str(host or "").strip()
    if not text:
        return False
    literal = parse_address(text)
    if literal is not None:
        return is_loopback_address(literal)
    resolved = resolve_addresses(text, port)
    if not resolved:
        return False
    return all(is_loopback_address(address) for address in resolved)


def address_family(host: str, port: int = 0,
                   default: int = socket.AF_INET) -> int:
    """The socket family a listener must use to bind ``host``.

    Both transports previously hardcoded AF_INET, so ``::1`` passed the
    loopback gate and then failed to bind — the tree classified an address as
    loopback in one place and refused it in another. Taking the family from the
    resolution we already perform removes the disagreement. IPv4 is preferred
    when a host offers both, which preserves the previous behaviour for every
    dual-stack name.
    """
    try:
        infos = socket.getaddrinfo(host, port or None, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError, ValueError):
        return default
    families = [info[0] for info in infos]
    if socket.AF_INET in families:
        return socket.AF_INET
    return families[0] if families else default


def bound_address(sock: socket.socket) -> str:
    """The address a socket is actually bound to, after ``bind()``."""
    return sock.getsockname()[0]


def describe_binding(host: str, port: int = 0) -> str:
    """A short, secret-free description for startup warnings and events."""
    resolved = resolve_addresses(host, port)
    return f"{host} -> {', '.join(resolved) if resolved else 'unresolved'}"

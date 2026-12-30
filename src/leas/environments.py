"""Operator-declared test environments for dynamic verification methods."""

from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlsplit

from .models import Environment, LeasError

MAX_ADDRESSES = 16


def require_build(environment: Environment, version: str) -> None:
    if environment.application_version != version:
        raise LeasError(
            "The test environment is not bound to this build. Rebuild and re-register "
            "with 'leas env add' and --build-root before testing."
        )


def parse_base_url(url: str) -> tuple[str, str]:
    """Return the normalized origin and host of an environment URL."""
    invalid = (
        "The environment URL must be http(s)://host[:port] without credentials, path, "
        "query or fragment."
    )
    if not isinstance(url, str) or len(url) > 300 or any(c.isspace() or ord(c) < 32 for c in url):
        raise LeasError(invalid)
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        raise LeasError(invalid) from None
    host = parts.hostname
    if (
        parts.scheme not in ("http", "https") or not host
        or parts.username is not None or parts.password is not None
        or parts.query or parts.fragment or parts.path not in ("", "/") or "\\" in url
    ):
        raise LeasError(invalid)
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
        labels = host.split(".")
        if len(host) > 253 or not all(
            label and len(label) <= 63 and label.replace("-", "").isalnum() and label.isascii()
            and not label.startswith("-") and not label.endswith("-")
            for label in labels
        ):
            raise LeasError(invalid)
    shown = f"[{address}]" if isinstance(address, ipaddress.IPv6Address) else host.lower()
    origin = f"{parts.scheme}://{shown}" + ("" if port is None else f":{port}")
    return origin, host.lower()


def is_isolated_host(host: str) -> bool:
    """Accept only names that cannot be rebound to a public or metadata address."""
    if host.lower() == "localhost":
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    # ::1 lies inside the reserved ::/8 block, so loopback is decided first.
    if address.is_loopback:
        return True
    # Link-local covers cloud instance metadata endpoints such as 169.254.169.254.
    if address.is_link_local or address.is_multicast or address.is_unspecified or address.is_reserved:
        return False
    return address.is_private


def resolve(host: str) -> tuple[str, ...]:
    try:
        return (str(ipaddress.ip_address(host)),)
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        raise LeasError("The environment host name could not be resolved.") from None
    addresses = sorted({str(info[4][0]) for info in infos})
    if not addresses:
        raise LeasError("The environment host name could not be resolved.")
    return tuple(addresses[:MAX_ADDRESSES])

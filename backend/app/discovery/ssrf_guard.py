import ipaddress
import re
import socket
from urllib.parse import urlparse

DOMAIN_REGEX = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$"
)

BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
    "metadata.google.internal",
    "169.254.169.254",
}


class SSRFBlockedError(ValueError):
    """Raised when a target hostname, IP, or URL violates scope/SSRF policy."""


def is_public_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        return False
    return True


def normalize_domain(raw_input: str) -> str:
    value = raw_input.strip().lower()
    if "://" in value:
        parsed = urlparse(value)
        host = parsed.hostname or ""
    else:
        host = value.split("/")[0].split(":")[0]
    host = host.strip(".")
    if not host or host in BLOCKED_HOSTNAMES:
        raise SSRFBlockedError(f"Hostname '{host or raw_input}' is not permitted.")
    # Reject raw IP addresses for website registration
    try:
        ipaddress.ip_address(host)
        raise SSRFBlockedError("Raw IP addresses are not allowed for website registration; use a public domain name.")
    except ValueError:
        pass
    if not DOMAIN_REGEX.match(host):
        raise SSRFBlockedError(f"Invalid public domain name: '{host}'.")
    return host


def resolve_and_validate_host(hostname: str) -> list[str]:
    host = hostname.strip().lower().strip(".")
    if not host or host in BLOCKED_HOSTNAMES:
        raise SSRFBlockedError(f"Blocked hostname: {hostname}")

    # Check if hostname itself is an IP
    try:
        ipaddress.ip_address(host)
        if not is_public_ip(host):
            raise SSRFBlockedError(f"Target IP {host} is private, loopback, link-local, or reserved.")
        return [host]
    except ValueError:
        pass

    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise SSRFBlockedError(f"DNS resolution failed for {host}: {exc}")

    ips: list[str] = []
    for info in infos:
        ip_addr = info[4][0]
        if not is_public_ip(ip_addr):
            raise SSRFBlockedError(
                f"DNS resolution for {host} returned non-public IP {ip_addr}; blocked by SSRF/DNS-rebinding protection."
            )
        if ip_addr not in ips:
            ips.append(ip_addr)

    if not ips:
        raise SSRFBlockedError(f"No public IP addresses resolved for {host}.")
    return ips


def validate_http_url(url: str) -> str:
    parsed = urlparse(url.strip())
    if parsed.scheme not in {"http", "https"}:
        raise SSRFBlockedError(f"Unsupported URL scheme: {parsed.scheme}")
    if not parsed.hostname:
        raise SSRFBlockedError("URL must contain a valid hostname.")
    if parsed.port and parsed.port not in {80, 443}:
        raise SSRFBlockedError("Arbitrary port scanning is disabled; only standard ports 80 and 443 are allowed.")
    resolve_and_validate_host(parsed.hostname)
    return url

# Repository safety notice

This repository does not provide or endorse tools for denial-of-service (DoS) or distributed denial-of-service (DDoS) attacks, targeting IP addresses, or disrupting systems.

Do not use this repository or any related code to send traffic to systems you do not own or have explicit written authorization to test. Unauthorized disruption can harm people and organizations and may violate laws and service-provider policies.

Any future material in this repository must be limited to defensive security, incident response, and controlled testing in an isolated environment with explicit authorization, strict resource limits, and a clear stop condition. Remove any code or instructions that enable attacks against third-party systems.

If you are responding to abuse or an attack, contact the affected service provider or hosting provider and follow their incident-response guidance. Do not retaliate.
import ipaddress
import socket
from urllib.parse import urlsplit

ALLOWED_LOCAL_HOSTS = {"127.0.0.1", "localhost"}
ALLOWED_DOCKER_SERVICES = {"test-app"}  # exact allowlist

def validate_target(raw_url: str) -> str:
    parts = urlsplit(raw_url)

    if parts.scheme != "http":
        raise ValueError("Only HTTP targets are allowed")

    host = parts.hostname
    if host not in ALLOWED_LOCAL_HOSTS and host not in ALLOWED_DOCKER_SERVICES:
        raise ValueError("Target host is not allowlisted")

    # Docker service names resolve to private container addresses.
    if host in ALLOWED_DOCKER_SERVICES:
        try:
            addresses = socket.getaddrinfo(host, parts.port or 80)
        except socket.gaierror as exc:
            raise ValueError("Docker service is not resolvable") from exc

        for address in addresses:
            ip = ipaddress.ip_address(address[4][0])
            if not ip.is_private or ip.is_loopback:
                raise ValueError("Docker target is not on a private network")

    if parts.username or parts.password:
        raise ValueError("User information is not allowed")

    return raw_url
    import ipaddress
import socket
from urllib.parse import urlsplit

ALLOWED_HOSTS = {"127.0.0.1", "localhost"}

def validate_local_target(url: str) -> str:
    parsed = urlsplit(url)

    if parsed.scheme != "http":
        raise ValueError("Only http:// local targets are allowed")
    if parsed.username or parsed.password:
        raise ValueError("Credentials in the URL are not allowed")

    host = parsed.hostname
    if host not in ALLOWED_HOSTS:
        raise ValueError("Only 127.0.0.1 or localhost is allowed")

    # Fail closed if localhost resolves to anything other than loopback.
    if host == "localhost":
        try:
            addresses = socket.getaddrinfo("localhost", parsed.port or 80)
        except socket.gaierror as exc:
            raise ValueError("localhost could not be resolved") from exc

        if not addresses or any(
            not ipaddress.ip_address(result[4][0]).is_loopback
            for result in addresses
        ):
            raise ValueError("localhost did not resolve exclusively to loopback")

    return url

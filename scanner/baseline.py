"""Defensive web-security baseline checks.

The scanner performs no SQL injection, XSS, traversal, fuzzing, brute force, or
content-discovery payloads. It inspects HTTP response metadata only.
"""

from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass
from urllib.parse import urljoin, urlsplit

import requests

_MAX_REDIRECTS = 3
_TIMEOUT_SECONDS = 8


@dataclass(frozen=True)
class BaselineResult:
    requested_url: str
    final_url: str
    status_code: int
    redirect_count: int
    missing_security_headers: tuple[str, ...]
    cookie_warnings: tuple[str, ...]
    server_header_present: bool

    def as_dict(self) -> dict[str, object]:
        return {
            "requested_url": self.requested_url,
            "final_url": self.final_url,
            "status_code": self.status_code,
            "redirect_count": self.redirect_count,
            "missing_security_headers": list(self.missing_security_headers),
            "cookie_warnings": list(self.cookie_warnings),
            "server_header_present": self.server_header_present,
            "scope": "HTTP response metadata only; no active vulnerability payloads were sent.",
        }


def _validate_host(hostname: str) -> None:
    lowered = hostname.rstrip(".").lower()
    if lowered in {"localhost", "localhost.localdomain"} or lowered.endswith(".localhost"):
        raise ValueError("localhost targets are blocked by the web UI scanner")

    try:
        address = ipaddress.ip_address(lowered)
    except ValueError:
        return

    if not address.is_global:
        raise ValueError("non-public literal IP targets are blocked by the web UI scanner")


def validate_url(url: str) -> str:
    candidate = url.strip()
    if len(candidate) > 2048:
        raise ValueError("URL is too long")

    parsed = urlsplit(candidate)
    if parsed.scheme not in {"http", "https"}:
        raise ValueError("URL scheme must be http or https")
    if not parsed.hostname:
        raise ValueError("URL must include a hostname")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("credentials in URLs are not allowed")
    if parsed.fragment:
        candidate = candidate.split("#", 1)[0]

    _validate_host(parsed.hostname)
    return candidate


def _assert_public_resolution(url: str) -> None:
    """Reject targets whose current DNS resolution includes non-public addresses.

    This check is repeated immediately before every outbound request, including
    redirects. It reduces accidental/internal SSRF exposure. It is not a general
    substitute for network-layer egress controls in hostile DNS environments.
    """
    parsed = urlsplit(url)
    hostname = parsed.hostname
    if not hostname:
        raise ValueError("URL must include a hostname")

    try:
        literal = ipaddress.ip_address(hostname.rstrip("."))
    except ValueError:
        literal = None

    if literal is not None:
        if not literal.is_global:
            raise ValueError("non-public literal IP targets are blocked by the web UI scanner")
        return

    port = parsed.port
    if port is None:
        port = 443 if parsed.scheme == "https" else 80

    try:
        resolved = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError("target hostname could not be resolved") from exc

    if not resolved:
        raise ValueError("target hostname did not resolve to an address")

    seen: set[str] = set()
    for _family, _socktype, _proto, _canonname, sockaddr in resolved:
        raw_address = str(sockaddr[0]).split("%", 1)[0]
        if raw_address in seen:
            continue
        seen.add(raw_address)
        try:
            address = ipaddress.ip_address(raw_address)
        except ValueError as exc:
            raise ValueError("target hostname resolved to an invalid address") from exc
        if not address.is_global:
            raise ValueError("target hostname resolves to a non-public address")


def _same_origin_redirect(current_url: str, location: str) -> str:
    redirected = validate_url(urljoin(current_url, location))
    current = urlsplit(current_url)
    target = urlsplit(redirected)

    if current.hostname != target.hostname:
        raise ValueError("cross-host redirects are not followed")
    if current.port != target.port:
        raise ValueError("cross-port redirects are not followed")
    if current.scheme == "https" and target.scheme != "https":
        raise ValueError("HTTPS downgrade redirects are not followed")
    return redirected


def analyze_headers(url: str, status_code: int, headers: requests.structures.CaseInsensitiveDict[str]) -> tuple[tuple[str, ...], tuple[str, ...], bool]:
    required = [
        "Content-Security-Policy",
        "X-Content-Type-Options",
        "Referrer-Policy",
        "Permissions-Policy",
    ]
    if urlsplit(url).scheme == "https":
        required.append("Strict-Transport-Security")

    missing = tuple(name for name in required if not headers.get(name))
    cookie_warnings: list[str] = []
    raw_cookie = headers.get("Set-Cookie", "")
    if raw_cookie:
        lowered = raw_cookie.lower()
        if urlsplit(url).scheme == "https" and "secure" not in lowered:
            cookie_warnings.append("Set-Cookie is present without the Secure attribute")
        if "httponly" not in lowered:
            cookie_warnings.append("Set-Cookie is present without the HttpOnly attribute")
        if "samesite" not in lowered:
            cookie_warnings.append("Set-Cookie is present without a SameSite attribute")

    return missing, tuple(cookie_warnings), bool(headers.get("Server"))


def scan(url: str, *, session: requests.Session | None = None) -> BaselineResult:
    requested_url = validate_url(url)
    current_url = requested_url
    client = session or requests.Session()
    client.trust_env = False
    redirect_count = 0

    while True:
        _assert_public_resolution(current_url)
        response = client.get(
            current_url,
            allow_redirects=False,
            stream=True,
            timeout=_TIMEOUT_SECONDS,
            headers={"User-Agent": "WebVul-Scanner/2026-defensive-baseline"},
        )
        try:
            if response.is_redirect or response.is_permanent_redirect:
                if redirect_count >= _MAX_REDIRECTS:
                    raise ValueError("redirect limit exceeded")
                location = response.headers.get("Location")
                if not location:
                    raise ValueError("redirect response is missing Location")
                current_url = _same_origin_redirect(current_url, location)
                redirect_count += 1
                continue

            missing, cookie_warnings, server_header_present = analyze_headers(
                current_url,
                response.status_code,
                response.headers,
            )
            return BaselineResult(
                requested_url=requested_url,
                final_url=current_url,
                status_code=response.status_code,
                redirect_count=redirect_count,
                missing_security_headers=missing,
                cookie_warnings=cookie_warnings,
                server_header_present=server_header_present,
            )
        finally:
            response.close()

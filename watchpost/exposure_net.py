"""Watchpost exposure network collectors: stdlib fetchers with sanitized errors.

Every fetcher returns a plain dict with an ``error`` field. Error strings carry
only an exception class name, an ``HTTPError:<code>`` marker or a fixed
constant, never URLs, query strings, tokens or raw exception messages.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import socket
import ssl
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

NET_TIMEOUT = 10.0
CT_READ_CAP = 4 * 1024 * 1024
ASN_READ_CAP = 2 * 1024 * 1024
HTTP_READ_CAP = 1024
USER_AGENT = "watchpost-exposure"

DEFAULT_CT_TEMPLATE = "https://crt.sh/?q=%25.{domain}&output=json"
DEFAULT_ASN_TEMPLATE = ("https://stat.ripe.net/data/announced-prefixes/"
                        "data.json?resource={asn}")

SELECTED_HEADERS = (
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
    "access-control-allow-origin",
    "server",
    "x-powered-by",
)


class _TooLarge(ValueError):
    """Raised internally when a response exceeds its read cap."""


def _net_error(exc: BaseException) -> str:
    """Sanitized error text: exception class name only."""
    return type(exc).__name__


def _read_error(exc: BaseException) -> str:
    if isinstance(exc, _TooLarge):
        return "response_too_large"
    return _net_error(exc)


def _utc_z(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_cert_timestamp(value: object) -> str | None:
    """Normalize an ISO or certificate-style timestamp to UTC Z, else None."""
    if value is None or not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    iso = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
    try:
        parsed = datetime.fromisoformat(iso)
    except ValueError:
        try:
            seconds = ssl.cert_time_to_seconds(text)
        except (ValueError, OverflowError, OSError):
            return None
        try:
            parsed = datetime.fromtimestamp(seconds, tz=timezone.utc)
        except (ValueError, OverflowError, OSError):
            return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return _utc_z(parsed)


def _read_capped(response, cap: int) -> bytes:
    data = response.read(cap + 1)
    if len(data) > cap:
        raise _TooLarge("response too large")
    return data


def _validate_template(template: str, placeholder: str) -> None:
    parts = urllib.parse.urlsplit(template)
    if parts.scheme not in ("http", "https"):
        raise ValueError("template scheme must be http or https")
    if placeholder not in template:
        raise ValueError(f"template must contain {placeholder}")


# ---------------------------------------------------------------- DNS

def dns_fetch(domain: str) -> dict:
    """Resolve A/AAAA records for one domain; errors are class names."""
    try:
        infos = socket.getaddrinfo(domain, None, type=socket.SOCK_STREAM)
    except (OSError, ValueError) as exc:
        return {"a": [], "aaaa": [], "error": _net_error(exc)}
    v4: set[ipaddress.IPv4Address] = set()
    v6: set[ipaddress.IPv6Address] = set()
    for info in infos:
        try:
            address = ipaddress.ip_address(info[4][0])
        except (ValueError, IndexError):
            continue
        (v4 if address.version == 4 else v6).add(address)
    return {"a": [str(item) for item in sorted(v4)],
            "aaaa": [str(item) for item in sorted(v6)],
            "error": None}


def ptr_fetch(ip: str) -> str:
    """Reverse DNS for one address; empty string when unknown or failed."""
    try:
        host, _, _ = socket.gethostbyaddr(ip)
    except (OSError, ValueError):
        return ""
    return str(host or "")


# ---------------------------------------------------------------- Certificate Transparency

def parse_ct_payload(payload: object) -> list[dict]:
    """Normalize a crt.sh-style JSON list into snapshot CT entries."""
    if not isinstance(payload, list):
        raise ValueError("ct payload must be a JSON list")
    entries: list[dict] = []
    for item in payload:
        if not isinstance(item, dict):
            continue
        issuer = item.get("issuer_name")
        issuer = issuer.strip() if isinstance(issuer, str) else ""
        common = item.get("common_name")
        common = common.strip() if isinstance(common, str) else ""
        names: set[str] = set()
        raw_names = item.get("name_value")
        if isinstance(raw_names, str):
            for line in raw_names.splitlines():
                line = line.strip()
                if line:
                    names.add(line)
        not_before = parse_cert_timestamp(item.get("not_before"))
        not_after = parse_cert_timestamp(item.get("not_after"))
        existing = item.get("id")
        if isinstance(existing, str) and existing.strip():
            eid = existing.strip()[:64]
        elif isinstance(existing, int) and not isinstance(existing, bool):
            eid = str(existing)
        else:
            serial = item.get("serial_number")
            serial = "" if serial is None else str(serial)
            body = "|".join([serial, issuer, "|".join(sorted(names)),
                             not_before or "", not_after or ""])
            eid = hashlib.sha256(body.encode("utf-8")).hexdigest()[:16]
        entries.append({
            "id": eid,
            "issuer_name": issuer,
            "common_name": common,
            "name_value": sorted(names),
            "not_before": not_before,
            "not_after": not_after,
        })
    return entries


def ct_fetch(domain: str, template: str | None = None) -> dict:
    """Fetch Certificate Transparency entries for one domain."""
    template = template or DEFAULT_CT_TEMPLATE
    try:
        _validate_template(template, "{domain}")
        url = template.replace("{domain}", urllib.parse.quote(domain, safe=".-"))
    except ValueError:
        return {"entries": [], "error": "bad_template"}
    try:
        request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(request, timeout=NET_TIMEOUT) as response:
            data = _read_capped(response, CT_READ_CAP)
    except urllib.error.HTTPError as exc:
        return {"entries": [], "error": f"HTTPError:{exc.code}"}
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return {"entries": [], "error": _read_error(exc)}
    try:
        return {"entries": parse_ct_payload(json.loads(data.decode("utf-8"))),
                "error": None}
    except (ValueError, UnicodeDecodeError):
        return {"entries": [], "error": "invalid_json"}


# ---------------------------------------------------------------- HTTP

def _selected_headers(message) -> dict[str, str]:
    headers: dict[str, str] = {}
    for name in SELECTED_HEADERS:
        value = message.get(name)
        if value is not None:
            headers[name] = str(value)
    return headers


def _cookies_insecure(message) -> bool:
    """True when any Set-Cookie attribute list lacks the Secure flag."""
    try:
        cookies = message.get_all("Set-Cookie") or []
    except (AttributeError, TypeError):
        return False
    for cookie in cookies:
        attributes = [token.strip().lower() for token in str(cookie).split(";")[1:]]
        if "secure" not in attributes:
            return True
    return False


def http_fetch(url: str, timeout: float | None = None) -> dict:
    """Fetch one endpoint: status, selected headers and an insecure-cookie flag.

    At most ``HTTP_READ_CAP`` bytes of the body are read; cookie values are
    never stored, only whether the Secure flag was missing. ``timeout``
    defaults to :data:`NET_TIMEOUT`.
    """
    timeout_value = timeout if timeout else NET_TIMEOUT
    try:
        request = urllib.request.Request(url, headers={
            "User-Agent": USER_AGENT,
            "Accept": "*/*",
        })
        with urllib.request.urlopen(request, timeout=timeout_value) as response:
            status = getattr(response, "status", None)
            headers = _selected_headers(response.headers)
            insecure = _cookies_insecure(response.headers)
            response.read(HTTP_READ_CAP)
            return {"url": url, "status": status, "headers": headers,
                    "set_cookie_insecure": insecure, "error": None}
    except urllib.error.HTTPError as exc:
        if exc.headers is not None:
            return {"url": url, "status": exc.code,
                    "headers": _selected_headers(exc.headers),
                    "set_cookie_insecure": _cookies_insecure(exc.headers),
                    "error": None}
        return {"url": url, "status": exc.code, "headers": {},
                "set_cookie_insecure": False, "error": f"HTTPError:{exc.code}"}
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return {"url": url, "status": None, "headers": {},
                "set_cookie_insecure": False, "error": _net_error(exc)}


# ---------------------------------------------------------------- TLS

def _name_string(name) -> str:
    """Compact deterministic string for a certificate subject or issuer."""
    if not name:
        return ""
    parts: list[str] = []
    for rdn in name:
        for key, value in rdn:
            parts.append(f"{key}={value}")
    return ",".join(parts)


def _decode_cert_der(der: bytes) -> dict | None:
    """Decode DER via the private C helper when it is available.

    The C helper reads PEM, so DER is converted with the pure-Python
    base64 wrapper first; a bad DER raises ValueError there.
    """
    module = getattr(ssl, "_ssl", None)
    decode = getattr(module, "_test_decode_cert", None) if module else None
    if decode is None:
        return None
    try:
        pem = ssl.DER_cert_to_PEM_cert(der)
    except ValueError:
        return None
    path: str | None = None
    try:
        handle = tempfile.NamedTemporaryFile(suffix=".pem", delete=False, mode="w")
        path = handle.name
        handle.write(pem)
        handle.close()
        decoded = decode(path)
        return decoded if isinstance(decoded, dict) else None
    except (OSError, ssl.SSLError, ValueError):
        return None
    finally:
        if path:
            try:
                os.unlink(path)
            except OSError:
                pass


def _verified_peer_cert(host: str, port: int, timeout: float | None = None) -> dict | None:
    """Fallback: a second, verified connection to read the peer certificate."""
    timeout_value = timeout if timeout else NET_TIMEOUT
    try:
        context = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=timeout_value) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert()
        return cert if isinstance(cert, dict) else None
    except (OSError, ssl.SSLError, ValueError):
        return None


def tls_fetch(host: str, port: int = 443, timeout: float | None = None) -> dict:
    """Read a server certificate without verification.

    The context is unverified (check_hostname False, CERT_NONE) so expired
    and self-signed certificates are still read. Errors are class names.
    ``timeout`` defaults to :data:`NET_TIMEOUT`.
    """
    timeout_value = timeout if timeout else NET_TIMEOUT
    row = {"host": host, "port": port, "fingerprint": "", "subject": "",
           "issuer": "", "not_before": None, "not_after": None, "error": None}
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, port), timeout=timeout_value) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls:
                der = tls.getpeercert(binary_form=True)
    except (OSError, ssl.SSLError, ValueError) as exc:
        row["error"] = _net_error(exc)
        return row
    if not der:
        row["error"] = "no_certificate"
        return row
    row["fingerprint"] = "sha256:" + hashlib.sha256(der).hexdigest()
    decoded = _decode_cert_der(der)
    if decoded is None:
        decoded = _verified_peer_cert(host, port, timeout_value)
    if decoded:
        row["subject"] = _name_string(decoded.get("subject"))
        row["issuer"] = _name_string(decoded.get("issuer"))
        row["not_before"] = parse_cert_timestamp(decoded.get("notBefore"))
        row["not_after"] = parse_cert_timestamp(decoded.get("notAfter"))
    return row


# ---------------------------------------------------------------- ASN prefixes

def parse_asn_payload(payload: object) -> list[str]:
    """Extract sorted unique announced prefixes from a RIPE stat payload."""
    if not isinstance(payload, dict):
        raise ValueError("asn payload must be a JSON object")
    data = payload.get("data")
    if not isinstance(data, dict):
        raise ValueError("asn payload has no data object")
    prefixes = data.get("prefixes")
    if not isinstance(prefixes, list):
        raise ValueError("asn payload data has no prefixes list")
    out: set[str] = set()
    for item in prefixes:
        if not isinstance(item, dict):
            continue
        prefix = item.get("prefix")
        if isinstance(prefix, str) and prefix.strip():
            out.add(prefix.strip())
    return sorted(out)


def asn_fetch(asn: str, template: str | None = None) -> dict:
    """Fetch announced prefixes for one ASN from the configured template."""
    template = template or DEFAULT_ASN_TEMPLATE
    try:
        _validate_template(template, "{asn}")
        url = template.replace("{asn}", urllib.parse.quote(asn, safe=""))
    except ValueError:
        return {"prefixes": [], "error": "bad_template"}
    try:
        request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(request, timeout=NET_TIMEOUT) as response:
            data = _read_capped(response, ASN_READ_CAP)
    except urllib.error.HTTPError as exc:
        return {"prefixes": [], "error": f"HTTPError:{exc.code}"}
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return {"prefixes": [], "error": _read_error(exc)}
    try:
        return {"prefixes": parse_asn_payload(json.loads(data.decode("utf-8"))),
                "error": None}
    except (ValueError, UnicodeDecodeError):
        return {"prefixes": [], "error": "invalid_json"}
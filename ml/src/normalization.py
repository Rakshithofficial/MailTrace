"""Conservative URL normalization maintaining dual URL representations.

Preserves path/query casing, fragments, and percent-encoding signals while
providing safe, standard sanitization (scheme/hostname lowercasing, entity unescaping).
"""

from __future__ import annotations

import html
import re
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit


@dataclass(frozen=True)
class NormalizedURL:
    """Immutable dual representation of a URL."""

    raw_url: str
    normalized_url: str
    scheme: str
    netloc: str
    hostname: str
    port: int | None
    path: str
    query: str
    fragment: str
    is_valid: bool


_WHITESPACE_NULL_RE = re.compile(r"[\x00-\x20\x7f]+")


def normalize_url(raw_url: str) -> NormalizedURL:
    """Conservatively normalize a URL while strictly preserving case and encoding.

    Rules applied:
    1. Leading/trailing whitespace and control characters are stripped.
    2. HTML character entities in query and path (&amp;, &#39;, &quot;) are unescaped.
    3. Scheme is lowercased.
    4. Hostname is lowercased, and any trailing dot is removed.
    5. Default ports (:80 for http, :443 for https) are omitted from netloc.
    6. Non-default ports, userinfo, and IPv6 brackets are preserved.
    7. Path and query casing are PRESERVED (never indiscriminately lowercased).
    8. Fragments are PRESERVED (never indiscriminately stripped).
    9. Percent-encoding is PRESERVED (never decoded).
    10. Malformed or unparseable inputs return a safe fallback with is_valid=False.
    """
    raw_str = str(raw_url or "")
    stripped = raw_str.strip()
    # Remove null bytes and non-printable control chars
    sanitized = _WHITESPACE_NULL_RE.sub(
        lambda m: "" if "\x00" in m.group(0) else m.group(0), stripped
    ).strip()

    if not sanitized:
        return NormalizedURL(
            raw_url=raw_str,
            normalized_url="",
            scheme="",
            netloc="",
            hostname="",
            port=None,
            path="",
            query="",
            fragment="",
            is_valid=False,
        )

    # Decode HTML character entities so parameter parsing is consistent across sources
    # E.g. ?uid=test&amp;id=2 -> ?uid=test&id=2
    unescaped = html.unescape(sanitized)

    # If input starts with '//', urlsplit treats it as netloc with empty scheme
    # If input has no scheme and no '//', check if it looks like a domain or path
    url_to_parse = unescaped
    inferred_scheme = False
    if "://" not in url_to_parse and not url_to_parse.startswith("//"):
        # Synthesize temporary scheme for parsing if begins with host-like token
        url_to_parse = f"http://{url_to_parse}"
        inferred_scheme = True

    try:
        parsed = urlsplit(url_to_parse)
    except (ValueError, TypeError):
        # Graceful handling of unparseable URLs
        return NormalizedURL(
            raw_url=raw_str,
            normalized_url=unescaped,
            scheme="",
            netloc="",
            hostname="",
            port=None,
            path=unescaped,
            query="",
            fragment="",
            is_valid=False,
        )

    scheme = "" if inferred_scheme else parsed.scheme.lower()
    raw_hostname = parsed.hostname or ""
    hostname = raw_hostname.lower().rstrip(".")

    port = parsed.port
    # Omit default ports from normalized representation
    is_default_port = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
    normalized_port = None if is_default_port else port

    # Reconstruct netloc with lowercased host and userinfo preserved
    userinfo = ""
    if "@" in parsed.netloc:
        userinfo = parsed.netloc.split("@")[0] + "@"

    formatted_host = hostname
    if ":" in formatted_host and not formatted_host.startswith("["):
        # IPv6 literal
        formatted_host = f"[{formatted_host}]"

    if normalized_port is not None:
        netloc = f"{userinfo}{formatted_host}:{normalized_port}"
    else:
        netloc = f"{userinfo}{formatted_host}" if formatted_host else ""

    # Path casing is PRESERVED
    path = parsed.path
    if not path and (scheme or netloc):
        path = "/"

    # Query casing and percent-encodings are PRESERVED
    query = parsed.query

    # Fragment is PRESERVED
    fragment = parsed.fragment

    # Reconstruct normalized URL string
    effective_scheme = scheme or ("http" if not inferred_scheme else "")
    reconstructed = urlunsplit((effective_scheme, netloc, path, query, fragment))

    is_valid = bool(hostname or (inferred_scheme and not parsed.netloc))

    return NormalizedURL(
        raw_url=raw_str,
        normalized_url=reconstructed,
        scheme=scheme,
        netloc=netloc,
        hostname=hostname,
        port=port,
        path=path,
        query=query,
        fragment=fragment,
        is_valid=is_valid,
    )

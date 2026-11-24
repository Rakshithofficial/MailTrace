"""Deterministic offline 32-feature URL extractor for MailTrace ML.

Extracts lexical, structural, statistical entropy, and static security heuristics
purely from the URL string with zero network or DNS calls.
"""

from __future__ import annotations

import math
import re
from typing import Sequence
from urllib.parse import parse_qsl

from ml.src.features.schema import URLFeatures
from ml.src.normalization import NormalizedURL, normalize_url
from ml.src.psl import DomainParts, PublicSuffixList, get_psl

# Documented Static Sets

SUSPICIOUS_KEYWORDS: frozenset[str] = frozenset(
    {
        "login",
        "signin",
        "verify",
        "verification",
        "account",
        "banking",
        "secure",
        "security",
        "update",
        "wallet",
        "confirm",
        "confirmation",
        "password",
        "support",
        "auth",
        "authenticate",
        "credential",
    }
)

TARGETED_BRANDS: frozenset[str] = frozenset(
    {
        "paypal",
        "microsoft",
        "apple",
        "google",
        "netflix",
        "amazon",
        "facebook",
        "instagram",
        "dropbox",
        "yahoo",
        "chase",
        "wellsfargo",
        "citi",
        "dhl",
        "fedex",
        "usps",
        "docu",
        "adobe",
        "binance",
        "coinbase",
    }
)

URL_SHORTENERS: frozenset[str] = frozenset(
    {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "is.gd",
        "ow.ly",
        "buff.ly",
        "adf.ly",
        "bit.do",
        "shorturl.at",
        "tiny.cc",
        "cutt.ly",
        "rb.gy",
        "qr.ae",
        "v.gd",
        "rebrand.ly",
        "po.st",
    }
)

SUSPICIOUS_TLDS: frozenset[str] = frozenset(
    {
        "tk",
        "ml",
        "ga",
        "cf",
        "gq",
        "top",
        "xyz",
        "work",
        "click",
        "loan",
        "fit",
        "surf",
        "buzz",
        "date",
        "racing",
        "icu",
        "monster",
        "cam",
        "bar",
        "rest",
        "sbs",
        "cfd",
    }
)

_TOKEN_SPLIT_RE = re.compile(r"[^a-zA-Z0-9]+")


def calculate_entropy(text: str) -> float:
    """Calculate Shannon entropy (-sum(p * log2(p))) of characters in text."""
    if not text:
        return 0.0
    length = len(text)
    counts: dict[str, int] = {}
    for char in text:
        counts[char] = counts.get(char, 0) + 1
    entropy = -sum((c / length) * math.log2(c / length) for c in counts.values())
    return round(entropy, 4)


class URLExtractor:
    """Offline URL feature extractor implementing the 32-feature MailTrace schema."""

    def __init__(self, psl: PublicSuffixList | None = None) -> None:
        self.psl = psl or get_psl()

    def extract(self, url: str | NormalizedURL) -> URLFeatures:
        """Extract all 32 features deterministically from a raw or normalized URL."""
        if isinstance(url, NormalizedURL):
            norm = url
        else:
            norm = normalize_url(url)

        raw = norm.raw_url
        raw_len = len(raw)
        host = norm.hostname
        host_len = len(host)
        path = norm.path
        path_len = len(path)
        query = norm.query
        query_len = len(query)
        fragment = norm.fragment
        fragment_len = len(fragment)

        # Domain breakdown via offline PSL
        domain_parts: DomainParts = self.psl.extract(host, include_private=True)

        # 1-5: Lengths
        url_length = raw_len
        hostname_length = host_len
        path_length = path_len
        query_length = query_len
        fragment_length = fragment_len

        # 6: Subdomain count (0 for IP or empty subdomain)
        if domain_parts.is_ip or not domain_parts.subdomain:
            subdomain_count = 0
        else:
            subdomain_count = len(domain_parts.subdomain.split("."))

        # 7: Path depth (number of non-empty path segments)
        clean_path = path.strip("/")
        path_depth = len([seg for seg in clean_path.split("/") if seg]) if clean_path else 0

        # 8: Query param count
        query_param_count = len(parse_qsl(query, keep_blank_values=True)) if query else 0

        # 9-18: Character counts on raw URL
        num_dots = raw.count(".")
        num_hyphens = raw.count("-")
        num_underscores = raw.count("_")
        num_slashes = raw.count("/")
        num_questionmarks = raw.count("?")
        num_equals = raw.count("=")
        num_at_symbols = raw.count("@")
        num_percent = raw.count("%")
        num_exclamation = raw.count("!")
        num_tildes = raw.count("~")

        # 19-21: Ratios
        digit_ratio_url = round(sum(c.isdigit() for c in raw) / raw_len, 4) if raw_len > 0 else 0.0
        digit_ratio_hostname = (
            round(sum(c.isdigit() for c in host) / host_len, 4) if host_len > 0 else 0.0
        )
        uppercase_ratio_path = (
            round(sum(c.isupper() for c in path) / path_len, 4) if path_len > 0 else 0.0
        )

        # 22-25: Structural flags
        is_raw_ip = 1 if domain_parts.is_ip else 0
        is_punycode = 1 if "xn--" in host else 0
        has_port = 1 if norm.port is not None and norm.port not in (80, 443) else 0
        is_https = 1 if norm.scheme == "https" else 0

        # 26-28: Shannon entropy
        hostname_entropy = calculate_entropy(host)
        path_entropy = calculate_entropy(path)
        query_entropy = calculate_entropy(query)

        # 29: Suspicious keyword count (in path, subdomain, and query)
        text_to_scan = f"{path} {domain_parts.subdomain} {query}".lower()
        tokens = [t for t in _TOKEN_SPLIT_RE.split(text_to_scan) if t]
        suspicious_keyword_count = sum(1 for t in tokens if t in SUSPICIOUS_KEYWORDS)

        # 30: Brand keyword flag (brand in subdomain or path, but registered domain is not that brand)
        reg_domain = domain_parts.registered_domain.lower()
        sub_and_path_tokens = set(
            _TOKEN_SPLIT_RE.split(f"{domain_parts.subdomain} {path}".lower())
        )
        has_brand_keyword = 0
        for brand in TARGETED_BRANDS:
            if brand in sub_and_path_tokens and brand not in reg_domain:
                has_brand_keyword = 1
                break

        # 31: URL shortener flag
        is_shortener = (
            1
            if reg_domain in URL_SHORTENERS or host in URL_SHORTENERS
            else 0
        )

        # 32: Suspicious TLD flag
        suffix = domain_parts.suffix.lower()
        tld = suffix.split(".")[-1] if suffix else ""
        is_suspicious_tld = 1 if tld in SUSPICIOUS_TLDS else 0

        return URLFeatures(
            url_length=url_length,
            hostname_length=hostname_length,
            path_length=path_length,
            query_length=query_length,
            fragment_length=fragment_length,
            subdomain_count=subdomain_count,
            path_depth=path_depth,
            query_param_count=query_param_count,
            num_dots=num_dots,
            num_hyphens=num_hyphens,
            num_underscores=num_underscores,
            num_slashes=num_slashes,
            num_questionmarks=num_questionmarks,
            num_equals=num_equals,
            num_at_symbols=num_at_symbols,
            num_percent=num_percent,
            num_exclamation=num_exclamation,
            num_tildes=num_tildes,
            digit_ratio_url=digit_ratio_url,
            digit_ratio_hostname=digit_ratio_hostname,
            uppercase_ratio_path=uppercase_ratio_path,
            is_raw_ip=is_raw_ip,
            is_punycode=is_punycode,
            has_port=has_port,
            is_https=is_https,
            hostname_entropy=hostname_entropy,
            path_entropy=path_entropy,
            query_entropy=query_entropy,
            suspicious_keyword_count=suspicious_keyword_count,
            has_brand_keyword=has_brand_keyword,
            is_shortener=is_shortener,
            is_suspicious_tld=is_suspicious_tld,
        )


# Global singleton extractor instance for convenient reuse
_DEFAULT_EXTRACTOR: URLExtractor | None = None


def extract_url_features(url: str | NormalizedURL) -> URLFeatures:
    """Global function to extract the 32 URL features using the singleton extractor."""
    global _DEFAULT_EXTRACTOR
    if _DEFAULT_EXTRACTOR is None:
        _DEFAULT_EXTRACTOR = URLExtractor()
    return _DEFAULT_EXTRACTOR.extract(url)

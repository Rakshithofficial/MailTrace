"""Strongly-typed 32-feature URL specification schema for MailTrace ML."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

FEATURE_NAMES: tuple[str, ...] = (
    "url_length",
    "hostname_length",
    "path_length",
    "query_length",
    "fragment_length",
    "subdomain_count",
    "path_depth",
    "query_param_count",
    "num_dots",
    "num_hyphens",
    "num_underscores",
    "num_slashes",
    "num_questionmarks",
    "num_equals",
    "num_at_symbols",
    "num_percent",
    "num_exclamation",
    "num_tildes",
    "digit_ratio_url",
    "digit_ratio_hostname",
    "uppercase_ratio_path",
    "is_raw_ip",
    "is_punycode",
    "has_port",
    "is_https",
    "hostname_entropy",
    "path_entropy",
    "query_entropy",
    "suspicious_keyword_count",
    "has_brand_keyword",
    "is_shortener",
    "is_suspicious_tld",
)

FEATURE_TYPES: dict[str, type] = {
    "url_length": int,
    "hostname_length": int,
    "path_length": int,
    "query_length": int,
    "fragment_length": int,
    "subdomain_count": int,
    "path_depth": int,
    "query_param_count": int,
    "num_dots": int,
    "num_hyphens": int,
    "num_underscores": int,
    "num_slashes": int,
    "num_questionmarks": int,
    "num_equals": int,
    "num_at_symbols": int,
    "num_percent": int,
    "num_exclamation": int,
    "num_tildes": int,
    "digit_ratio_url": float,
    "digit_ratio_hostname": float,
    "uppercase_ratio_path": float,
    "is_raw_ip": int,
    "is_punycode": int,
    "has_port": int,
    "is_https": int,
    "hostname_entropy": float,
    "path_entropy": float,
    "query_entropy": float,
    "suspicious_keyword_count": int,
    "has_brand_keyword": int,
    "is_shortener": int,
    "is_suspicious_tld": int,
}


@dataclass(frozen=True)
class URLFeatures:
    """Strongly-typed container for all 32 static URL features."""

    url_length: int
    hostname_length: int
    path_length: int
    query_length: int
    fragment_length: int
    subdomain_count: int
    path_depth: int
    query_param_count: int
    num_dots: int
    num_hyphens: int
    num_underscores: int
    num_slashes: int
    num_questionmarks: int
    num_equals: int
    num_at_symbols: int
    num_percent: int
    num_exclamation: int
    num_tildes: int
    digit_ratio_url: float
    digit_ratio_hostname: float
    uppercase_ratio_path: float
    is_raw_ip: int
    is_punycode: int
    has_port: int
    is_https: int
    hostname_entropy: float
    path_entropy: float
    query_entropy: float
    suspicious_keyword_count: int
    has_brand_keyword: int
    is_shortener: int
    is_suspicious_tld: int

    def to_dict(self) -> dict[str, Any]:
        """Return feature dictionary in canonical schema ordering."""
        return {name: getattr(self, name) for name in FEATURE_NAMES}

    def to_vector(self) -> list[float | int]:
        """Return feature values in canonical schema ordering."""
        return [getattr(self, name) for name in FEATURE_NAMES]

    def validate(self) -> None:
        """Validate that all 32 features are present and conform to type specs."""
        for name, expected_type in FEATURE_TYPES.items():
            val = getattr(self, name)
            if not isinstance(val, expected_type):
                raise TypeError(
                    f"Feature '{name}' has type {type(val).__name__}, expected {expected_type.__name__}"
                )

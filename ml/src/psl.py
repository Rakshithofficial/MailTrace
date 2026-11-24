"""Offline Public Suffix List (PSL) parser with private suffix support.

Parses Mozilla Public Suffix List formatted data without network access.
Provides deterministic effective-TLD (eTLD) and registered domain (eTLD+1) extraction.
"""

from __future__ import annotations

import ipaddress
from pathlib import Path
from typing import NamedTuple


class DomainParts(NamedTuple):
    subdomain: str
    registered_domain: str
    suffix: str
    is_ip: bool


class PublicSuffixList:
    """Offline PSL matcher supporting exact, wildcard, and exception rules."""

    def __init__(self, psl_path: Path | str | None = None) -> None:
        if psl_path is None:
            default_path = (
                Path(__file__).resolve().parent.parent / "data" / "psl" / "public_suffix_list.dat"
            )
            psl_path = default_path
        self.path = Path(psl_path)
        self.icann_rules: dict[str, int] = {}  # 0: exact, 1: wildcard, 2: exception
        self.private_rules: dict[str, int] = {}
        self._loaded = False
        self._load()

    def _load(self) -> None:
        if not self.path.exists():
            raise FileNotFoundError(f"Offline PSL snapshot not found at {self.path}")

        current_section = "ICANN"
        with self.path.open("r", encoding="utf-8") as handle:
            for raw_line in handle:
                line = raw_line.strip()
                if not line:
                    continue
                if line.startswith("//"):
                    if "===BEGIN ICANN DOMAINS===" in line:
                        current_section = "ICANN"
                    elif "===BEGIN PRIVATE DOMAINS===" in line:
                        current_section = "PRIVATE"
                    continue

                target_dict = self.icann_rules if current_section == "ICANN" else self.private_rules

                if line.startswith("!"):
                    # Exception rule: e.g. !city.kawasaki.jp
                    rule = line[1:].lower().lstrip(".")
                    target_dict[rule] = 2
                elif line.startswith("*."):
                    # Wildcard rule: e.g. *.jp
                    rule = line[2:].lower().lstrip(".")
                    target_dict[rule] = 1
                else:
                    rule = line.lower().lstrip(".")
                    target_dict[rule] = 0

        self._loaded = True

    def extract(self, hostname: str, include_private: bool = True) -> DomainParts:
        """Extract subdomain, registered_domain, and suffix from a hostname.

        Returns DomainParts(subdomain, registered_domain, suffix, is_ip).
        """
        clean_host = (hostname or "").strip().lower().rstrip(".")
        if not clean_host:
            return DomainParts("", "", "", False)

        # Check for IPv4 or IPv6 literals
        # Handle bracketed IPv6: [2001:db8::1]
        ip_candidate = clean_host[1:-1] if clean_host.startswith("[") and clean_host.endswith("]") else clean_host
        try:
            ipaddress.ip_address(ip_candidate)
            return DomainParts(subdomain="", registered_domain=clean_host, suffix="", is_ip=True)
        except ValueError:
            pass

        labels = clean_host.split(".")
        if len(labels) == 1:
            # Standalone single label (e.g. 'localhost')
            return DomainParts(subdomain="", registered_domain=clean_host, suffix="", is_ip=False)

        rules = dict(self.icann_rules)
        if include_private:
            rules.update(self.private_rules)

        # PSL matching algorithm:
        # Check from longest label sequence to shortest
        matching_rule_type: int | None = None
        matching_rule_labels: list[str] = []

        # 1. Check for exception rules first (rule type 2)
        for i in range(len(labels)):
            sub_rule = ".".join(labels[i:])
            if rules.get(sub_rule) == 2:
                matching_rule_type = 2
                matching_rule_labels = labels[i:]
                break

        # 2. Check for exact or wildcard rules
        if matching_rule_type is None:
            for i in range(len(labels)):
                sub_rule = ".".join(labels[i:])
                # Check wildcard parent if applicable:
                # E.g. for foo.bar.jp, check if bar.jp has wildcard rule in rules
                parent_candidate = ".".join(labels[i + 1:]) if i + 1 < len(labels) else ""
                if parent_candidate and rules.get(parent_candidate) == 1:
                    matching_rule_type = 1
                    matching_rule_labels = labels[i:]
                    break
                if rules.get(sub_rule) == 0:
                    matching_rule_type = 0
                    matching_rule_labels = labels[i:]
                    break

        if matching_rule_type == 2:
            # Exception rule: suffix is the rule minus the leftmost label
            # E.g. !city.kawasaki.jp -> suffix is kawasaki.jp
            suffix_labels = matching_rule_labels[1:]
        elif matching_rule_type in (0, 1):
            suffix_labels = matching_rule_labels
        else:
            # Fallback: assume the rightmost label is the TLD
            suffix_labels = labels[-1:]

        suffix = ".".join(suffix_labels)
        suffix_len = len(suffix_labels)

        if len(labels) <= suffix_len:
            # Hostname is itself a public suffix or equal to suffix
            return DomainParts(subdomain="", registered_domain=clean_host, suffix=suffix, is_ip=False)

        # Registered domain is suffix plus one preceding label
        reg_domain_labels = labels[-(suffix_len + 1):]
        registered_domain = ".".join(reg_domain_labels)

        # Subdomain is everything before the registered domain
        subdomain_labels = labels[:-(suffix_len + 1)]
        subdomain = ".".join(subdomain_labels)

        return DomainParts(
            subdomain=subdomain,
            registered_domain=registered_domain,
            suffix=suffix,
            is_ip=False,
        )


# Global singleton instance for efficient, zero-network reuse
_DEFAULT_PSL: PublicSuffixList | None = None


def get_psl() -> PublicSuffixList:
    global _DEFAULT_PSL
    if _DEFAULT_PSL is None:
        _DEFAULT_PSL = PublicSuffixList()
    return _DEFAULT_PSL

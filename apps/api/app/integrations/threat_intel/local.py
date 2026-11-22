"""Offline local provider and explicit no-op fallback."""

from __future__ import annotations

import csv
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import urlsplit, urlunsplit

from .base import IndicatorLookup, ProviderResult, ThreatIntelProvider


def normalize_url(value: str) -> str:
    value = (value or "").strip()
    if not value:
        return ""
    try:
        parsed = urlsplit(value)
        scheme = parsed.scheme.lower()
        host = (parsed.hostname or "").lower().rstrip(".")
        if scheme not in {"http", "https"} or not host:
            return ""
        port = parsed.port
        if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
            port = None
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        netloc = host if port is None else f"{host}:{port}"
        path = parsed.path or "/"
        return urlunsplit((scheme, netloc, path, parsed.query, ""))
    except (TypeError, ValueError):
        return ""


class LocalProvider(ThreatIntelProvider):
    source = "local"

    def __init__(
        self,
        records: Mapping[tuple[str, str], Mapping[str, Any]] | None = None,
        csv_path: str | Path | None = None,
    ) -> None:
        self.records = {key: dict(value) for key, value in (records or {}).items()}
        self.loaded_count = 0
        self.duplicate_count = 0
        self.malformed_count = 0
        self.dataset_status = "available" if records is not None else "not_loaded"
        self.dataset_error: str | None = None

        if records is None:
            default_dir = Path(__file__).resolve().parents[3] / "data" / "datasets" / "phishtank"
            path = Path(csv_path) if csv_path is not None else default_dir / "online-valid.csv"
            if csv_path is None and not path.exists():
                fallback = default_dir / "online-valid.csv.csv"
                if fallback.exists():
                    path = fallback
            self._load_csv(path)

    def _load_csv(self, path: Path) -> None:
        if not path.exists():
            self.dataset_status = "unavailable"
            self.dataset_error = f"PhishTank dataset not found: {path}"
            return
        required = {"phish_id", "url", "verified", "verification_time"}
        try:
            with path.open("r", encoding="utf-8-sig", newline="") as handle:
                reader = csv.DictReader(handle)
                if not reader.fieldnames or not required.issubset(set(reader.fieldnames)):
                    self.dataset_status = "unavailable"
                    self.dataset_error = "PhishTank dataset is missing required columns."
                    return
                for row in reader:
                    phish_id = (row.get("phish_id") or "").strip()
                    verified = (row.get("verified") or "").strip().lower()
                    verification_time = (row.get("verification_time") or "").strip()
                    normalized = normalize_url(row.get("url") or "")
                    if not phish_id or not normalized or verified != "yes" or not verification_time:
                        self.malformed_count += 1
                        continue
                    key = ("URL", normalized)
                    record = {
                        "verdict": "confirmed_phishing",
                        "matches": [normalized],
                        "source": "phishtank",
                        "phish_id": phish_id,
                        "url": normalized,
                        "verified": verified,
                        "verification_time": verification_time,
                    }
                    if key in self.records:
                        self.duplicate_count += 1
                    else:
                        self.loaded_count += 1
                        self.records[key] = record
            self.dataset_status = "available"
        except (OSError, csv.Error, UnicodeDecodeError) as exc:
            self.dataset_status = "unavailable"
            self.dataset_error = f"PhishTank dataset could not be loaded: {type(exc).__name__}"

    def lookup(self, indicator: IndicatorLookup) -> ProviderResult:
        indicator_type = indicator.indicator_type.upper()
        normalized_value = (
            normalize_url(indicator.normalized_value)
            if indicator_type == "URL"
            else indicator.normalized_value
        )
        record = self.records.get((indicator_type, normalized_value))
        if indicator_type == "URL" and not self.records and self.dataset_status == "unavailable":
            return ProviderResult(
                source=self.source,
                indicator_type=indicator.indicator_type,
                normalized_value=normalized_value,
                status="unavailable",
                error=self.dataset_error or "PhishTank dataset is unavailable.",
            )
        return ProviderResult(
            source=self.source,
            indicator_type=indicator.indicator_type,
            normalized_value=normalized_value,
            status="available",
            result=dict(record or {"verdict": "unknown", "matches": []}),
        )


class NoOpProvider(ThreatIntelProvider):
    source = "noop"

    def lookup(self, indicator: IndicatorLookup) -> ProviderResult:
        return ProviderResult(
            source=self.source,
            indicator_type=indicator.indicator_type,
            normalized_value=indicator.normalized_value,
            status="unavailable",
            error="No threat-intelligence provider configured.",
        )

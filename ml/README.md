# MailTrace Offline URL Machine Learning Pipeline

This workspace houses the machine learning components for MailTrace's URL classification milestone.
It is strictly isolated from the production investigation engine (`apps/api/`) and web application (`apps/web/`).

---

## Phase 1: Offline Normalization and Feature Extraction Engine

### 1. Architectural Principles
- **Strict Isolation:** All ML code, data snapshots, tests, and dependencies reside in `ml/`. Production files are untouched.
- **Zero Network Execution:** All URL normalization and feature extraction operates 100% offline. Zero HTTP, DNS, or socket calls are permitted.
- **Conservative Normalization:** Raw URLs are preserved alongside sanitized representations. Casing in paths and query strings, percent-encodings, and fragments are preserved to prevent loss of critical security signals.
- **Offline Public Suffix List (PSL):** Effective top-level domains (eTLD) and registered domains (eTLD+1) are extracted using a local version-pinned PSL snapshot supporting both ICANN and private domains (e.g. `github.io`, `azurewebsites.net`).
- **Advisory Role:** ML predictions in later phases are strictly advisory and never exonerate a suspicious finding or override confirmed PhishTank matches (`PT-001`).

---

## 2. Public Suffix List (PSL) Snapshot Metadata
- **Source:** [Mozilla Public Suffix List](https://publicsuffix.org/list/public_suffix_list.dat)
- **Snapshot Version:** `2026-01-15` (version-pinned offline file)
- **File Location:** `ml/data/psl/public_suffix_list.dat`
- **License:** Mozilla Public License 2.0 (MPL-2.0)
- **Private Suffix Support:** Enabled (ensures multi-tenant platform subdomains like `tenant.github.io` and `app.azurewebsites.net` are treated as distinct registered domains).

---

## 3. 32-Feature Extraction Schema

The extractor (`ml/src/features/extractor.py`) computes 32 deterministic features defined in `ml/src/features/schema.py`:

| # | Feature Name | Type | Description |
|---|---|---|---|
| 1 | `url_length` | int | Total character count of raw URL |
| 2 | `hostname_length` | int | Character count of hostname |
| 3 | `path_length` | int | Character count of path |
| 4 | `query_length` | int | Character count of query string |
| 5 | `fragment_length` | int | Character count of fragment |
| 6 | `subdomain_count` | int | Number of subdomains prior to registered domain |
| 7 | `path_depth` | int | Number of path segments separated by `/` |
| 8 | `query_param_count` | int | Number of query parameter keys |
| 9 | `num_dots` | int | Count of `.` in raw URL |
| 10 | `num_hyphens` | int | Count of `-` in raw URL |
| 11 | `num_underscores` | int | Count of `_` in raw URL |
| 12 | `num_slashes` | int | Count of `/` in raw URL |
| 13 | `num_questionmarks` | int | Count of `?` in raw URL |
| 14 | `num_equals` | int | Count of `=` in raw URL |
| 15 | `num_at_symbols` | int | Count of `@` in raw URL |
| 16 | `num_percent` | int | Count of `%` in raw URL |
| 17 | `num_exclamation` | int | Count of `!` in raw URL |
| 18 | `num_tildes` | int | Count of `~` in raw URL |
| 19 | `digit_ratio_url` | float | Digits in URL / `url_length` |
| 20 | `digit_ratio_hostname` | float | Digits in hostname / `hostname_length` |
| 21 | `uppercase_ratio_path` | float | Uppercase letters in path / `path_length` |
| 22 | `is_raw_ip` | int | `1` if host is IPv4 or IPv6 literal, else `0` |
| 23 | `is_punycode` | int | `1` if hostname contains `xn--`, else `0` |
| 24 | `has_port` | int | `1` if non-standard port (not 80/443), else `0` |
| 25 | `is_https` | int | `1` if scheme is `https`, else `0` |
| 26 | `hostname_entropy` | float | Shannon entropy of hostname |
| 27 | `path_entropy` | float | Shannon entropy of path |
| 28 | `query_entropy` | float | Shannon entropy of query string |
| 29 | `suspicious_keyword_count` | int | Count of sensitive tokens (login, verify, bank, auth, etc.) |
| 30 | `has_brand_keyword` | int | `1` if target brand is in subdomain/path but not registered domain |
| 31 | `is_shortener` | int | `1` if domain matches known URL shortening services |
| 32 | `is_suspicious_tld` | int | `1` if TLD matches known high-abuse registrars |

---

## 4. Setup and Testing

### Running Tests
Execute the ML test suite from the repository root:

```bash
# On Linux / macOS:
PYTHONPATH=. pytest -v ml/tests

# On Windows (PowerShell):
$env:PYTHONPATH="."
apps\api\.venv\Scripts\pytest -v ml/tests
```

### Running Characterization Benchmark
Execute the latency benchmark over 1,000 diverse synthetic URLs:

```bash
# On Windows (PowerShell):
$env:PYTHONPATH="."
apps\api\.venv\Scripts\python ml/src/benchmark.py
```

Benchmark output is saved to `ml/artifacts/benchmark_report.json`.

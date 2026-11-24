"""Comprehensive unit tests for offline 32-feature URL extractor."""

import math
import socket
from urllib.parse import urlsplit

import pytest

from ml.src.features.extractor import URLExtractor, calculate_entropy, extract_url_features
from ml.src.features.schema import FEATURE_NAMES, FEATURE_TYPES, URLFeatures

# 35 Diverse URL Test Cases Covering All Requirements:
# 1. Normal benign URLs
# 2. Malformed URLs (empty, null byte, space, garbage)
# 3. IPv4 address literals (standard, with port, with path)
# 4. IPv6 address literals (bracketed, with port)
# 5. IDN and Punycode (xn--)
# 6. Unusual / non-standard ports (:8080, :8443, :3000, :21)
# 7. HTML entities in query string (&amp;, &#39;)
# 8. Encoded characters (%20, %2e%2e, %3D)
# 9. Empty paths
# 10. Long query strings and deep paths
# 11. URLs with fragments (#login, #victim@example.com)
# 12. Brand lookalikes and multi-tenant subdomains
# 13. URL shorteners (bit.ly, tinyurl.com)
# 14. Suspicious TLDs (.xyz, .top, .tk, .cfd)

DIVERSE_TEST_CASES = [
    # Normal benign URLs
    "https://www.google.com/search?q=mailtrace",
    "http://example.com/",
    "https://docs.python.org/3/library/urllib.parse.html",
    "https://en.wikipedia.org/wiki/Phishing",
    "https://github.com/torvalds/linux/commit/1234567890abcdef",
    # Malformed & Edge-case inputs
    "",
    "   ",
    "\x00https://malformed.test\x00",
    "not-a-valid-url-at-all",
    "http://",
    "https://.",
    # IPv4 literals
    "http://192.168.1.1/",
    "http://10.0.0.1:8080/admin/login.php",
    "https://127.0.0.1/verify?id=99",
    # IPv6 literals
    "http://[2001:db8::1]/",
    "https://[2001:db8:85a3::8a2e:370:7334]:8443/secure",
    # IDN & Punycode
    "https://xn--e1afmkfd.xn--p1ai/",
    "http://xn--pple-43d.com/login",
    # Unusual & non-standard ports
    "http://example.test:8080/portal",
    "https://auth.server.test:8443/oauth/token",
    "http://legacy.test:21/ftp/download",
    "http://dev.test:3000/api/v1/health",
    # HTML entities in query strings
    "https://portal.test/check.php?uid=user@test.com&amp;action=verify&amp;code=123",
    "https://phish.test/index.php?client=10&quot;&amp;target=bank",
    # Percent-encoded characters & Obfuscation
    "https://target.test/path%20with%20spaces/file%2Ehtml",
    "https://evilsite.test/%2e%2e/%2e%2e/etc/passwd",
    "http://login.test/%3Fuser%3Dadmin%26pass%3Dsecret",
    # Empty path & Root variations
    "https://example.com",
    "http://sub.domain.test",
    # Long query strings & deep paths
    "https://tracking.analytics.test/v1/event/collect/user/profile/activity/details?id=1234567890&token=abcdef123456&ref=email_campaign_2026_spring&source=newsletter&medium=cpc&campaign=security_alert",
    # Fragments (SPA phishing kits & email tokens)
    "https://storage.googleapis.com/phish-bucket/index.html#victim.user@corporate.com",
    "https://cloud-portal.test/login#step=2&user=admin",
    # Brand lookalikes & impersonation
    "http://paypal.account-verification-alert.test/signin",
    "https://microsoft.online-security-update.xyz/login.aspx",
    "http://apple.support-id-check.com/appleid",
    # Legitimate brand URLs (should NOT trigger has_brand_keyword)
    "https://www.paypal.com/signin",
    "https://login.microsoftonline.com/common/oauth2/authorize",
    # URL shorteners
    "https://bit.ly/3xY9z0A",
    "http://tinyurl.com/secure-banking-update",
    "https://t.co/abc123XYZ",
    # Suspicious / Free TLDs
    "http://verify-bank-card.tk/login",
    "https://free-crypto-giveaway.top/claim",
    "http://account-update-notice.xyz/auth",
    "https://invoice-download-service.cfd/docs/invoice.pdf",
    # Multi-tenant private suffix domains
    "https://attacker-payload.github.io/login-clone/",
    "https://phish-site.firebaseapp.com/auth.html",
]


@pytest.mark.parametrize("url_str", DIVERSE_TEST_CASES)
def test_all_32_features_returned_and_typed(url_str: str):
    """Verify that every test URL returns all 32 features matching schema and types."""
    features = extract_url_features(url_str)

    # 1. Check container is instance of URLFeatures
    assert isinstance(features, URLFeatures)

    # 2. Check feature names and ordering match schema exactly
    as_dict = features.to_dict()
    assert tuple(as_dict.keys()) == FEATURE_NAMES
    assert len(as_dict) == 32

    vector = features.to_vector()
    assert len(vector) == 32

    # 3. Check every feature has the expected type and non-null value
    features.validate()
    for name, expected_type in FEATURE_TYPES.items():
        val = as_dict[name]
        assert isinstance(val, expected_type), f"Feature {name} value {val} is not {expected_type}"


def test_repeated_extraction_is_deterministic():
    """Verify that repeated extractions on the same URL produce bit-for-bit identical outputs."""
    url = "https://paypal.secure-banking.top:8443/auth/Login?uid=test@corp.com&amp;ref=mail#step2"
    first = extract_url_features(url)
    second = extract_url_features(url)
    third = extract_url_features(url)

    assert first.to_dict() == second.to_dict()
    assert second.to_dict() == third.to_dict()
    assert first.to_vector() == third.to_vector()


def test_zero_network_calls_during_extraction(monkeypatch):
    """Verify strictly offline behavior: attempting any socket connection raises an error."""

    def forbidden_socket(*args, **kwargs):
        raise AssertionError("Network socket creation is strictly forbidden in URLExtractor!")

    monkeypatch.setattr(socket, "socket", forbidden_socket)

    for url in DIVERSE_TEST_CASES[:15]:
        res = extract_url_features(url)
        assert res.url_length >= 0


def test_ipv4_and_ipv6_raw_ip_feature():
    ipv4_res = extract_url_features("http://192.168.1.100:8080/login")
    assert ipv4_res.is_raw_ip == 1
    assert ipv4_res.has_port == 1

    ipv6_res = extract_url_features("http://[2001:db8::1]/path")
    assert ipv6_res.is_raw_ip == 1

    domain_res = extract_url_features("https://example.com/path")
    assert domain_res.is_raw_ip == 0


def test_punycode_detection():
    puny_res = extract_url_features("https://xn--pple-43d.com/login")
    assert puny_res.is_punycode == 1

    normal_res = extract_url_features("https://apple.com/login")
    assert normal_res.is_punycode == 0


def test_suspicious_tld_detection():
    top_res = extract_url_features("http://evil-banking.top/login")
    assert top_res.is_suspicious_tld == 1

    xyz_res = extract_url_features("http://crypto-claim.xyz/wallet")
    assert xyz_res.is_suspicious_tld == 1

    com_res = extract_url_features("http://safe-site.com/about")
    assert com_res.is_suspicious_tld == 0


def test_url_shortener_detection():
    bitly_res = extract_url_features("https://bit.ly/3xY9z0A")
    assert bitly_res.is_shortener == 1

    tiny_res = extract_url_features("http://tinyurl.com/login-check")
    assert tiny_res.is_shortener == 1

    normal_res = extract_url_features("https://news.ycombinator.com/item?id=1")
    assert normal_res.is_shortener == 0


def test_brand_keyword_impersonation():
    # Brand in subdomain, but registered domain is NOT paypal
    spoof_res = extract_url_features("http://paypal.account-verify.xyz/login")
    assert spoof_res.has_brand_keyword == 1

    # Brand in path, but registered domain is NOT microsoft
    spoof_path = extract_url_features("https://evil-host.test/microsoft/login.php")
    assert spoof_path.has_brand_keyword == 1

    # Legitimate brand domain: registered domain IS paypal.com
    legit_paypal = extract_url_features("https://www.paypal.com/signin")
    assert legit_paypal.has_brand_keyword == 0

    # Legitimate brand domain: registered domain IS microsoft.com
    legit_msft = extract_url_features("https://login.microsoft.com/oauth")
    assert legit_msft.has_brand_keyword == 0


def test_suspicious_keyword_counting():
    url = "https://attacker.test/secure/banking/verify/login.php?confirm_password=1"
    res = extract_url_features(url)
    # keywords present: secure, banking, verify, login, confirm, password
    assert res.suspicious_keyword_count >= 4


def test_shannon_entropy_calculation():
    # Empty string entropy is 0.0
    assert calculate_entropy("") == 0.0

    # Uniform character entropy is 0.0
    assert calculate_entropy("aaaaaaa") == 0.0

    # 4 distinct characters equally distributed: entropy = log2(4) = 2.0
    assert calculate_entropy("abcd") == 2.0

    # High randomness DGA string vs normal string
    dga_entropy = calculate_entropy("qx7v9z2b8m4w1p")
    normal_entropy = calculate_entropy("google")
    assert dga_entropy > normal_entropy

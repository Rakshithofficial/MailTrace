"""Unit tests for conservative URL normalization."""

from ml.src.normalization import normalize_url


def test_empty_and_whitespace_url():
    result = normalize_url("   ")
    assert result.is_valid is False
    assert result.normalized_url == ""
    assert result.hostname == ""


def test_null_bytes_and_controls_stripped():
    raw = "  \x00https://example.com/login\x00  "
    result = normalize_url(raw)
    assert result.is_valid is True
    assert result.normalized_url == "https://example.com/login"
    assert result.raw_url == raw


def test_scheme_and_hostname_lowercased():
    result = normalize_url("HTTPS://SECURE.EXAMPLE.COM/PATH")
    assert result.scheme == "https"
    assert result.hostname == "secure.example.com"
    # Path casing MUST be preserved
    assert result.path == "/PATH"


def test_trailing_dot_removed_from_hostname():
    result = normalize_url("http://example.com./index.html")
    assert result.hostname == "example.com"
    assert "example.com." not in result.normalized_url


def test_default_ports_omitted():
    http_res = normalize_url("http://example.com:80/home")
    assert http_res.port == 80
    assert ":80" not in http_res.netloc
    assert http_res.normalized_url == "http://example.com/home"

    https_res = normalize_url("https://example.com:443/login")
    assert https_res.port == 443
    assert ":443" not in https_res.netloc
    assert https_res.normalized_url == "https://example.com/login"


def test_non_default_ports_retained():
    res = normalize_url("https://example.com:8443/auth")
    assert res.port == 8443
    assert ":8443" in res.netloc
    assert res.normalized_url == "https://example.com:8443/auth"


def test_path_casing_preserved():
    res = normalize_url("https://bank.test/OnlineBanking/ValidateUser")
    assert res.path == "/OnlineBanking/ValidateUser"
    assert "OnlineBanking" in res.normalized_url


def test_query_casing_and_encoding_preserved():
    res = normalize_url("https://bank.test/login?Token=AbCdEf123&ReturnUrl=%2Fdashboard")
    assert res.query == "Token=AbCdEf123&ReturnUrl=%2Fdashboard"
    assert "%2Fdashboard" in res.normalized_url
    assert "Token=AbCdEf123" in res.normalized_url


def test_html_entities_in_query_unescaped():
    res = normalize_url("https://example.test/page.php?user=alice&amp;action=verify&amp;id=10")
    assert "&amp;" not in res.query
    assert "&amp;" not in res.normalized_url
    assert "user=alice&action=verify&id=10" in res.query


def test_fragment_preserved():
    res = normalize_url("https://spa.test/app#user@victim.com")
    assert res.fragment == "user@victim.com"
    assert res.normalized_url == "https://spa.test/app#user@victim.com"


def test_userinfo_preserved():
    res = normalize_url("http://admin:secret@malicious.test/path")
    assert "admin:secret@" in res.netloc
    assert res.hostname == "malicious.test"


def test_ipv6_bracketed_host():
    res = normalize_url("http://[2001:db8::1]:8080/index")
    assert res.hostname == "2001:db8::1"
    assert res.port == 8080
    assert "[2001:db8::1]:8080" in res.netloc

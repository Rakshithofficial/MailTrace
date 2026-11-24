"""Unit tests for offline Public Suffix List parsing with private suffix support."""

from ml.src.psl import get_psl


def test_standard_gtld():
    psl = get_psl()
    parts = psl.extract("mail.google.com")
    assert parts.suffix == "com"
    assert parts.registered_domain == "google.com"
    assert parts.subdomain == "mail"
    assert parts.is_ip is False


def test_multi_part_cctld():
    psl = get_psl()
    parts = psl.extract("portal.secure.bank.co.uk")
    assert parts.suffix == "co.uk"
    assert parts.registered_domain == "bank.co.uk"
    assert parts.subdomain == "portal.secure"
    assert parts.is_ip is False


def test_exact_cctld_boundary():
    psl = get_psl()
    parts = psl.extract("bbc.co.uk")
    assert parts.suffix == "co.uk"
    assert parts.registered_domain == "bbc.co.uk"
    assert parts.subdomain == ""


def test_private_suffix_github_io():
    psl = get_psl()
    # With private suffix support enabled (default)
    parts_priv = psl.extract("my-project.github.io", include_private=True)
    assert parts_priv.suffix == "github.io"
    assert parts_priv.registered_domain == "my-project.github.io"
    assert parts_priv.subdomain == ""

    # With private suffix disabled, github.io is treated as registered domain under .io
    parts_icann = psl.extract("my-project.github.io", include_private=False)
    assert parts_icann.suffix == "io"
    assert parts_icann.registered_domain == "github.io"
    assert parts_icann.subdomain == "my-project"


def test_private_suffix_subdomain():
    psl = get_psl()
    parts = psl.extract("staging.api.my-app.azurewebsites.net")
    assert parts.suffix == "azurewebsites.net"
    assert parts.registered_domain == "my-app.azurewebsites.net"
    assert parts.subdomain == "staging.api"


def test_wildcard_rule():
    psl = get_psl()
    # *.jp rule: any label under .jp is a public suffix (e.g. hokkaido.jp)
    parts = psl.extract("pref.hokkaido.jp")
    assert parts.suffix == "hokkaido.jp"
    assert parts.registered_domain == "pref.hokkaido.jp"
    assert parts.subdomain == ""


def test_exception_rule_kawasaki():
    psl = get_psl()
    # !city.kawasaki.jp exception rule
    parts = psl.extract("city.kawasaki.jp")
    # Because of exception, suffix is kawasaki.jp and registered_domain is city.kawasaki.jp
    assert parts.registered_domain == "city.kawasaki.jp"


def test_ipv4_literal():
    psl = get_psl()
    parts = psl.extract("192.168.1.100")
    assert parts.is_ip is True
    assert parts.registered_domain == "192.168.1.100"
    assert parts.subdomain == ""
    assert parts.suffix == ""


def test_ipv6_literal():
    psl = get_psl()
    parts = psl.extract("[2001:db8::1]")
    assert parts.is_ip is True
    assert parts.registered_domain == "[2001:db8::1]"
    assert parts.subdomain == ""


def test_single_label_host():
    psl = get_psl()
    parts = psl.extract("localhost")
    assert parts.is_ip is False
    assert parts.registered_domain == "localhost"
    assert parts.subdomain == ""


def test_case_insensitivity():
    psl = get_psl()
    parts = psl.extract("SECURE.LOGIN.AMAZON.COM.")
    assert parts.suffix == "com"
    assert parts.registered_domain == "amazon.com"
    assert parts.subdomain == "secure.login"

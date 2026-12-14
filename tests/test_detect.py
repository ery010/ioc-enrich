"""Tests for ioc_enrich.detect."""

import io

import pytest

from ioc_enrich.detect import classify, detect, is_internal_ip, normalize, parse_lines, refang
from ioc_enrich.models import Indicator, IndicatorType

# EICAR hashes
MD5 = "44d88612fea8a8f36de82e1278abb02f"
SHA1 = "3395856ce81f2b7382dee72602f798b642f14140"
SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"

# ---------- refang ----------

@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("evil[.]com", "evil.com"),
        ("evil(.)com", "evil.com"),
        ("evil{.}com", "evil.com"),
        ("evil[dot]com", "evil.com"),
        ("evil[DOT]com", "evil.com"),
        ("evil[ . ]com", "evil.com"),
        ("hxxp://evil[.]com", "http://evil.com"),
        ("HXXPS://evil[.]com/x", "https://evil.com/x"),
        ("http[:]//evil[.]com", "http://evil.com"),
        ("user[@]evil.com", "user@evil.com"),
        ("185.220.101[.]4", "185.220.101.4"),
        ("  evil[.]com", "evil.com")

    ]
)
def test_refang(raw, expected):
    assert refang(raw) == expected
"""Indicator detection: clean, refang, classify, and normalize raw input.

Converts raw strings from the CLI or file into Indicator objects.
"""

import ipaddress
import re
from collections.abc import Iterable
from urllib.parse import urlparse

from ioc_enrich.models import Indicator, IndicatorType

# Regex common patterns
SCHEME_RE = re.compile(r"\bhxxp(s?)\b", re.IGNORECASE)
DOT_RE = re.compile(r"[\[\({]\s*(?:\.|dot)\s*[\]\)\}]", re.IGNORECASE)
COLON_RE = re.compile(r"[\[\({]\s*(?::|colon)\s*[\]\)\}]", re.IGNORECASE)
AT_RE = re.compile(r"[\[\({]\s*(?:@|at)\s*[\]\)\}]", re.IGNORECASE)

# Classification patterns
HEX_RE = re.compile(r"[0-9a-f]+", re.IGNORECASE)
URL_SCHEMES = {"https", "http"}
HASH_TYPES = {32: IndicatorType.MD5, 40: IndicatorType.SHA1, 64: IndicatorType.SHA256}
DOMAIN_RE = re.compile(r"(?:(?!-)[a-z0-9-]{1,63}(?<!-)\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})",
                       re.IGNORECASE)

def refang(raw: str) -> str:
    """Restore a defanged indicator into its original form.

    Handles bracketed dots, colons, and @ symbols in 
    any bracket style and hxxp(s) schemes.

    Args:
        raw: The indicator input in its raw form.

    Returns:
        The refanged string.
    """
    raw = raw.strip()
    raw = SCHEME_RE.sub(lambda m: "http" + m.group(1).lower(), raw)     # hxxps -> https
    raw = DOT_RE.sub(".", raw)                                          # [.] (.) {.} [dot] [ . ] -> .
    raw = COLON_RE.sub(":", raw)                                        # [:] (:) {:} [colon] -> :
    raw = AT_RE.sub("@", raw)                                           # [@] (@) {@} [at] -> @
    return raw

def classify(value: str) -> IndicatorType:
    """Determine the indicator type of a refanged value.

    Applies checks from most to least specific: IP address, URL, hash, then domain.

    Args:
        value: Refanged indicator string.

    Returns:
        The matching IndicatorType (UNKNOWN if no matches).
    """
    # 1. IP Addresses (IPv4 & IPv6)
    try:
        ip_obj = ipaddress.ip_address(value)
        return IndicatorType.IPV4 if ip_obj.version == 4 else IndicatorType.IPV6
    except ValueError:
        pass

    # 2. URL
    url_obj = urlparse(value)
    if url_obj.scheme in URL_SCHEMES and url_obj.hostname:
        return IndicatorType.URL

    # 3. Hash
    if HEX_RE.fullmatch(value):
        hash_type = HASH_TYPES.get(len(value))
        if hash_type:
            return hash_type

    # 4. Domain
    if DOMAIN_RE.fullmatch(value):
        return IndicatorType.DOMAIN

    return IndicatorType.UNKNOWN

def is_internal_ip(value: str) -> bool:
    """Check if an IP address is not publicly routable.

    Covers private, loopback (localhost), link-local
    and carrier-grade NAT.

    Args:
        value: A valid IPv4 or IPv6 string.

    Returns:
        True if address is not globally routable.
    """
    return not ipaddress.ip_address(value).is_global

def normalize(value: str, ind_type: IndicatorType) -> str:
    """Convert a value into its canonical form for its type.

    Lowercased domains and hashes, IPs in standard notation,
    scheme and host lowercased in URLs.

    Args:
        value: A refanged indicator string.
        ind_type: The type returned by classify().

    Returns:
        The canonical form of the value.
    """
    if ind_type in {IndicatorType.DOMAIN, IndicatorType.MD5,
                    IndicatorType.SHA1, IndicatorType.SHA256}:
        return value.lower()

    if ind_type in {IndicatorType.IPV4, IndicatorType.IPV6}:
        return str(ipaddress.ip_address(value))

    if ind_type == IndicatorType.URL:
        url_obj = urlparse(value)
        url_obj = url_obj._replace(scheme=url_obj.scheme.lower(), netloc=url_obj.netloc.lower())
        return url_obj.geturl()

    return value

def detect(raw: str) -> Indicator | None:
    """Convert a raw input line into an Indicator.

    Runs the full pipeline: strip, skip blanks and comments, refang,
    classify, normalize, and flag internal IPs.

    Args:
        raw: One line of user input.

    Returns:
        An Indicator or None if blank or comment.
    """
    stripped = raw.strip()

    # Return None if empty string or is a comment (starts with #)
    if not stripped or stripped.startswith("#"):
        return None

    refanged = refang(stripped)
    ind_type = classify(refanged)
    normalized = normalize(refanged, ind_type)
    is_internal = ind_type in {IndicatorType.IPV4, IndicatorType.IPV6} and is_internal_ip(normalized)

    return Indicator(value=normalized, type=ind_type, is_internal=is_internal)


def parse_lines(lines: Iterable[str]) -> list[Indicator]:
    """Detect indicators across multiple input lines.

    Skip blank lines and comments, remove duplicates while
    keeping the order of first appearance.

    Args:
        lines: An iterable of strings (list or open file).

    Returns:
        A list of unique Indicators.
    """

    seen: set[Indicator] = set()
    indicators: list[Indicator] = []
    for line in lines:
        ind = detect(line)
        if ind is None or ind in seen:
            continue
        seen.add(ind)
        indicators.append(ind)

    return indicators
        
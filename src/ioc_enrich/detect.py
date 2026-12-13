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
    raw = raw.strip()
    raw = SCHEME_RE.sub(lambda m: "http" + m.group(1).lower(), raw)     # hxxps -> https
    raw = DOT_RE.sub(".", raw)                                          # [.] (.) {.} [dot] [ . ] -> .
    raw = COLON_RE.sub(":", raw)                                        # [:] (:) {:} [colon] -> :
    raw = AT_RE.sub("@", raw)                                           # [@] (@) {@} [at] -> @
    return raw

def classify(value: str) -> IndicatorType:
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
    return not ipaddress.ip_address(value).is_global

def detect(raw: str) -> Indicator | None: ...

def parse_lines(lines: Iterable[str]) -> list[Indicator]: ...
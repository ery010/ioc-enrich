import ipaddress
import re
from collections.abc import Iterable

from ioc_enrich.models import Indicator, IndicatorType

# Regex common patterns
SCHEME_RE = re.compile(r"\bhxxp(s?)\b", re.IGNORECASE)
DOT_RE = re.compile(r"[\[\({]\s*(?:\.|dot)\s*[\]\)\}]", re.IGNORECASE)
COLON_RE = re.compile(r"[\[\({]\s*(?::|colon)\s*[\]\)\}]", re.IGNORECASE)
AT_RE = re.compile(r"[\[\({]\s*(?:@|at)\s*[\]\)\}]", re.IGNORECASE)

def refang(raw: str) -> str:
    raw = raw.strip()
    raw = SCHEME_RE.sub(r"http\1", raw)     # hxxps -> https
    raw = DOT_RE.sub(".", raw)              # [.] (.) {.} [dot] [ . ] -> .
    raw = COLON_RE.sub(":", raw)            # [:] (:) {:} [colon] -> :
    raw = AT_RE.sub("@", raw)               # [@] (@) {@} [at] -> @
    return raw

def classify(value: str) -> IndicatorType:
    if not value:
        return IndicatorType.UNKNOWN

    # 1. IP Addresses (IPv4 & IPv6)
    try:
        ip_obj = ipaddress.ip_address(value)
        ip_type = "ipv4" if ip_obj.version == 4 else "ipv6"
        scope = "private" if ip_obj.is_private else "public"

    except ValueError:
        pass

def is_internal_ip(value: str) -> bool: ...

def detect(raw: str) -> Indicator | None: ...

def parse_lines(lines: Iterable[str]) -> list[Indicator]: ...
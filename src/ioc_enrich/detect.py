from collections.abc import Iterable
import re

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

def classify(value: str) -> IndicatorType: ...

def is_internal_ip(value: str) -> bool: ...

def detect(raw: str) -> Indicator | None: ...

def parse_lines(lines: Iterable[str]) -> list[Indicator]: ...
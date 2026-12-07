from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum


class IndicatorType(StrEnum):
    IPV4 = "ipv4"
    IPV6 = "ipv6"
    DOMAIN = "domain"
    URL = "url"
    MD5 = "md5"
    SHA1 = "sha1"
    SHA256 = "sha256"
    UNKNOWN = "unknown"


class Verdict(StrEnum):
    MALICIOUS = "malicious"
    SUSPICIOUS = "suspicious"
    BENIGN = "benign"
    UNKNOWN = "unknown"


class Risk(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class Indicator:
    value: str
    type: IndicatorType
    is_internal: bool = False


@dataclass
class SourceResult:
    source: str
    indicator: Indicator
    verdict: Verdict
    score: float | None
    details: dict = field(default_factory=dict)
    fetched_at: datetime | None = None
    error: str | None = None


@dataclass
class Assessment:
    indicator: Indicator
    score: float | None
    risk: Risk
    confidence: float
    disagreement: bool
    results: list[SourceResult]
    explanation: list[str]
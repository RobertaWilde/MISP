"""Deterministic confidence decay and conflict resolution for IOC pipelines."""

from __future__ import annotations

import dataclasses
import logging
import math
import re
import threading
import time
from collections import OrderedDict, deque
from dataclasses import dataclass
from datetime import date, datetime, timezone
from collections.abc import Callable, Iterable, Mapping, Sequence
from typing import Any

logger = logging.getLogger("intelligence_confidence")

SECONDS_PER_DAY = 86_400.0
_MISSING = object()


class ConfidenceDecayError(ValueError):
    """Base class for confidence component errors."""


class ConfigurationError(ConfidenceDecayError):
    """Raised when the engine configuration is invalid."""


class _RejectionError(Exception):
    def __init__(self, code: str, message: str, field_name: str = "record") -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.field_name = field_name


@dataclass(frozen=True)
class DecayConfig:
    lifetime_days: float = 365.0
    decay_speed: float = 1.0
    default_confidence: float = 1.0
    alert_threshold: float = 0.5
    critical_threshold: float = 0.8
    high_threshold: float = 0.6
    medium_threshold: float = 0.35
    missing_time_age_days: float = 180.0
    future_tolerance_seconds: float = 0.0
    conflict_penalty: float = 0.2
    cache_max_entries: int = 4096
    cache_time_resolution_seconds: float = 1.0
    default_source_trust: float = 0.5
    require_registered_sources: bool = False
    allow_self_reported_trust: bool = False
    max_rejection_events: int = 256

    def __post_init__(self) -> None:
        _require_finite_positive(self.lifetime_days, "lifetime_days")
        _require_finite_positive(self.decay_speed, "decay_speed")
        _require_unit_interval(self.default_confidence, "default_confidence")
        _require_unit_interval(self.alert_threshold, "alert_threshold")
        _require_unit_interval(self.critical_threshold, "critical_threshold")
        _require_unit_interval(self.high_threshold, "high_threshold")
        _require_unit_interval(self.medium_threshold, "medium_threshold")
        if not 0.0 <= self.medium_threshold <= self.high_threshold <= self.critical_threshold <= 1.0:
            raise ConfigurationError("Alert thresholds must satisfy medium <= high <= critical.")
        if not math.isfinite(self.missing_time_age_days) or self.missing_time_age_days < 0:
            raise ConfigurationError("missing_time_age_days must be a non-negative finite number.")
        if not math.isfinite(self.future_tolerance_seconds) or self.future_tolerance_seconds < 0:
            raise ConfigurationError("future_tolerance_seconds must be non-negative.")
        _require_unit_interval(self.conflict_penalty, "conflict_penalty")
        if isinstance(self.cache_max_entries, bool) or not isinstance(self.cache_max_entries, int) or self.cache_max_entries < 0:
            raise ConfigurationError("cache_max_entries must be a non-negative integer.")
        if not math.isfinite(self.cache_time_resolution_seconds) or self.cache_time_resolution_seconds < 0:
            raise ConfigurationError("cache_time_resolution_seconds must be non-negative.")
        _require_unit_interval(self.default_source_trust, "default_source_trust")
        if isinstance(self.max_rejection_events, bool) or not isinstance(self.max_rejection_events, int) or self.max_rejection_events < 0:
            raise ConfigurationError("max_rejection_events must be a non-negative integer.")

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)

    @classmethod
    def from_misp_parameters(cls, parameters: Mapping[str, Any], **overrides: Any) -> "DecayConfig":
        params = dict(parameters)
        if "lifetime" not in params:
            raise ConfigurationError("MISP decaying model parameters require lifetime.")
        mapped: dict[str, Any] = {
            "lifetime_days": float(params["lifetime"]),
            "decay_speed": float(params.get("decay_speed", 1.0)),
        }
        threshold = params.get("threshold")
        if threshold is not None:
            mapped["alert_threshold"] = clamp_unit(float(threshold) / 100.0)
        mapped.update(overrides)
        return cls(**mapped)


@dataclass(frozen=True)
class SourceTrust:
    trust: float = 0.5
    verified: bool = True
    enabled: bool = True

    def __post_init__(self) -> None:
        _require_unit_interval(self.trust, "source trust")


@dataclass(frozen=True)
class Rejection:
    code: str
    message: str
    ioc_key: str = ""
    source_id: str | None = None
    field_name: str = "record"
    at: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclass(frozen=True)
class ConfidenceResult:
    accepted: bool = True
    ioc_key: str = ""
    confidence: float = 0.0
    confidence_percent: float = 0.0
    verdict: str = "malicious"
    polarity: int = 1
    action: str = "alert"
    alert_level: str = "medium"
    alert: bool = False
    time_state: str = "new"
    age_seconds: float | None = None
    assumed_age_seconds: float | None = None
    lifetime_seconds: float = 0.0
    source_id: str | None = None
    source_trust: float = 0.0
    conflict: bool = False
    report_count: int = 1
    accepted_report_count: int = 1
    report_weight: float = 1.0
    rejection_code: str | None = None
    rejection_reason: str | None = None
    warnings: tuple[str, ...] = ()
    reasons: tuple[str, ...] = ()
    rejection_details: tuple[Rejection, ...] = ()
    evaluated_at: float = 0.0

    @classmethod
    def rejected(
        cls,
        *,
        code: str,
        message: str,
        ioc_key: str = "",
        source_id: str | None = None,
        evaluated_at: float = 0.0,
        warnings: Sequence[str] = (),
        rejection_details: Sequence[Rejection] = (),
    ) -> "ConfidenceResult":
        return cls(
            accepted=False,
            ioc_key=ioc_key,
            confidence=0.0,
            confidence_percent=0.0,
            verdict="rejected",
            polarity=0,
            action="reject",
            alert_level="rejected",
            alert=False,
            time_state="rejected",
            source_id=source_id,
            rejection_code=code,
            rejection_reason=message,
            warnings=tuple(warnings),
            rejection_details=tuple(rejection_details),
            evaluated_at=evaluated_at,
        )

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclass(frozen=True)
class BatchEvaluation:
    results: tuple[ConfidenceResult, ...]

    @property
    def accepted(self) -> tuple[ConfidenceResult, ...]:
        return tuple(result for result in self.results if result.accepted)

    @property
    def rejected(self) -> tuple[ConfidenceResult, ...]:
        return tuple(result for result in self.results if not result.accepted)

    def to_dict(self) -> dict[str, Any]:
        return {
            "count": len(self.results),
            "accepted_count": len(self.accepted),
            "rejected_count": len(self.rejected),
            "results": [result.to_dict() for result in self.results],
        }


@dataclass(frozen=True)
class _NormalizedIntel:
    ioc_key: str
    confidence: float
    source_id: str | None
    source_trust: float
    anchor: float | None
    lifetime_seconds: float
    expiry: float | None
    polarity: int
    report_weight: float
    warnings: tuple[str, ...]
    reasons: tuple[str, ...]

    def cache_fingerprint(self) -> tuple[Any, ...]:
        return (
            self.ioc_key,
            self.confidence,
            self.source_id,
            self.source_trust,
            self.anchor,
            self.lifetime_seconds,
            self.expiry,
            self.polarity,
            self.report_weight,
            self.warnings,
            self.reasons,
        )


class _BoundedLRU:
    def __init__(self, max_entries: int) -> None:
        self.max_entries = max_entries
        self._entries: OrderedDict[Any, ConfidenceResult] = OrderedDict()
        self._lock = threading.Lock()
        self.hits = 0
        self.misses = 0
        self.evictions = 0

    def get(self, key: Any) -> ConfidenceResult | None:
        if self.max_entries == 0:
            with self._lock:
                self.misses += 1
            return None
        with self._lock:
            value = self._entries.get(key)
            if value is None:
                self.misses += 1
                return None
            self._entries.move_to_end(key)
            self.hits += 1
            return value

    def set(self, key: Any, value: ConfidenceResult) -> None:
        if self.max_entries == 0:
            return
        with self._lock:
            self._entries[key] = value
            self._entries.move_to_end(key)
            while len(self._entries) > self.max_entries:
                self._entries.popitem(last=False)
                self.evictions += 1

    def size(self) -> int:
        with self._lock:
            return len(self._entries)

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()
            self.hits = 0
            self.misses = 0
            self.evictions = 0

    def stats(self) -> dict[str, int]:
        with self._lock:
            return {
                "entries": len(self._entries),
                "max_entries": self.max_entries,
                "hits": self.hits,
                "misses": self.misses,
                "evictions": self.evictions,
            }


def _require_finite_positive(value: float, name: str) -> None:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(float(value)) or value <= 0:
        raise ConfigurationError(f"{name} must be a finite positive number.")


def _require_unit_interval(value: float, name: str) -> None:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(float(value)) or not 0.0 <= float(value) <= 1.0:
        raise ConfigurationError(f"{name} must be a finite number between 0 and 1.")


def clamp_unit(value: float) -> float:
    return 0.0 if value < 0.0 else 1.0 if value > 1.0 else value


def decay_factor(ratio: float, decay_speed: float) -> float:
    if ratio <= 0.0:
        return 1.0
    if ratio >= 1.0:
        return 0.0
    if decay_speed == 1.0:
        return max(0.0, 1.0 - ratio)
    return max(0.0, 1.0 - ratio ** (1.0 / decay_speed))


def parse_timestamp(value: Any) -> float | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        parsed = value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
        return parsed.timestamp()
    if isinstance(value, date):
        return datetime(value.year, value.month, value.day, tzinfo=timezone.utc).timestamp()
    if isinstance(value, bool):
        raise _RejectionError("invalid_timestamp", "Boolean is not a valid timestamp.")
    if isinstance(value, (int, float)):
        number = float(value)
        if not math.isfinite(number):
            raise _RejectionError("invalid_timestamp", "Timestamp must be finite.")
        if abs(number) >= 10_000_000_000_000:
            number /= 1_000_000.0
        elif abs(number) >= 10_000_000_000:
            number /= 1_000.0
        return number
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        try:
            numeric = float(text)
            if math.isfinite(numeric):
                return parse_timestamp(numeric)
        except ValueError:
            pass
        iso_text = text[:-1] + "+00:00" if text.endswith("Z") else text
        try:
            parsed = datetime.fromisoformat(iso_text)
        except ValueError:
            parsed = None
            for fmt in (
                "%Y/%m/%d %H:%M:%S.%f",
                "%Y/%m/%d %H:%M:%S",
                "%Y-%m-%d %H:%M:%S.%f",
                "%Y-%m-%d %H:%M:%S",
                "%Y/%m/%d",
                "%Y-%m-%d",
            ):
                try:
                    parsed = datetime.strptime(text, fmt)
                    break
                except ValueError:
                    continue
            if parsed is None:
                raise _RejectionError("invalid_timestamp", f"Unparseable timestamp: {text[:80]}")
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.timestamp()
    raise _RejectionError("invalid_timestamp", f"Unsupported timestamp type: {type(value).__name__}")


_CONFIDENCE_LABELS = {
    "critical": 1.0,
    "highest": 1.0,
    "very-high": 0.95,
    "very_high": 0.95,
    "high": 0.8,
    "medium": 0.5,
    "moderate": 0.5,
    "low": 0.25,
    "very-low": 0.1,
    "very_low": 0.1,
    "none": 0.0,
    "unknown": 0.5,
}


def parse_confidence(value: Any) -> float:
    if value is None:
        return 1.0
    if isinstance(value, bool):
        return 1.0 if value else 0.0
    if isinstance(value, (int, float)):
        number = float(value)
        if not math.isfinite(number):
            raise _RejectionError("invalid_confidence", "Confidence must be finite.")
        if 0.0 <= number <= 1.0:
            return number
        if 1.0 < number <= 100.0:
            return number / 100.0
        raise _RejectionError("invalid_confidence", "Confidence must be in [0, 1] or [0, 100].")
    if isinstance(value, str):
        text = value.strip().lower()
        if not text:
            raise _RejectionError("invalid_confidence", "Confidence string is empty.")
        if text in _CONFIDENCE_LABELS:
            return _CONFIDENCE_LABELS[text]
        percent = text.endswith("%")
        numeric_text = text[:-1] if percent else text
        try:
            number = float(numeric_text)
        except ValueError:
            raise _RejectionError("invalid_confidence", f"Unparseable confidence: {value[:80]}")
        if not math.isfinite(number):
            raise _RejectionError("invalid_confidence", "Confidence must be finite.")
        if percent or number > 1.0:
            number /= 100.0
        return clamp_unit(number)
    raise _RejectionError("invalid_confidence", f"Unsupported confidence type: {type(value).__name__}")


_DURATION_RE = re.compile(r"^([+-]?(?:\d+(?:\.\d*)?|\.\d+))\s*([A-Za-z]*)$")
_DURATION_UNITS = {
    "": 1.0,
    "s": 1.0,
    "sec": 1.0,
    "secs": 1.0,
    "second": 1.0,
    "seconds": 1.0,
    "m": 60.0,
    "min": 60.0,
    "mins": 60.0,
    "minute": 60.0,
    "minutes": 60.0,
    "h": 3_600.0,
    "hr": 3_600.0,
    "hrs": 3_600.0,
    "hour": 3_600.0,
    "hours": 3_600.0,
    "d": SECONDS_PER_DAY,
    "day": SECONDS_PER_DAY,
    "days": SECONDS_PER_DAY,
}


def parse_duration_seconds(value: Any, *, default_unit: str = "seconds") -> float | None:
    if value is None:
        return None
    if isinstance(value, bool):
        raise _RejectionError("invalid_validity_period", "Boolean is not a validity period.")
    if isinstance(value, (int, float)):
        number = float(value)
        unit = default_unit
    elif isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        match = _DURATION_RE.match(text)
        if match is None:
            raise _RejectionError("invalid_validity_period", f"Unparseable validity period: {text[:80]}")
        number = float(match.group(1))
        unit = match.group(2).lower() or default_unit
    else:
        raise _RejectionError("invalid_validity_period", f"Unsupported validity type: {type(value).__name__}")
    if not math.isfinite(number) or number < 0:
        raise _RejectionError("invalid_validity_period", "Validity period must be non-negative.")
    factor = _DURATION_UNITS.get(unit)
    if factor is None:
        raise _RejectionError("invalid_validity_period", f"Unknown duration unit: {unit}")
    return number * factor


def _first_value(record: Mapping[str, Any], names: Sequence[str]) -> Any:
    for name in names:
        if name in record and record[name] is not None:
            return record[name]
    return _MISSING


def _mapping_from_value(value: Any) -> Mapping[str, Any]:
    if isinstance(value, Mapping):
        return value
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return dataclasses.asdict(value)
    if isinstance(value, str):
        return {"ioc": value}
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return {"ioc": value}
    raise _RejectionError("invalid_intel", "Intelligence input must be a mapping, IOC string, or number.")


def _canonical_ioc_key(value: Any, ioc_type: Any) -> str:
    key = str(value).strip()
    normalized_type = str(ioc_type or "").strip().lower()
    if normalized_type in {"domain", "hostname", "host", "dns", "url", "uri", "email", "mail"}:
        return key.lower()
    return key


def _is_false_flag(value: Any) -> bool:
    if isinstance(value, bool):
        return value is False
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value) == 0.0
    if isinstance(value, str):
        return value.strip().lower() in {"false", "0", "no", "invalid", "fail", "failed"}
    return False


_NEGATIVE_VERDICT_TOKENS = {
    "falsepositive", "benign", "whitelisted", "allowlisted", "revoked", "revoke",
    "expired", "negative", "nomatch", "clean", "safe", "nonmalicious", "notmalicious",
}
_POSITIVE_VERDICT_TOKENS = {
    "malicious", "truepositive", "confirmed", "active", "ioc", "indicator", "alert",
    "detected", "suspicious", "threat", "c2", "phishing", "malware", "positive",
}
_NEUTRAL_VERDICT_TOKENS = {"unknown", "unconfirmed", "neutral", "uncertain", "undetermined"}


def _normalize_verdict_text(value: Any) -> str:
    return re.sub(r"[^a-z0-9]+", "", str(value).strip().lower())


def _extract_polarity(record: Mapping[str, Any]) -> int:
    false_fields = (
        "is_false_positive", "false_positive", "falsepositive", "is_benign", "benign",
        "revoked", "is_revoked", "is_whitelisted", "whitelisted", "allowlisted",
        "signature_invalid", "source_forged",
    )
    for name in false_fields:
        if name in record and _is_false_flag(record[name]):
            return -1
    positive_fields = (
        "is_malicious", "malicious", "true_positive", "truepositive", "confirmed", "verified_ioc",
    )
    for name in positive_fields:
        if name in record and isinstance(record[name], bool) and record[name]:
            return 1
    verdict_fields = ("verdict", "disposition", "classification", "result", "label", "state", "status")
    for name in verdict_fields:
        value = record.get(name)
        if value is None or isinstance(value, Mapping):
            continue
        token = _normalize_verdict_text(value)
        if not token:
            continue
        if token in _NEGATIVE_VERDICT_TOKENS or any(item in token for item in _NEGATIVE_VERDICT_TOKENS):
            return -1
        if token in _NEUTRAL_VERDICT_TOKENS:
            return 0
        if token in _POSITIVE_VERDICT_TOKENS or any(item in token for item in _POSITIVE_VERDICT_TOKENS):
            return 1
    return 1


class ConfidenceDecayEngine:
    def __init__(
        self,
        config: DecayConfig | None = None,
        *,
        sources: Mapping[str, float | SourceTrust | Mapping[str, Any]] | None = None,
        source_verifier: Callable[[Mapping[str, Any]], bool] | None = None,
        audit_sink: Callable[[Rejection], None] | None = None,
    ) -> None:
        self.config = config or DecayConfig()
        self._sources = self._normalize_sources(sources or {})
        self._source_verifier = source_verifier
        self._audit_sink = audit_sink
        self._cache = _BoundedLRU(self.config.cache_max_entries)
        self._stats_lock = threading.Lock()
        self._counters = {"evaluations": 0, "accepted": 0, "rejected": 0, "conflicts": 0}
        self._rejection_events: deque[Rejection] = deque(maxlen=self.config.max_rejection_events)
        self._config_key = self._build_config_key()

    @staticmethod
    def _normalize_sources(
        sources: Mapping[str, float | SourceTrust | Mapping[str, Any]],
    ) -> dict[str, SourceTrust]:
        normalized: dict[str, SourceTrust] = {}
        for raw_key, raw_value in sources.items():
            key = str(raw_key).strip().lower()
            if not key:
                raise ConfigurationError("Source registry keys must not be empty.")
            if isinstance(raw_value, SourceTrust):
                trust = raw_value
            elif isinstance(raw_value, Mapping):
                trust = SourceTrust(
                    trust=float(raw_value.get("trust", 0.5)),
                    verified=bool(raw_value.get("verified", True)),
                    enabled=bool(raw_value.get("enabled", True)),
                )
            else:
                trust = SourceTrust(trust=float(raw_value))
            normalized[key] = trust
        return normalized

    def _build_config_key(self) -> tuple[Any, ...]:
        config_key = tuple(getattr(self.config, field.name) for field in dataclasses.fields(self.config))
        source_key = tuple(
            (key, source.trust, source.verified, source.enabled)
            for key, source in sorted(self._sources.items())
        )
        return (config_key, source_key, id(self._source_verifier))

    def evaluate(self, intel: Any, now: float | datetime | str | None = None) -> ConfidenceResult:
        with self._stats_lock:
            self._counters["evaluations"] += 1
        try:
            scoring_now = self._scoring_now(now)
            record = _mapping_from_value(intel)
            reports = self._extract_reports(record)
            if reports is not None:
                ioc_value = _first_value(record, ("ioc", "indicator", "ioc_value", "value", "pattern"))
                ioc_key = _canonical_ioc_key(ioc_value if ioc_value is not _MISSING else "", record.get("ioc_type"))
                result = self.evaluate_ioc(ioc_key, reports, now=scoring_now, ioc_type=record.get("ioc_type"))
            else:
                normalized = self._normalize_record(record, scoring_now)
                cache_key = (self._config_key, scoring_now, normalized.cache_fingerprint())
                cached = self._cache.get(cache_key)
                if cached is not None:
                    result = cached
                else:
                    result = self._score_normalized(normalized, scoring_now)
                    self._cache.set(cache_key, result)
            self._count_result(result)
            return result
        except _RejectionError as exc:
            ioc_key = ""
            source_id = None
            try:
                record = _mapping_from_value(intel)
                ioc_value = _first_value(record, ("ioc", "indicator", "ioc_value", "value", "pattern"))
                if ioc_value is not _MISSING:
                    ioc_key = _canonical_ioc_key(ioc_value, record.get("ioc_type"))
                source_value = _first_value(record, ("source", "source_id", "source_name", "origin", "feed"))
                if isinstance(source_value, Mapping):
                    source_id = str(source_value.get("id") or source_value.get("name") or "")
                elif source_value is not _MISSING:
                    source_id = str(source_value)
            except Exception:
                pass
            result = ConfidenceResult.rejected(
                code=exc.code,
                message=exc.message,
                ioc_key=ioc_key,
                source_id=source_id,
                evaluated_at=self._current_clock(now),
            )
            self._count_result(result)
            self._record_rejection(Rejection(exc.code, exc.message, ioc_key, source_id, exc.field_name, time.time()))
            return result
        except Exception as exc:
            logger.exception("Unhandled confidence evaluation failure")
            result = ConfidenceResult.rejected(
                code="internal_evaluation_error",
                message=f"{type(exc).__name__}: {exc}",
                evaluated_at=self._current_clock(now),
            )
            self._count_result(result)
            self._record_rejection(Rejection("internal_evaluation_error", str(exc), at=time.time()))
            return result

    def evaluate_many(self, records: Iterable[Any], now: float | datetime | str | None = None) -> BatchEvaluation:
        scoring_now = self._scoring_now(now)
        return BatchEvaluation(tuple(self.evaluate(record, now=scoring_now) for record in records))

    def evaluate_ioc(
        self,
        ioc_key: str,
        reports: Iterable[Mapping[str, Any]],
        now: float | datetime | str | None = None,
        *,
        ioc_type: str | None = None,
    ) -> ConfidenceResult:
        scoring_now = self._scoring_now(now)
        report_list = list(reports)
        child_records = [self._inject_group_ioc(report, ioc_key) for report in report_list]
        child_results = tuple(self.evaluate(report, now=scoring_now) for report in child_records)
        accepted = tuple(result for result in child_results if result.accepted)
        rejected_details = tuple(
            Rejection(
                code=result.rejection_code or "rejected_report",
                message=result.rejection_reason or "Report was rejected.",
                ioc_key=result.ioc_key or ioc_key,
                source_id=result.source_id,
                at=scoring_now,
            )
            for result in child_results if not result.accepted
        )
        if not accepted:
            first = rejected_details[0] if rejected_details else Rejection(
                "no_accepted_reports", "No report could be evaluated.", ioc_key, at=scoring_now
            )
            result = ConfidenceResult.rejected(
                code="all_reports_rejected",
                message=f"All {len(report_list)} reports were rejected: {first.code}",
                ioc_key=ioc_key,
                evaluated_at=scoring_now,
                rejection_details=rejected_details,
            )
            self._record_rejection(Rejection("all_reports_rejected", result.rejection_reason or "", ioc_key, at=scoring_now))
            return result

        weight_total = sum(result.report_weight for result in accepted) or 1.0
        signed_sum = sum(result.confidence * result.polarity * result.report_weight for result in accepted)
        signed = signed_sum / weight_total
        positive_mass = sum(result.confidence * result.report_weight for result in accepted if result.polarity > 0)
        negative_mass = sum(result.confidence * result.report_weight for result in accepted if result.polarity < 0)
        opposition = min(positive_mass, negative_mass) / max(positive_mass, negative_mass) if max(positive_mass, negative_mass) > 0 else 0.0
        conflict = positive_mass > 0 and negative_mass > 0
        aggregate_confidence = round(
            clamp_unit(max(0.0, min(1.0, signed)) * (1.0 - self.config.conflict_penalty * opposition)),
            12,
        )
        overall_polarity = 1 if signed > 1e-12 else -1 if signed < -1e-12 else 0
        if conflict:
            verdict = "conflicted"
        elif overall_polarity > 0:
            verdict = "malicious"
        elif overall_polarity < 0:
            verdict = "benign"
        else:
            verdict = "unknown"

        alert, action, level = self._decision(aggregate_confidence, overall_polarity, conflict)
        warnings = tuple(dict.fromkeys(warning for result in accepted for warning in result.warnings))
        reasons = ["weighted_report_aggregation"]
        if conflict:
            warnings = warnings + ("conflicting_verdicts",)
            reasons.append("conflict_aware_weighted_resolution")

        source_ids = tuple(dict.fromkeys(result.source_id for result in accepted if result.source_id))
        source_trust = sum(result.source_trust * result.report_weight for result in accepted) / weight_total
        ages = [result.age_seconds for result in accepted if result.age_seconds is not None]
        assumed_ages = [result.assumed_age_seconds for result in accepted if result.assumed_age_seconds is not None]
        states = {result.time_state for result in accepted}
        if "missing_time" in states:
            time_state = "missing_time"
        elif "expired" in states or "old" in states:
            time_state = "old"
        elif "aging" in states:
            time_state = "aging"
        else:
            time_state = "new"

        return ConfidenceResult(
            accepted=True,
            ioc_key=ioc_key,
            confidence=aggregate_confidence,
            confidence_percent=round(aggregate_confidence * 100.0, 2),
            verdict=verdict,
            polarity=overall_polarity,
            action=action,
            alert_level=level,
            alert=alert,
            time_state=time_state,
            age_seconds=max(ages) if ages else None,
            assumed_age_seconds=max(assumed_ages) if assumed_ages else None,
            lifetime_seconds=max(result.lifetime_seconds for result in accepted),
            source_id="|".join(source_ids) or None,
            source_trust=round(source_trust, 12),
            conflict=conflict,
            report_count=len(report_list),
            accepted_report_count=len(accepted),
            report_weight=1.0,
            rejection_details=rejected_details,
            warnings=warnings,
            reasons=tuple(reasons),
            evaluated_at=scoring_now,
        )

    def stats(self) -> dict[str, Any]:
        with self._stats_lock:
            counters = dict(self._counters)
        return {
            **counters,
            "cache": self._cache.stats(),
            "rejection_events": len(self._rejection_events),
            "rejection_event_capacity": self.config.max_rejection_events,
        }

    def rejection_log(self) -> tuple[Rejection, ...]:
        return tuple(self._rejection_events)

    def cache_size(self) -> int:
        return self._cache.size()

    def clear_cache(self) -> None:
        self._cache.clear()

    def reset_stats(self) -> None:
        with self._stats_lock:
            for key in self._counters:
                self._counters[key] = 0
        self._rejection_events.clear()
        self._cache.clear()

    def _scoring_now(self, now: float | datetime | str | None) -> float:
        if now is None:
            current = time.time()
        elif isinstance(now, datetime):
            current = now.timestamp() if now.tzinfo is not None else now.replace(tzinfo=timezone.utc).timestamp()
        elif isinstance(now, date):
            current = datetime(now.year, now.month, now.day, tzinfo=timezone.utc).timestamp()
        elif isinstance(now, (int, float)) and not isinstance(now, bool):
            current = float(now)
        elif isinstance(now, str):
            parsed = parse_timestamp(now)
            current = time.time() if parsed is None else parsed
        else:
            raise ConfigurationError(f"Unsupported now value: {type(now).__name__}")
        if not math.isfinite(current):
            raise ConfigurationError("now must be finite.")
        resolution = self.config.cache_time_resolution_seconds
        if resolution > 0:
            return math.floor(current / resolution) * resolution
        return current

    @staticmethod
    def _current_clock(now: float | datetime | str | None) -> float:
        if isinstance(now, (int, float)) and not isinstance(now, bool):
            return float(now)
        return time.time()

    @staticmethod
    def _extract_reports(record: Mapping[str, Any]) -> list[Mapping[str, Any]] | None:
        raw = _first_value(record, ("reports", "evidence", "observations", "report_list"))
        if raw is _MISSING or raw is None:
            return None
        if isinstance(raw, Mapping):
            return [raw]
        if isinstance(raw, (list, tuple)):
            reports = [item for item in raw if isinstance(item, Mapping)]
            return reports or None
        return None

    @staticmethod
    def _inject_group_ioc(report: Any, ioc_key: str) -> Any:
        if not isinstance(report, Mapping):
            return report
        ioc_fields = ("ioc", "indicator", "ioc_value", "value", "pattern", "observable", "indicator_value")
        has_ioc = any(report.get(field) is not None and str(report.get(field)).strip() != "" for field in ioc_fields)
        if has_ioc:
            return report
        copied = dict(report)
        copied["ioc"] = ioc_key
        return copied

    def _normalize_record(self, record: Mapping[str, Any], now: float) -> _NormalizedIntel:
        ioc_value = _first_value(record, ("ioc", "indicator", "ioc_value", "value", "pattern", "observable", "indicator_value"))
        if ioc_value is _MISSING or str(ioc_value).strip() == "":
            raise _RejectionError("missing_ioc", "Record does not contain an IOC value.")
        ioc_type = record.get("ioc_type", record.get("type", record.get("indicator_type", record.get("kind"))))
        ioc_key = _canonical_ioc_key(ioc_value, ioc_type)

        confidence_value = _first_value(
            record,
            ("confidence", "confidence_score", "base_confidence", "certainty", "priority_score", "score", "priority"),
        )
        confidence = parse_confidence(self.config.default_confidence if confidence_value is _MISSING else confidence_value)

        source_id, source_raw = self._resolve_source_identity(record)
        source_trust, source_warnings = self._resolve_source_trust(record, source_id, source_raw)

        time_values = self._extract_time_values(record)
        anchor = self._select_anchor(time_values, now, self.config.future_tolerance_seconds)
        lifetime_seconds, expiry = self._resolve_validity(record, anchor)

        polarity = _extract_polarity(record)
        weight_value = _first_value(record, ("report_weight", "evidence_weight", "weight", "confidence_weight"))
        report_weight = 1.0 if weight_value is _MISSING else self._parse_weight(weight_value)

        warnings = list(source_warnings)
        reasons: list[str] = []
        if anchor is None:
            warnings.append("missing_timestamp_uses_conservative_age")
            reasons.append("missing_time_unified_decay_path")
        elif anchor > now:
            warnings.append("future_timestamp_within_tolerance_clamped")
            reasons.append("future_timestamp_clamped_to_current_time")

        return _NormalizedIntel(
            ioc_key=ioc_key,
            confidence=confidence,
            source_id=source_id,
            source_trust=source_trust,
            anchor=anchor,
            lifetime_seconds=lifetime_seconds,
            expiry=expiry,
            polarity=polarity,
            report_weight=report_weight,
            warnings=tuple(warnings),
            reasons=tuple(reasons),
        )

    def _resolve_source_identity(self, record: Mapping[str, Any]) -> tuple[str | None, Any]:
        raw = _first_value(
            record,
            ("source", "source_id", "source_name", "origin", "feed", "feed_name", "publisher", "organization", "org", "provider"),
        )
        if raw is _MISSING:
            return None, None
        if isinstance(raw, Mapping):
            identity = raw.get("id") or raw.get("source_id") or raw.get("name") or raw.get("feed") or raw.get("publisher")
            return (str(identity) if identity is not None else None), raw
        if isinstance(raw, (list, tuple)) and raw:
            return self._resolve_source_identity({**record, "source": raw[0]})
        return str(raw).strip() or None, raw

    def _resolve_source_trust(
        self, record: Mapping[str, Any], source_id: str | None, source_raw: Any
    ) -> tuple[float, tuple[str, ...]]:
        warnings: list[str] = []
        for flag_name in ("source_verified", "source_authenticated", "signature_valid", "source_signature_valid"):
            if flag_name in record and _is_false_flag(record[flag_name]):
                raise _RejectionError("forged_source", f"Source authentication flag {flag_name} is false.")

        signature = record.get("source_signature", record.get("signature"))
        if self._source_verifier is not None:
            try:
                verified = bool(self._source_verifier(record))
            except Exception as exc:
                raise _RejectionError("source_verifier_error", f"Source verifier failed: {type(exc).__name__}") from exc
            if not verified:
                raise _RejectionError("forged_source", "Source signature or provenance verification failed.")
        elif signature is not None and not self.config.allow_self_reported_trust:
            warnings.append("source_signature_present_without_verifier")

        reported_value = _first_value(record, ("source_trust", "trust", "source_confidence", "reliability"))
        reported_trust: float | None = None
        if reported_value is not _MISSING:
            try:
                reported_trust = parse_confidence(reported_value)
            except _RejectionError:
                warnings.append("invalid_self_reported_source_trust_ignored")

        registry_entry = self._lookup_source(source_id) if source_id else None
        if registry_entry is not None:
            if not registry_entry.enabled:
                raise _RejectionError("source_disabled", f"Source is disabled: {source_id}")
            if not registry_entry.verified:
                raise _RejectionError("unverified_source", f"Source is not verified in registry: {source_id}")
            if reported_trust is not None and not self.config.allow_self_reported_trust:
                warnings.append("self_reported_source_trust_ignored")
            return registry_entry.trust, tuple(warnings)

        if source_id is None:
            if self.config.require_registered_sources:
                raise _RejectionError("missing_source", "A registered source is required.")
            warnings.append("missing_source_uses_default_trust")
            return self.config.default_source_trust, tuple(warnings)

        if self.config.require_registered_sources:
            raise _RejectionError("unknown_source", f"Source is not in the trusted registry: {source_id}")

        if reported_trust is not None and self.config.allow_self_reported_trust:
            return reported_trust, tuple(warnings)
        if reported_trust is not None:
            warnings.append("unregistered_source_self_reported_trust_ignored")
        warnings.append("unregistered_source_uses_default_trust")
        return self.config.default_source_trust, tuple(warnings)

    def _lookup_source(self, source_id: str) -> SourceTrust | None:
        candidates = {source_id.strip().lower()}
        if ":" in source_id:
            candidates.add(source_id.split(":", 1)[1].strip().lower())
        for candidate in candidates:
            if candidate in self._sources:
                return self._sources[candidate]
        return None

    @staticmethod
    def _extract_time_values(record: Mapping[str, Any]) -> list[float]:
        fields = (
            "observed_at", "seen_at", "last_observed_at", "last_seen", "last_at",
            "event_time", "timestamp", "published_at", "created_at", "issued_at",
            "updated_at", "modified_at", "date", "first_seen",
        )
        values: list[float] = []
        for name in fields:
            if name not in record or record[name] is None:
                continue
            parsed = parse_timestamp(record[name])
            if parsed is not None:
                values.append(parsed)
        return values

    @staticmethod
    def _select_anchor(time_values: Sequence[float], now: float, future_tolerance_seconds: float) -> float | None:
        if not time_values:
            return None
        anchor = max(time_values)
        if anchor > now + future_tolerance_seconds + 1e-9:
            raise _RejectionError("future_timestamp", "Observation timestamp is in the future.")
        return anchor

    def _resolve_validity(
        self, record: Mapping[str, Any], anchor: float | None
    ) -> tuple[float, float | None]:
        lifetimes: list[float] = []
        day_fields = ("validity_days", "lifetime_days", "lifetime", "validity_period_days")
        second_fields = ("ttl_seconds", "validity_seconds", "expires_in_seconds", "ttl")
        generic_fields = ("validity_period", "validity", "ttl_period")

        for name in day_fields:
            if name in record and record[name] is not None:
                lifetimes.append(parse_duration_seconds(record[name], default_unit="days"))
        for name in second_fields:
            if name in record and record[name] is not None:
                lifetimes.append(parse_duration_seconds(record[name], default_unit="seconds"))
        for name in generic_fields:
            if name in record and record[name] is not None:
                lifetimes.append(parse_duration_seconds(record[name], default_unit="days"))

        expiry_value = _first_value(record, ("expires_at", "expiry", "expiration", "expires", "valid_until", "expire_at"))
        expiry: float | None = None
        if expiry_value is not _MISSING:
            expiry = parse_timestamp(expiry_value)
            if expiry is None:
                raise _RejectionError("invalid_validity_period", "Expiry timestamp is empty or invalid.")
            if anchor is not None and expiry < anchor:
                raise _RejectionError("invalid_validity_period", "Expiry time precedes the observation time.")
            if anchor is not None:
                lifetimes.append(expiry - anchor)

        valid_lifetimes = [value for value in lifetimes if value is not None]
        if valid_lifetimes:
            return min(valid_lifetimes), expiry
        return self.config.lifetime_days * SECONDS_PER_DAY, expiry

    @staticmethod
    def _parse_weight(value: Any) -> float:
        if isinstance(value, bool):
            return 1.0 if value else 0.0
        if isinstance(value, (int, float)):
            weight = float(value)
        elif isinstance(value, str):
            try:
                weight = float(value.strip())
            except ValueError as exc:
                raise _RejectionError("invalid_report_weight", f"Unparseable report weight: {value}") from exc
        else:
            raise _RejectionError("invalid_report_weight", f"Unsupported weight type: {type(value).__name__}")
        if not math.isfinite(weight) or weight < 0:
            raise _RejectionError("invalid_report_weight", "Report weight must be a non-negative finite number.")
        return weight

    def _score_normalized(self, normalized: _NormalizedIntel, now: float) -> ConfidenceResult:
        config = self.config
        if normalized.anchor is None:
            assumed_age = config.missing_time_age_days * SECONDS_PER_DAY
            ratio = assumed_age / normalized.lifetime_seconds if normalized.lifetime_seconds > 0 else math.inf
            factor = decay_factor(ratio, config.decay_speed)
            time_state = "missing_time"
            age_seconds: float | None = None
        else:
            assumed_age = None
            age_seconds = max(0.0, now - normalized.anchor)
            if normalized.expiry is not None and now >= normalized.expiry:
                factor = 0.0
                time_state = "expired"
            elif normalized.lifetime_seconds <= 0:
                factor = 0.0
                time_state = "expired"
            else:
                ratio = age_seconds / normalized.lifetime_seconds
                factor = decay_factor(ratio, config.decay_speed)
                if factor <= 1e-12 or age_seconds >= normalized.lifetime_seconds:
                    time_state = "old"
                elif age_seconds <= 7.0 * SECONDS_PER_DAY:
                    time_state = "new"
                else:
                    time_state = "aging"

        strength = round(clamp_unit(normalized.confidence * normalized.source_trust * factor), 12)
        alert, action, level = self._decision(strength, normalized.polarity, False)
        reasons = list(normalized.reasons)
        reasons.append("polynomial_time_decay")
        if normalized.source_trust < 1.0:
            reasons.append("source_trust_weighted")

        return ConfidenceResult(
            accepted=True,
            ioc_key=normalized.ioc_key,
            confidence=strength,
            confidence_percent=round(strength * 100.0, 2),
            verdict="malicious" if normalized.polarity > 0 else "benign" if normalized.polarity < 0 else "unknown",
            polarity=normalized.polarity,
            action=action,
            alert_level=level,
            alert=alert,
            time_state=time_state,
            age_seconds=round(age_seconds, 6) if age_seconds is not None else None,
            assumed_age_seconds=round(assumed_age, 6) if assumed_age is not None else None,
            lifetime_seconds=normalized.lifetime_seconds,
            source_id=normalized.source_id,
            source_trust=normalized.source_trust,
            conflict=False,
            report_count=1,
            accepted_report_count=1,
            report_weight=normalized.report_weight,
            warnings=normalized.warnings,
            reasons=tuple(reasons),
            evaluated_at=now,
        )

    def _decision(self, confidence: float, polarity: int, conflict: bool) -> tuple[bool, str, str]:
        config = self.config
        if polarity < 0:
            return False, "suppress", "benign" if confidence > 0 else "suppressed"
        if confidence >= config.critical_threshold:
            level = "critical"
        elif confidence >= config.high_threshold:
            level = "high"
        elif confidence >= config.medium_threshold:
            level = "medium"
        elif confidence > 0.0:
            level = "low"
        else:
            level = "suppressed"
        alert = confidence >= config.alert_threshold
        if not alert:
            return False, "suppress", level
        if conflict:
            return True, "review", level
        if polarity == 0:
            return True, "review", level
        return True, "alert", level

    def _count_result(self, result: ConfidenceResult) -> None:
        with self._stats_lock:
            self._counters["accepted"] += int(result.accepted)
            self._counters["rejected"] += int(not result.accepted)
            self._counters["conflicts"] += int(result.conflict)

    def _record_rejection(self, rejection: Rejection) -> None:
        self._rejection_events.append(rejection)
        if self._audit_sink is not None:
            try:
                self._audit_sink(rejection)
            except Exception:
                logger.exception("Audit sink failed while recording rejection")


def decay_confidence(
    intel: Any,
    now: float | datetime | str | None = None,
    *,
    config: DecayConfig | None = None,
    sources: Mapping[str, float | SourceTrust | Mapping[str, Any]] | None = None,
    source_verifier: Callable[[Mapping[str, Any]], bool] | None = None,
) -> ConfidenceResult:
    """Evaluate one IOC with a short-lived engine for simple pipeline scripts."""
    engine = ConfidenceDecayEngine(config=config, sources=sources, source_verifier=source_verifier)
    return engine.evaluate(intel, now=now)

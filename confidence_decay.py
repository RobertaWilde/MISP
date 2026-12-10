"""Compatibility entry point for the intelligence confidence decay package."""

from intelligence_confidence.decay import (
    BatchEvaluation,
    ConfidenceDecayEngine,
    ConfidenceResult,
    ConfigurationError,
    DecayConfig,
    Rejection,
    SourceTrust,
    clamp_unit,
    decay_factor,
    decay_confidence,
    parse_confidence,
    parse_duration_seconds,
    parse_timestamp,
)

__all__ = [
    "BatchEvaluation",
    "ConfidenceDecayEngine",
    "ConfidenceResult",
    "ConfigurationError",
    "DecayConfig",
    "Rejection",
    "SourceTrust",
    "clamp_unit",
    "decay_factor",
    "decay_confidence",
    "parse_confidence",
    "parse_duration_seconds",
    "parse_timestamp",
]

__version__ = "1.0.0"

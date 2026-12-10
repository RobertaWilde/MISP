"""Thread-safe intelligence confidence decay for alert pipelines."""

from .decay import (
    BatchEvaluation,
    ConfidenceDecayEngine,
    ConfidenceResult,
    ConfigurationError,
    DecayConfig,
    Rejection,
    SourceTrust,
    decay_confidence,
)

__all__ = [
    "BatchEvaluation",
    "ConfidenceDecayEngine",
    "ConfidenceResult",
    "ConfigurationError",
    "DecayConfig",
    "Rejection",
    "SourceTrust",
    "decay_confidence",
]

__version__ = "1.0.0"

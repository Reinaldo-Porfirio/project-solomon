"""
Core domain models for Solomon.
"""

from .evidence import Evidence
from .exceptions import (
    CapabilityError,
    CollectionError,
    ConfigurationError,
    PrivilegeError,
    SolomonException,
    ValidationError,
)
from .findings import Finding, FindingSeverity, FindingStatus
from .scoring import HealthScore, RiskFactor, RiskScore

__all__ = [
    "Evidence",
    "Finding",
    "FindingSeverity",
    "FindingStatus",
    "RiskScore",
    "HealthScore",
    "RiskFactor",
    "SolomonException",
    "ConfigurationError",
    "CapabilityError",
    "PrivilegeError",
    "CollectionError",
    "ValidationError",
]

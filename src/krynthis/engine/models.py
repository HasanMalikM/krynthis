
"""Core data models for Krynthis Inspector findings and reports."""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Any


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class Confidence(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class ReviewStatus(str, Enum):
    NEEDS_REVIEW = "needs_review"
    CONFIRMED = "confirmed"
    FALSE_POSITIVE = "false_positive"
    ACCEPTED_RISK = "accepted_risk"


@dataclass
class Finding:
    """A single detected cryptographic usage or security-relevant item.

    IMPORTANT: findings are *leads*, not proof of exploitability.
    Every finding defaults to NEEDS_REVIEW.
    """
    rule_id: str
    title: str
    category: str
    severity: Severity
    confidence: Confidence
    file_path: str
    line_number: int | None
    evidence: str
    description: str
    recommendation: str
    review_status: ReviewStatus = ReviewStatus.NEEDS_REVIEW
    tags: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["severity"] = self.severity.value
        d["confidence"] = self.confidence.value
        d["review_status"] = self.review_status.value
        return d


@dataclass
class Dependency:
    name: str
    version: str | None
    manifest: str
    is_crypto_related: bool = False


@dataclass
class SystemProfile:
    languages: list[str] = field(default_factory=list)
    frameworks: list[str] = field(default_factory=list)
    manifests: list[str] = field(default_factory=list)
    file_count: int = 0


@dataclass
class ScanResult:
    """Top-level scan result. This is the canonical machine-readable output."""
    project_root: str
    scanned_at: str
    system_profile: SystemProfile
    dependencies: list[Dependency] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    skipped_files: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    guarantees: dict[str, bool] = field(default_factory=lambda: {
        "does_not_execute_code": True,
        "does_not_install_dependencies": True,
        "does_not_contact_external_hosts": True,
        "does_not_collect_secrets": True,
        "redacts_secret_like_values": True,
    })
    limitations: list[str] = field(default_factory=list)

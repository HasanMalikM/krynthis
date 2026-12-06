
"""Python scanner: applies rules to .py files, produces Finding objects."""
from pathlib import Path
from ..engine.models import Finding, Severity, Confidence
from ..safety.redaction import redact
from ..safety.limits import ScanLimits
from ..rules.registry import Rule


def scan_python_file(path: Path, root: Path, rules: list[Rule], limits: ScanLimits) -> list[Finding]:
    try:
        size = path.stat().st_size
    except OSError:
        return []
    if size > limits.max_file_size_bytes:
        return []
    try:
        text = path.read_text(errors="ignore")
    except OSError:
        return []

    rel = str(path.relative_to(root))
    findings: list[Finding] = []
    for rule in rules:
        for line_no, matched in rule.detect(text):
            findings.append(Finding(
                rule_id=rule.rule_id, title=rule.title, category=rule.category,
                severity=Severity(rule.severity), confidence=Confidence(rule.confidence),
                file_path=rel, line_number=line_no,
                evidence=redact(matched)[:200],
                description=rule.description, recommendation=rule.recommendation,
                tags=list(rule.tags),
            ))
    return findings

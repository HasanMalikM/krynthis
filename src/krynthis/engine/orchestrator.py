"""Shared scanning engine - orchestration only."""
from __future__ import annotations
from datetime import datetime, timezone
from pathlib import Path

from .models import ScanResult, Finding, Severity, Confidence
from ..discovery.detectors import discover
from ..safety.exclusions import is_excluded
from ..safety.limits import ScanLimits
from ..rules.registry import RuleRegistry
from ..rules.python_rules import build_default_registry
from ..scanners.python_scanner import scan_python_file
from .t24_ofs import scan_t24_ofs, is_t24_file

LIMITATIONS = [
    "This scanner does not prove an application is secure or insecure.",
    "It cannot find every cryptographic operation (dynamic construction, external services).",
    "It never collects private keys, passwords, tokens, or customer data.",
    "It does not scan live systems or test external targets.",
    "It never modifies or replaces customer code.",
    "Findings are leads requiring human validation, not proof of exploitability.",
    "Hybrid/PQC migration advice is advisory only; independent review is required before deployment.",
]

_SEVERITY_MAP = {
    "info": Severity.INFO,
    "low": Severity.LOW,
    "medium": Severity.MEDIUM,
    "high": Severity.HIGH,
}

_CONFIDENCE_MAP = {
    "low": Confidence.LOW,
    "medium": Confidence.MEDIUM,
    "high": Confidence.HIGH,
}


def _hit_to_finding(hit: dict, file_path: str) -> Finding:
    """Convert a t24_ofs rule hit dict into a Finding dataclass."""
    return Finding(
        rule_id=hit["rule"],
        title=hit.get("title", hit["rule"]),
        category=hit.get("category", "t24"),
        severity=_SEVERITY_MAP.get(hit.get("severity", "medium"), Severity.MEDIUM),
        confidence=_CONFIDENCE_MAP.get(hit.get("confidence", "low"), Confidence.LOW),
        file_path=file_path,
        line_number=None,
        evidence=hit.get("evidence", ""),
        description=hit.get("description", ""),
        recommendation=hit.get("recommendation", "Review manually."),
        tags=["t24", hit.get("location", "")],
    )


def _filter_rules_by_prefix(rules, prefixes):
    """Return only rules whose rule_id starts with one of the given prefixes."""
    return [r for r in rules if any(r.rule_id.startswith(p) for p in prefixes)]


def scan_project(
    project_root: str | Path,
    limits: ScanLimits | None = None,
    registry: RuleRegistry | None = None,
) -> ScanResult:
    root = Path(project_root).resolve()
    if not root.exists() or not root.is_dir():
        raise ValueError(f"Not a directory: {root}")

    limits = limits or ScanLimits()
    registry = registry or build_default_registry()

    skipped: list[str] = []
    warnings: list[str] = []

    profile = discover(root, skipped)
    if profile.file_count >= limits.max_total_files:
        warnings.append(f"File count {profile.file_count} hit the limit {limits.max_total_files}; results may be partial.")

    findings = []
    all_rules = list(registry.all())

    # --- Scan Python ---
    if "python" in profile.languages:
        py_rules = _filter_rules_by_prefix(all_rules, ("PY-",))
        for path in root.rglob("*.py"):
            if not path.is_file() or is_excluded(path, root): continue
            findings.extend(scan_python_file(path, root, py_rules, limits))

    # --- Scan Java ---
    if "java" in profile.languages:
        java_rules = _filter_rules_by_prefix(all_rules, ("JAVA-",))
        for path in root.rglob("*.java"):
            if not path.is_file() or is_excluded(path, root): continue
            findings.extend(scan_python_file(path, root, java_rules, limits))

    # --- Scan C# ---
    if "csharp" in profile.languages:
        cs_rules = _filter_rules_by_prefix(all_rules, ("CS-",))
        for path in root.rglob("*.cs"):
            if not path.is_file() or is_excluded(path, root): continue
            findings.extend(scan_python_file(path, root, cs_rules, limits))

    # --- Scan JavaScript / TypeScript ---
    if "javascript" in profile.languages or "typescript" in profile.languages:
        js_rules = _filter_rules_by_prefix(all_rules, ("JS-",))
        for ext in ["*.js", "*.ts", "*.jsx", "*.tsx"]:
            for path in root.rglob(ext):
                if not path.is_file() or is_excluded(path, root): continue
                findings.extend(scan_python_file(path, root, js_rules, limits))

    # --- Scan PHP ---
    if "php" in profile.languages:
        php_rules = _filter_rules_by_prefix(all_rules, ("PHP-",))
        for path in root.rglob("*.php"):
            if not path.is_file() or is_excluded(path, root): continue
            findings.extend(scan_python_file(path, root, php_rules, limits))

    # --- Scan Go ---
    if "go" in profile.languages:
        go_rules = _filter_rules_by_prefix(all_rules, ("GO-",))
        for path in root.rglob("*.go"):
            if not path.is_file() or is_excluded(path, root): continue
            findings.extend(scan_python_file(path, root, go_rules, limits))

    # --- Scan T24 / Temenos Transact files ---
    # Covers OFS strings, TAFJ Java API, InfoBasic/jBC routines, INSERTS files.
    # Runs regardless of detected language profile because T24 repos often
    # mix .java, .b, .jbc and no-extension INSERTS files.
    t24_files = []
    for path in root.rglob("*"):
        if not path.is_file() or is_excluded(path, root):
            continue
        if is_t24_file(str(path)):
            t24_files.append(path)

    for path in t24_files:
        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        t24_hits = scan_t24_ofs(content)
        if not t24_hits:
            continue
        rel = str(path.relative_to(root))
        for hit in t24_hits:
            findings.append(_hit_to_finding(hit, rel))

    if not profile.languages:
        warnings.append("No supported languages detected; scanner skipped.")

    return ScanResult(
        project_root=str(root),
        scanned_at=datetime.now(timezone.utc).isoformat(),
        system_profile=profile,
        findings=findings,
        skipped_files=skipped,
        warnings=warnings,
        limitations=LIMITATIONS,
    )

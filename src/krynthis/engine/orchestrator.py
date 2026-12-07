"""Shared scanning engine - orchestration only."""
from __future__ import annotations
from datetime import datetime, timezone
from pathlib import Path

from .models import ScanResult
from ..discovery.detectors import discover
from ..safety.exclusions import is_excluded
from ..safety.limits import ScanLimits
from ..rules.registry import RuleRegistry
from ..rules.python_rules import build_default_registry
from ..scanners.python_scanner import scan_python_file

LIMITATIONS = [
    "This scanner does not prove an application is secure or insecure.",
    "It cannot find every cryptographic operation (dynamic construction, external services).",
    "It never collects private keys, passwords, tokens, or customer data.",
    "It does not scan live systems or test external targets.",
    "It never modifies or replaces customer code.",
    "Findings are leads requiring human validation, not proof of exploitability.",
    "Hybrid/PQC migration advice is advisory only; independent review is required before deployment.",
]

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
    rules = list(registry.all())

    # --- Scan Python ---
    if "python" in profile.languages:
        for path in root.rglob("*.py"):
            if not path.is_file() or is_excluded(path, root): continue
            findings.extend(scan_python_file(path, root, rules, limits))

    # --- Scan Java ---
    if "java" in profile.languages:
        for path in root.rglob("*.java"):
            if not path.is_file() or is_excluded(path, root): continue
            findings.extend(scan_python_file(path, root, rules, limits))

    # --- Scan C# ---
    if "csharp" in profile.languages:
        for path in root.rglob("*.cs"):
            if not path.is_file() or is_excluded(path, root): continue
            findings.extend(scan_python_file(path, root, rules, limits))

    # --- Scan JavaScript / TypeScript ---
    if "javascript" in profile.languages or "typescript" in profile.languages:
        for ext in ["*.js", "*.ts", "*.jsx", "*.tsx"]:
            for path in root.rglob(ext):
                if not path.is_file() or is_excluded(path, root): continue
                findings.extend(scan_python_file(path, root, rules, limits))

    # --- Scan PHP ---
    if "php" in profile.languages:
        for path in root.rglob("*.php"):
            if not path.is_file() or is_excluded(path, root): continue
            findings.extend(scan_python_file(path, root, rules, limits))

    # --- Scan Go ---
    if "go" in profile.languages:
        for path in root.rglob("*.go"):
            if not path.is_file() or is_excluded(path, root): continue
            findings.extend(scan_python_file(path, root, rules, limits))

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

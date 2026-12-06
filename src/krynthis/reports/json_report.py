
"""Canonical JSON output."""
import json
from dataclasses import asdict
from ..engine.models import ScanResult

def to_json(result: ScanResult) -> str:
    payload = {
        "project_root": result.project_root,
        "scanned_at": result.scanned_at,
        "guarantees": result.guarantees,
        "system_profile": asdict(result.system_profile),
        "dependencies": [asdict(d) for d in result.dependencies],
        "findings": [f.to_dict() for f in result.findings],
        "skipped_files": result.skipped_files,
        "warnings": result.warnings,
        "limitations": result.limitations,
    }
    return json.dumps(payload, indent=2)

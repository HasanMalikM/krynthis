
"""Flat CSV output."""
import csv, io
from ..engine.models import ScanResult

FIELDS = ["rule_id", "title", "category", "severity", "confidence",
          "file_path", "line_number", "evidence", "description",
          "recommendation", "review_status", "tags"]

def to_csv(result: ScanResult) -> str:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=FIELDS)
    w.writeheader()
    for f in result.findings:
        row = f.to_dict()
        row["tags"] = "|".join(row["tags"])
        w.writerow({k: row[k] for k in FIELDS})
    return buf.getvalue()

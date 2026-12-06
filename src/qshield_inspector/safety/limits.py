
"""Scan limits to prevent runaway scans."""
from dataclasses import dataclass

@dataclass
class ScanLimits:
    max_file_size_bytes: int = 2_000_000
    max_total_files: int = 5_000
    max_total_bytes: int = 200_000_000
    max_line_length: int = 4_000
    max_scan_seconds: int = 300

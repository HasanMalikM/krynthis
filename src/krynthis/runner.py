"""Isolated scanner runner. Called by api.py in a subprocess."""
import sys
from krynthis.engine.orchestrator import scan_project
from krynthis.reports.html_report import to_html

if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.stderr.write("Usage: python -m krynthis.runner <target_dir>\n")
        sys.exit(1)

    target_dir = sys.argv[1]

    try:
        result = scan_project(target_dir)
        html = to_html(result)
        print(html)
    except Exception as e:
        sys.stderr.write(f"Scanner Error: {str(e)}\n")
        sys.exit(1)

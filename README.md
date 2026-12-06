
# QShield Inspector

Read-only cryptographic discovery and post-quantum readiness scanner.

**This tool does not:**
- execute scanned code
- install dependencies
- contact external hosts
- collect secrets (secret-like values are redacted)

Findings are leads requiring manual review, not proof of exploitability.

## Usage

    qshield-inspector scan <project-path> --output <output-dir>

Or from Python:

    from qshield_inspector.engine.orchestrator import scan_project
    result = scan_project("path/to/project")

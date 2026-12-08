"""Default file/folder exclusions. Secrets and sensitive data are never scanned."""
from pathlib import Path

DEFAULT_EXCLUDED_DIRS = {
    ".git", ".hg", ".svn",
    "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache",
    "node_modules", "venv", ".venv", "env",
    "build", "dist", ".tox", ".nox",
    "site-packages", ".ipynb_checkpoints",
    # Added to ignore test directories
    "test", "tests", "__tests__", "spec", "specs",
}

DEFAULT_EXCLUDED_EXTENSIONS = {
    ".pyc", ".pyo", ".pyd",
    ".so", ".dll", ".dylib", ".exe",
    ".jpg", ".png", ".gif", ".svg", ".ico",
    ".zip", ".tar", ".gz", ".whl",
    ".pdf", ".docx", ".xlsx",
}

DEFAULT_EXCLUDED_FILES = {
    ".env", ".env.local", ".env.production",
    "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519",
    ".netrc", ".pgpass", "credentials", "credentials.json",
    "secrets.json", "secrets.yaml", "secrets.yml",
}

DEFAULT_EXCLUDED_PATTERNS = [
    "*.pem", "*.key", "*.p12", "*.pfx", "*.jks", "*.keystore",
    # Added to ignore test files
    "*_test.go", "*_test.py", "*_test.js", "*_test.ts",
    "*.test.js", "*.test.ts", "*.spec.js", "*.spec.ts",
]


def is_excluded(path: Path, root: Path) -> bool:
    if any(part in DEFAULT_EXCLUDED_DIRS for part in path.parts):
        return True
    if path.name in DEFAULT_EXCLUDED_FILES:
        return True
    if path.suffix.lower() in DEFAULT_EXCLUDED_EXTENSIONS:
        return True
    for pattern in DEFAULT_EXCLUDED_PATTERNS:
        if path.match(pattern):
            return True
    return False

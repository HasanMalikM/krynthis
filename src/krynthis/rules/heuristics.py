"""Heuristic Auto-Labeler: Determines if a finding is likely a True or False Positive."""

def auto_label(finding) -> str:
    """Returns 'true_positive', 'false_positive', or 'uncertain'."""
    file_path = finding.file_path.lower().replace("\\", "/")
    evidence = finding.evidence.lower()
    title = finding.title.lower()

    # RULE 1: Ignore actual test files, mocks, and examples.
    if any(x in file_path for x in ["_test.go", "_test.py", "_test.js", "test/", "tests/", "mock/", "example/"]):
        return "false_positive"

    # RULE 2: High-confidence vulnerabilities (Real cryptography function calls)
    # If the evidence contains a real function call or algorithm name, it's real.
    if any(x in evidence for x in ["md5", "sha1", "sha-1", "rsa.generate", "ecdsa.generate", "cipher.", "encrypt", "decrypt"]):
        # But if it's in a test file path, we already caught it above. So this is real code.
        return "true_positive"

    # RULE 3: If the evidence is just a generic package import string (e.g., "crypto/md5")
    # AND the title says "import", it's likely just a declaration.
    if "import" in title and any(x in evidence for x in ["crypto/md5", "crypto/rsa", "crypto/aes", "crypto/ecdsa"]):
        return "uncertain" # Was FP, now Uncertain so a human can verify

    # RULE 4: Generic crypto usage in a non-test file.
    if "crypto" in title or "crypto" in evidence:
        return "uncertain"

    # Fallback
    return "uncertain"

"""Python detection rules and the main registry."""
import re
from .registry import Rule, RuleRegistry
from .languages import (
    JAVA_RSA, JAVA_MD5, CS_RSA, CS_MD5,
    JS_CRYPTO, JS_MD5, PHP_CRYPTO, PHP_MD5, GO_CRYPTO, GO_MD5
)

def _is_comment_or_import(line: str) -> bool:
    """Returns True if the line is a comment or a bare import."""
    stripped = line.strip()
    if not stripped:
        return True
    # Python, JS, Go, PHP single-line comments
    if stripped.startswith(("#", "//", "/*", "*", "--")):
        return True
    # Bare imports (e.g., "import hashlib" or "from crypto import AES")
    if stripped.startswith(("import ", "from ", "require(", "use ")):
        return True
    return False

def _line_finder(pattern: re.Pattern):
    def _detect(text: str) -> list[tuple[int, str]]:
        hits = []
        in_block_comment = False
        
        for i, line in enumerate(text.splitlines(), start=1):
            # Handle multi-line block comments (/* ... */)
            if in_block_comment:
                if "*/" in line:
                    in_block_comment = False
                continue
            if "/*" in line:
                in_block_comment = True
                continue
            # Handle Python docstrings (""" ... """)
            if line.count('"""') == 1 or line.count("'''") == 1:
                # Very simple toggle for docstrings
                in_block_comment = not in_block_comment
                continue
                
            # Skip comments and imports
            if _is_comment_or_import(line):
                continue
                
            for m in pattern.finditer(line):
                hits.append((i, m.group(0)))
        return hits
    return _detect

# --- PYTHON RULES ---
RSA_RULE = Rule(
    rule_id="PY-CRYPTO-001", version="1.0.0",
    title="RSA usage detected", category="crypto_algorithm",
    severity="medium", confidence="medium",
    description="RSA is quantum-vulnerable. Inventory for PQC migration planning.",
    recommendation="Record usage; plan migration to ML-KEM/ML-DSA.",
    detect=_line_finder(re.compile(r"\b(RSA|rsa\.generate_private_key|PKCS1_OAEP|PKCS1_v1_5)\b")),
    tags=("asymmetric", "quantum-vulnerable"),
)

AES_RULE = Rule(
    rule_id="PY-CRYPTO-002", version="1.0.0",
    title="AES usage detected", category="crypto_algorithm",
    severity="info", confidence="medium",
    description="AES is a symmetric cipher (quantum-resistant).",
    recommendation="Confirm AES-256-GCM or another AEAD mode is used.",
    detect=_line_finder(re.compile(r"\b(AES|aes_256|AESGCM|Cipher\.algorithms\.AES)\b")),
    tags=("symmetric",),
)

MD5_RULE = Rule(
    rule_id="PY-CRYPTO-010", version="1.0.0",
    title="MD5 usage detected", category="weak_crypto",
    severity="high", confidence="high",
    description="MD5 is cryptographically broken.",
    recommendation="Replace with SHA-256/SHA-3.",
    detect=_line_finder(re.compile(r"\b(md5|hashlib\.md5|MD5)\b")),
    tags=("hash", "weak"),
)

SHA1_RULE = Rule(
    rule_id="PY-CRYPTO-011", version="1.0.0",
    title="SHA-1 usage detected", category="weak_crypto",
    severity="medium", confidence="high",
    description="SHA-1 is deprecated.",
    recommendation="Replace with SHA-256/SHA-3.",
    detect=_line_finder(re.compile(r"\b(sha1|hashlib\.sha1|SHA1)\b")),
    tags=("hash", "weak"),
)

HARDCODED_KEY_RULE = Rule(
    rule_id="PY-KEY-001", version="1.0.0",
    title="Possible hardcoded key", category="key_handling",
    severity="high", confidence="low",
    description="Variable name suggests a hardcoded secret.",
    recommendation="Move secrets to a secret store.",
    detect=_line_finder(re.compile(r"(?i)(secret_key|private_key|api_key|encryption_key|signing_key)\s*=\s*['\"][^'\"]{6,}['\"]")),
    tags=("secret", "manual_review"),
)

TLS_VERIFY_OFF_RULE = Rule(
    rule_id="PY-TLS-001", version="1.0.0",
    title="TLS verification disabled", category="config",
    severity="high", confidence="medium",
    description="TLS verification appears disabled.",
    recommendation="Re-enable verification.",
    detect=_line_finder(re.compile(r"verify\s*=\s*False")),
    tags=("tls",),
)

def build_default_registry() -> RuleRegistry:
    reg = RuleRegistry()
    for rule in [
        RSA_RULE, AES_RULE, MD5_RULE, SHA1_RULE, HARDCODED_KEY_RULE, TLS_VERIFY_OFF_RULE,
        JAVA_RSA, JAVA_MD5, CS_RSA, CS_MD5,
        JS_CRYPTO, JS_MD5, PHP_CRYPTO, PHP_MD5, GO_CRYPTO, GO_MD5
    ]:
        reg.register(rule)
    return reg

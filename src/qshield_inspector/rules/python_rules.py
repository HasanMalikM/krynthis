"""Python, Java, and C# detection rules."""
import re
from .registry import Rule, RuleRegistry


def _line_finder(pattern: re.Pattern):
    def _detect(text: str) -> list[tuple[int, str]]:
        hits = []
        for i, line in enumerate(text.splitlines(), start=1):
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
    recommendation="Record usage; plan migration to ML-KEM/ML-DSA. Do not replace automatically.",
    detect=_line_finder(re.compile(r"\b(RSA|rsa\.generate_private_key|PKCS1_OAEP|PKCS1_v1_5)\b")),
    tags=("asymmetric", "quantum-vulnerable"),
)

AES_RULE = Rule(
    rule_id="PY-CRYPTO-002", version="1.0.0",
    title="AES usage detected", category="crypto_algorithm",
    severity="info", confidence="medium",
    description="AES is a symmetric cipher (quantum-resistant with adequate key size).",
    recommendation="Confirm AES-256-GCM or another AEAD mode is used; review nonce handling manually.",
    detect=_line_finder(re.compile(r"\b(AES|aes_256|AESGCM|Cipher\.algorithms\.AES)\b")),
    tags=("symmetric",),
)

MD5_RULE = Rule(
    rule_id="PY-CRYPTO-010", version="1.0.0",
    title="MD5 usage detected (weak hash)", category="weak_crypto",
    severity="high", confidence="high",
    description="MD5 is cryptographically broken for collision resistance.",
    recommendation="Replace with SHA-256/SHA-3 after review. Do not auto-replace.",
    detect=_line_finder(re.compile(r"\b(md5|hashlib\.md5|MD5)\b")),
    tags=("hash", "weak"),
)

SHA1_RULE = Rule(
    rule_id="PY-CRYPTO-011", version="1.0.0",
    title="SHA-1 usage detected (weak hash)", category="weak_crypto",
    severity="medium", confidence="high",
    description="SHA-1 is deprecated for collision resistance.",
    recommendation="Review and migrate to SHA-256/SHA-3. Do not auto-replace.",
    detect=_line_finder(re.compile(r"\b(sha1|hashlib\.sha1|SHA1)\b")),
    tags=("hash", "weak"),
)

HARDCODED_KEY_RULE = Rule(
    rule_id="PY-KEY-001", version="1.0.0",
    title="Possible hardcoded key or secret", category="key_handling",
    severity="high", confidence="low",
    description="A variable name suggests a key/secret. Value is redacted in the report.",
    recommendation="Verify manually. Move secrets to a secret store; never commit keys.",
    detect=_line_finder(re.compile(
        r"(?i)(secret_key|private_key|api_key|encryption_key|signing_key)\s*=\s*['\"][^'\"]{6,}['\"]"
    )),
    tags=("secret", "manual_review"),
)

TLS_VERIFY_OFF_RULE = Rule(
    rule_id="PY-TLS-001", version="1.0.0",
    title="TLS verification disabled", category="config",
    severity="high", confidence="medium",
    description="TLS certificate verification appears disabled (verify=False).",
    recommendation="Re-enable verification. Review the call site and intent manually.",
    detect=_line_finder(re.compile(r"verify\s*=\s*False")),
    tags=("tls",),
)


# --- JAVA RULES ---
JAVA_RSA = Rule(
    rule_id="JAVA-CRYPTO-001", version="1.0.0",
    title="Java RSA usage detected", category="crypto_algorithm",
    severity="medium", confidence="medium",
    description="Java RSA is quantum-vulnerable. Inventory for PQC migration planning.",
    recommendation="Record usage; plan migration to ML-KEM/ML-DSA.",
    detect=_line_finder(re.compile(r"\b(KeyPairGenerator\.getInstance\(\"RSA\"|Cipher\.getInstance\(\"RSA|RSAPublicKey|RSAPrivateKey)\b")),
    tags=("asymmetric", "quantum-vulnerable"),
)

JAVA_MD5 = Rule(
    rule_id="JAVA-CRYPTO-010", version="1.0.0",
    title="Java MD5 usage detected", category="weak_crypto",
    severity="high", confidence="high",
    description="MD5 is cryptographically broken.",
    recommendation="Replace with SHA-256/SHA-3 after review.",
    detect=_line_finder(re.compile(r"\b(MessageDigest\.getInstance\(\"MD5\"|DigestUtils\.md5)\b")),
    tags=("hash", "weak"),
)


# --- C# RULES ---
CS_RSA = Rule(
    rule_id="CS-CRYPTO-001", version="1.0.0",
    title="C# RSA usage detected", category="crypto_algorithm",
    severity="medium", confidence="medium",
    description="C# RSA is quantum-vulnerable.",
    recommendation="Record usage; plan migration to ML-KEM/ML-DSA.",
    detect=_line_finder(re.compile(r"\b(RSA\.Create|RSACryptoServiceProvider|RSACng|RSAOpenSsl)\b")),
    tags=("asymmetric", "quantum-vulnerable"),
)

CS_MD5 = Rule(
    rule_id="CS-CRYPTO-010", version="1.0.0",
    title="C# MD5 usage detected", category="weak_crypto",
    severity="high", confidence="high",
    description="MD5 is cryptographically broken.",
    recommendation="Replace with SHA-256/SHA-3 after review.",
    detect=_line_finder(re.compile(r"\b(MD5\.Create|MD5CryptoServiceProvider)\b")),
    tags=("hash", "weak"),
)


def build_default_registry() -> RuleRegistry:
    reg = RuleRegistry()
    for rule in [
        RSA_RULE, AES_RULE, MD5_RULE, SHA1_RULE, HARDCODED_KEY_RULE, TLS_VERIFY_OFF_RULE,
        JAVA_RSA, JAVA_MD5, CS_RSA, CS_MD5
    ]:
        reg.register(rule)
    return reg

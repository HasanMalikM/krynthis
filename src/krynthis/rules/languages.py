"""Rules for Java, C#, JavaScript, PHP, and Go."""
import re
from .registry import Rule

def _line_finder(pattern: re.Pattern):
    def _detect(text: str) -> list[tuple[int, str]]:
        hits = []
        for i, line in enumerate(text.splitlines(), start=1):
            for m in pattern.finditer(line):
                hits.append((i, m.group(0)))
        return hits
    return _detect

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

# --- JAVASCRIPT / TYPESCRIPT RULES ---
JS_CRYPTO = Rule(
    rule_id="JS-CRYPTO-001", version="1.0.0",
    title="JS/TS crypto usage detected", category="crypto_algorithm",
    severity="medium", confidence="medium",
    description="Identified crypto library usage.",
    recommendation="Inventory for PQC migration.",
    detect=_line_finder(re.compile(r"\b(crypto\.createHash|crypto\.createCipheriv|window\.crypto\.subtle|CryptoJS|require\('crypto'\))\b")),
    tags=("javascript", "asymmetric"),
)

JS_MD5 = Rule(
    rule_id="JS-CRYPTO-010", version="1.0.0",
    title="JS/TS MD5 usage detected", category="weak_crypto",
    severity="high", confidence="high",
    description="MD5 is cryptographically broken.",
    recommendation="Replace with SHA-256.",
    detect=_line_finder(re.compile(r"\b(md5|MD5|createHash\('md5'\))\b")),
    tags=("javascript", "hash", "weak"),
)

# --- PHP RULES ---
PHP_CRYPTO = Rule(
    rule_id="PHP-CRYPTO-001", version="1.0.0",
    title="PHP crypto usage detected", category="crypto_algorithm",
    severity="medium", confidence="medium",
    description="Identified PHP cryptography functions.",
    recommendation="Inventory for PQC migration.",
    detect=_line_finder(re.compile(r"\b(openssl_encrypt|openssl_public_encrypt|openssl_sign|mcrypt_encrypt|sodium_crypto)\b")),
    tags=("php", "asymmetric"),
)

PHP_MD5 = Rule(
    rule_id="PHP-CRYPTO-010", version="1.0.0",
    title="PHP MD5 usage detected", category="weak_crypto",
    severity="high", confidence="high",
    description="MD5 is cryptographically broken.",
    recommendation="Replace with password_hash or SHA-256.",
    detect=_line_finder(re.compile(r"\b(md5\(|hash\('md5')\b")),
    tags=("php", "hash", "weak"),
)

# --- GO RULES ---
GO_CRYPTO = Rule(
    rule_id="GO-CRYPTO-001", version="1.0.0",
    title="Go crypto usage detected", category="crypto_algorithm",
    severity="medium", confidence="medium",
    description="Identified Go standard library crypto usage.",
    recommendation="Inventory for PQC migration.",
    detect=_line_finder(re.compile(r"\b(crypto/rsa|crypto/ecdsa|crypto/aes|rsa\.GenerateKey)\b")),
    tags=("go", "asymmetric"),
)

GO_MD5 = Rule(
    rule_id="GO-CRYPTO-010", version="1.0.0",
    title="Go MD5 usage detected", category="weak_crypto",
    severity="high", confidence="high",
    description="MD5 is cryptographically broken.",
    recommendation="Replace with SHA-256.",
    detect=_line_finder(re.compile(r"\b(crypto/md5|md5\.New)\b")),
    tags=("go", "hash", "weak"),
)

"""
T24 / Temenos Transact scanner.
Covers:
- OFS (Open Financial Services) protocol strings
- TAFJ Java API (com.temenos.t24.api.*)
- InfoBasic / jBC routines (.b, .jbc)
- INSERTS (no-extension files inside t24lib jars)
"""
import re
import os

# ---------------------------------------------------------------------------
# OFS parsing
# ---------------------------------------------------------------------------

# OFS native format candidate: quoted string starting with a T24 operation
OFS_CANDIDATE = re.compile(r'["\']([A-Z][A-Z0-9.]+,[^"\']{25,})["\']')

# T24 application names commonly used as OFS operations
T24_OPERATIONS = {
    "FUNDS.TRANSFER", "FUNDS.TRANSFER.REVERSAL", "ENQUIRY.SELECT",
    "ACCOUNT", "CUSTOMER", "TELLER", "STMT.ENTRY", "AC.LOCKED.EVENTS",
    "LIMIT", "COLLATERAL", "DE.ORDER", "CHEQUE", "PAYMENT.ORDER",
    "STANDING.ORDER", "DDA", "AA.ARRANGEMENT", "AA.PRODUCT",
    "SEAT", "SECURITY.MASTER", "SWIFT", "T24.INBOUND",
}

# OFS string concatenation (injection risk)
OFS_CONCAT = re.compile(
    r'["\'][A-Z][A-Z0-9.]+,[^"\']*["\']\s*\+|'
    r'\+\s*["\'][^"\']*DEBIT\.ACCT\.NO|'
    r'\+\s*["\'][^"\']*CREDIT\.ACCT\.NO'
)

# Weak digest patterns in T24/TAFJ context
WEAK_DIGEST = re.compile(r'\b(MD5|SHA1|SHA-1|HmacSHA1)\b', re.IGNORECASE)

# TAFJ Java API calls
TAFJ_API = re.compile(
    r'com\.temenos\.t24\.api\.[A-Za-z0-9_.]+'
)

# InfoBasic / jBC CALL statements for crypto
JBC_CRYPTO_CALL = re.compile(
    r'\bCALL\s+(MD5|SHA1|SHA256|AES|RSA|DES|HMAC|ENCRYPT|DECRYPT)\b',
    re.IGNORECASE
)


def _split_ofs(raw: str):
    """Split an OFS string into its 5 logical parts."""
    parts = raw.split(",", 4)
    if len(parts) < 5:
        return None
    return {
        "operation": parts[0].strip(),
        "options": parts[1].strip(),
        "auth": parts[2].strip(),
        "transaction_id": parts[3].strip(),
        "data": parts[4].strip(),
        "raw": raw[:240],
    }


def parse_ofs_strings(source_code: str) -> list:
    """Extract and parse OFS strings from source code."""
    out = []
    for match in OFS_CANDIDATE.findall(source_code):
        parsed = _split_ofs(match)
        if parsed and parsed["operation"] in T24_OPERATIONS:
            out.append(parsed)
    return out


def check_ofs_rules(ofs_messages: list, source_code: str) -> list:
    """Apply T24-OFS-* rules to parsed OFS messages."""
    findings = []

    for msg in ofs_messages:
        auth = msg.get("auth", "")
        data = msg.get("data", "")

        # T24-OFS-001: plaintext password in OFS auth (USER/PASS/COMPANY)
        # Flag any non-empty password segment unless it's clearly a variable
        # reference ($VAR, {var}, VAR.x, %var).
        auth_parts = auth.split("/")
        if len(auth_parts) >= 2:
            pw = auth_parts[1].strip()
            is_variable = (
                not pw
                or pw.startswith("$")
                or pw.startswith("{")
                or pw.startswith("VAR.")
                or pw.startswith("%")
            )
            if not is_variable and len(pw) >= 2:
                findings.append({
                    "rule": "T24-OFS-001",
                    "severity": "high",
                    "confidence": "medium",
                    "title": "Plaintext password in OFS auth",
                    "category": "t24_ofs",
                    "location": "OFS auth section",
                    "description": "OFS request contains a plaintext password in USER/PASS/COMPANY.",
                    "evidence": f"Auth: {auth[:80]}",
                    "why": "OFS auth is USER/PASS/COMPANY. Hardcoded passwords in integration code leak credentials.",
                    "recommendation": "Load OFS credentials from environment variables or a secrets manager. Never hardcode in source.",
                })

        # T24-OFS-004: DEBIT.ACCT.NO with string concatenation => injection
        if "DEBIT.ACCT.NO" in data or "CREDIT.ACCT.NO" in data:
            if OFS_CONCAT.search(source_code):
                findings.append({
                    "rule": "T24-OFS-004",
                    "severity": "critical",
                    "confidence": "medium",
                    "title": "OFS account field built with string concatenation",
                    "category": "t24_ofs",
                    "location": "OFS DATA section",
                    "description": "Account field in OFS request built with string concatenation. OFS Field Injection risk.",
                    "evidence": f"Data: {data[:120]}",
                    "why": "Attackers can inject extra OFS fields (e.g. DEBIT.CURRENCY::=EGP,DEBIT.ACCT.NO::=attacker) to redirect funds.",
                    "recommendation": "Validate and sanitize all values before concatenation. Use structured OFS builders rather than raw strings.",
                })

        # T24-OFS-005: weak digest in OFS-related code
        if WEAK_DIGEST.search(source_code):
            findings.append({
                "rule": "T24-OFS-005",
                "severity": "medium",
                "confidence": "low",
                "title": "Weak digest near OFS code",
                "category": "t24_ofs",
                "location": "OFS integration code",
                "description": "Weak digest algorithm (MD5/SHA1) found near OFS code.",
                "evidence": "Pattern match: MD5 or SHA1 near OFS strings",
                "why": "Weak digests undermine integrity of OFS message signing.",
                "recommendation": "Replace MD5/SHA1 with SHA-256 or stronger.",
            })

    return findings


def check_tafj_java(source_code: str) -> list:
    """Rules for TAFJ Java extensions."""
    findings = []
    if TAFJ_API.search(source_code) and WEAK_DIGEST.search(source_code):
        findings.append({
            "rule": "T24-TAFJ-001",
            "severity": "medium",
            "confidence": "low",
            "title": "TAFJ API with weak digest",
            "category": "t24_tafj",
            "location": "TAFJ Java extension",
            "description": "TAFJ API used alongside weak digest (MD5/SHA1).",
            "evidence": "com.temenos.t24.api.* with MD5/SHA1",
            "why": "TAFJ extensions should use SHA-256 or stronger for integrity.",
            "recommendation": "Migrate digest calls to SHA-256/SHA-512.",
        })
    return findings


def check_jbc(source_code: str) -> list:
    """Rules for InfoBasic / jBC routines."""
    findings = []
    for m in JBC_CRYPTO_CALL.finditer(source_code):
        algo = m.group(1).upper()
        if algo in ("MD5", "SHA1", "DES"):
            findings.append({
                "rule": "T24-JBC-001",
                "severity": "medium",
                "confidence": "low",
                "title": f"Weak crypto call in jBC: {algo}",
                "category": "t24_jbc",
                "location": "InfoBasic/jBC routine",
                "description": f"Weak crypto call CALL {algo} in jBC routine.",
                "evidence": m.group(0),
                "why": f"{algo} is cryptographically broken and should be replaced with SHA-256/AES.",
                "recommendation": f"Replace CALL {algo} with a SHA-256 or AES equivalent.",
            })
    return findings


def scan_t24_ofs(source_code: str) -> list:
    """Main entry: parse OFS + TAFJ + jBC rules."""
    findings = []
    ofs_messages = parse_ofs_strings(source_code)
    if ofs_messages:
        findings.extend(check_ofs_rules(ofs_messages, source_code))
    # Catch OFS concatenation even if the full string isn't in one literal
    concat_match = OFS_CONCAT.search(source_code)
    if concat_match:
        findings.append({
            "rule": "T24-OFS-004",
            "severity": "high",
            "confidence": "medium",
            "title": "OFS string concatenation detected",
            "category": "t24_ofs",
            "location": "OFS string construction",
            "description": "OFS request built via string concatenation. OFS Field Injection risk.",
            "evidence": concat_match.group(0)[:120],
            "why": "Concatenated OFS fields allow attackers to inject extra field assignments and redirect funds.",
            "recommendation": "Use structured OFS builders instead of raw string concatenation. Validate and sanitize all field values.",
        })
    findings.extend(check_tafj_java(source_code))
    findings.extend(check_jbc(source_code))
    return findings


# ---------------------------------------------------------------------------
# File type helpers (used by orchestrator to decide which files to scan)
# ---------------------------------------------------------------------------

T24_EXTENSIONS = {".java", ".b", ".jbc", ".bas", ".xml", ".properties", ".conf"}


def is_t24_file(path: str) -> bool:
    ext = os.path.splitext(path)[1].lower()
    if ext in T24_EXTENSIONS:
        return True
    # INSERTS files: no extension, inside an INSERTS path
    if ext == "" and "INSERTS" in path.upper():
        return True
    return False

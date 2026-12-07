# Krynthis
### Cryptographic Discovery for the Post-Quantum Era

Krynthis is an enterprise-grade, read-only static analysis platform designed to help organizations discover where their cryptography lives. We solve the visibility problem preventing enterprises from migrating to Post-Quantum Cryptography (PQC).

> **Status:** MVP Completed (Phases 1-3). Built and tested by Hasan Malik.

---

## 🚀 The Problem
Regulators (like the SBP and PTA) are mandating PQC migration. However, most organizations cannot migrate because they lack a **Cryptographic Bill of Materials (CBOM)**. You cannot migrate what you cannot see.

## 💡 The Solution: Krynthis Discover
Krynthis scans your codebase in seconds, mapping cryptographic assets and identifying high-severity issues (like RSA, MD5, SHA-1, and hardcoded secrets) across multiple programming languages.

### Key Features
*   **Multi-Language Support:** Natively scans Python, Java, and C#.
*   **Blazing Fast:** Mapped 111 cryptographic references in a 173-file library in 3 seconds.
*   **Zero Execution:** Strictly static analysis. It never runs your code.
*   **Secret Redaction:** Automatically redacts secrets (e.g., `[REDACTED:SECRET]`) so customer credentials are never exposed.
*   **Hybrid PQC Engine:** Includes a working X25519 + ML-KEM-768 engine to encrypt data post-discovery.

---

## 📊 Real-World Proof
We ran Krynthis against **Paramiko** (a popular 173-file Python SSH library). 
*   **Files Scanned:** 173
*   **Time:** 3 seconds
*   **Vulnerabilities Found:** 111 cryptographic references, including 30 High-Severity issues.

*(View the full PDF report in the `/docs` folder).*

---

## 🛠️ How to Use (CLI)
```bash
# Scan a project
python -m krynthis.cli scan sample_projects/demo_app -o output/report

# Run the Web UI
cd src
uvicorn krynthis.api:app --reload
# Open http://localhost:8000

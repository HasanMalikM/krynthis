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

## 🤖 Krynthis Copilot (Agentic RAG)

Ask questions about a Krynthis scan report or rule set and get citation-grounded answers. A LangGraph pipeline retrieves chunks, grades relevance, drafts an answer with `[Source p.X]` citations, then a Verifier node blocks unsupported claims before returning.

### Pipeline

```
[Question]
   │
   ▼
1. Retrieve ──── numpy cosine similarity over Gemini embeddings
   │
   ▼
2. Grade ─────── LLM decides if each chunk is relevant
   │  (if nothing relevant → rewrite query once, retry)
   ▼
3. Generate ──── drafts an answer with [Source p.X] citations
   │
   ▼
4. Verify ────── checks every claim is entailed by the context
   │  (if unsupported → regenerate with stricter prompt, max 2 loops)
   ▼
[JSON: answer + citations + grounding_score + trace]
```

### Endpoints

| Method | Path | Auth | Purpose |
|---|---|---|---|
| `POST` | `/api/copilot/ingest` | `X-Copilot-Key` | Index `docs/rules/*.md` + latest `Krynthis_*.pdf` |
| `POST` | `/api/copilot/query` | none | Ask a question, get cited answer |

### Example

```bash
curl -X POST https://HasanMalikM.pythonanywhere.com/api/copilot/query \
  -H "Content-Type: application/json" \
  -d '{"question": "What does OFS-006 flag?"}'
```

```json
{
  "answer": "T24-OFS-006 flags OFS requests assembled through variable concatenation ... [T24-OFS-006.md p.1]",
  "verified": true,
  "retries": 0,
  "grounding_score": 1.0,
  "citations": [{"source": "T24-OFS-006.md", "page": 1, "snippet": "..."}]
}
```

Out-of-scope questions (e.g. about CBOM generation, the supervised FP model, or a planned Rust rewrite) are refused:

```json
{
  "answer": "Not covered in Krynthis's documents.",
  "verified": true,
  "citations": []
}
```

### Evaluation

10-question benchmark — 7 answerable + 3 trap questions:

```
Refusal accuracy:      3/3 = 100%
Grounded answer acc.:  7/7 = 100%
```

Run:

```bash
PYTHONPATH=src python eval/run_eval.py
```

### Architecture

- **Orchestration:** LangGraph (state machine with conditional retry loop)
- **Embeddings:** Gemini `gemini-embedding-001` via httpx (no local model, no torch)
- **Vector store:** numpy cosine similarity (~40 chunks; no FAISS needed)
- **LLM:** Gemini `gemini-3.5-flash-lite` via httpx
- **Citations:** regex extraction of `[Source p.X]` markers, grounded against retrieved chunks

### Live

`POST https://HasanMalikM.pythonanywhere.com/api/copilot/query`

---

## 🛠️ How to Use (CLI)

```bash
# Scan a project
python -m krynthis.cli scan sample_projects/demo_app -o output/report

# Run the Web UI
cd src
uvicorn krynthis.api:app --reload
# Open http://localhost:8000
```

---

## 🧪 Copilot local dev

```bash
pip install -r requirements-copilot.txt
cp .env.example .env   # fill GEMINI_API_KEY, COPILOT_API_KEY, PA_PROXY (PA only)

# Ingest rule docs + latest PDF report
PYTHONPATH=src python -c "from dotenv import load_dotenv; load_dotenv(); \
  from krynthis.copilot.ingestion import ingest_default_corpus; \
  print(ingest_default_corpus())"

# Ask a question
PYTHONPATH=src python -c "from dotenv import load_dotenv; load_dotenv(); \
  from krynthis.copilot.graph import run_copilot_query; \
  import json; print(json.dumps(run_copilot_query('What does OFS-006 flag?'), indent=2))"
```
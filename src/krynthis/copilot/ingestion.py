import os
import glob
import json
from typing import List, Dict

import httpx
import numpy as np
from langchain_core.documents import Document
from langchain_text_splitters import RecursiveCharacterTextSplitter

INDEX_DIR = os.getenv("COPILOT_INDEX_DIR", "data/copilot_index")
VECTORS_FILE = os.path.join(INDEX_DIR, "vectors.npz")
META_FILE = os.path.join(INDEX_DIR, "meta.json")

GEMINI_API_BASE = "https://generativelanguage.googleapis.com/v1beta"
GEMINI_EMBED_MODEL = os.getenv("GEMINI_EMBED_MODEL", "gemini-embedding-001")
PROXY = os.getenv("PA_PROXY", "http://proxy.server:3128")  # only used when set


def _api_key() -> str:
    key = os.getenv("GEMINI_API_KEY", "")
    if not key:
        raise RuntimeError("GEMINI_API_KEY not set. Add it to .env.")
    return key


def _client() -> httpx.Client:
    # On PythonAnywhere, outbound HTTPS must go through the proxy.
    # Locally, unset PA_PROXY to disable.
    proxy = os.getenv("PA_PROXY")
    if proxy:
        return httpx.Client(proxy=proxy, timeout=60.0)
    return httpx.Client(timeout=60.0)


def embed_texts(texts: List[str]) -> np.ndarray:
    """Embed a list of texts via Gemini REST API. Returns (N, D) float32 array."""
    if not texts:
        return np.zeros((0, 0), dtype=np.float32)

    key = _api_key()
    url = f"{GEMINI_API_BASE}/models/{GEMINI_EMBED_MODEL}:batchEmbedContents?key={key}"
    payload = {
        "requests": [
            {
                "model": f"models/{GEMINI_EMBED_MODEL}",
                "content": {"parts": [{"text": t[:8000]}]},
            }
            for t in texts
        ]
    }
    with _client() as c:
        r = c.post(url, json=payload)
        if r.status_code >= 400:
            raise RuntimeError(f"Gemini embed error {r.status_code}: {r.text[:300]}")
        data = r.json()

    embeddings = data.get("embeddings", [])
    if not embeddings:
        raise RuntimeError(f"No embeddings returned: {data}")
    return np.array([e["values"] for e in embeddings], dtype=np.float32)


def _load_pdf(path: str) -> List[Document]:
    import fitz  # pymupdf
    doc = fitz.open(path)
    out = []
    for i, page in enumerate(doc, start=1):
        text = page.get_text("text")
        if text.strip():
            out.append(Document(
                page_content=text,
                metadata={"source": os.path.basename(path), "page": i},
            ))
    doc.close()
    return out


def _load_md(path: str) -> List[Document]:
    with open(path, "r", encoding="utf-8") as f:
        text = f.read()
    return [Document(
        page_content=text,
        metadata={"source": os.path.basename(path), "page": 1},
    )]


def ingest_paths(paths: List[str], persist: bool = True) -> Dict:
    docs: List[Document] = []
    for p in paths:
        if p.lower().endswith(".pdf"):
            docs.extend(_load_pdf(p))
        elif p.lower().endswith((".md", ".txt")):
            docs.extend(_load_md(p))

    splitter = RecursiveCharacterTextSplitter(
        chunk_size=800, chunk_overlap=120,
        separators=["\n\n", "\n", ". ", " "],
    )
    chunks = splitter.split_documents(docs)
    if not chunks:
        raise ValueError("No chunks produced — check input files.")

    texts = [c.page_content for c in chunks]
    vectors = embed_texts(texts)
    meta = [{"source": c.metadata["source"], "page": c.metadata["page"],
             "text": c.page_content} for c in chunks]

    if persist:
        os.makedirs(INDEX_DIR, exist_ok=True)
        np.savez_compressed(VECTORS_FILE, vectors=vectors)
        with open(META_FILE, "w", encoding="utf-8") as f:
            json.dump(meta, f)

    return {"files": len(paths), "pages": len(docs), "chunks": len(chunks)}


def ingest_default_corpus() -> Dict:
    paths = glob.glob("docs/rules/*.md")
    reports = sorted(glob.glob("Krynthis_*.pdf"), key=os.path.getmtime, reverse=True)
    if reports:
        paths.append(reports[0])
    if not paths:
        raise FileNotFoundError(
            "No rule docs (docs/rules/*.md) or Krynthis_*.pdf reports found."
        )
    return ingest_paths(paths, persist=True)


def _load_store():
    if not os.path.exists(VECTORS_FILE) or not os.path.exists(META_FILE):
        raise FileNotFoundError(
            "Copilot index missing. Call POST /api/copilot/ingest first."
        )
    vectors = np.load(VECTORS_FILE)["vectors"].astype(np.float32)
    with open(META_FILE, "r", encoding="utf-8") as f:
        meta = json.load(f)
    return vectors, meta


def retrieve(question: str, k: int = 4) -> List[Document]:
    vectors, meta = _load_store()
    q = embed_texts([question])[0]
    # cosine similarity
    norms = np.linalg.norm(vectors, axis=1) * (np.linalg.norm(q) + 1e-12)
    sims = (vectors @ q) / (norms + 1e-12)
    top = np.argsort(-sims)[:k]
    return [
        Document(
            page_content=meta[i]["text"],
            metadata={"source": meta[i]["source"], "page": meta[i]["page"]},
        )
        for i in top
    ]

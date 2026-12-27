import os
import glob
from typing import List, Dict

from langchain_community.document_loaders import PyMuPDFLoader, TextLoader
from langchain_text_splitters import RecursiveCharacterTextSplitter
from langchain_core.embeddings import Embeddings
from langchain_community.vectorstores import FAISS
import httpx

INDEX_DIR = os.getenv("COPILOT_INDEX_DIR", "data/copilot_index")
JINA_API_URL = "https://api.jina.ai/v1/embeddings"
JINA_MODEL = os.getenv("JINA_EMBEDDING_MODEL", "jina-embeddings-v3")


class JinaEmbeddings(Embeddings):
    """LangChain Embeddings wrapper over Jina's REST API.
    No local model, no torch/onnx — just HTTP."""

    def __init__(self, api_key: str, model: str = JINA_MODEL, dims: int = 1024):
        if not api_key:
            raise ValueError("JINA_API_KEY is required for copilot embeddings.")
        self.api_key = api_key
        self.model = model
        self.dims = dims
        self._client = httpx.Client(timeout=30.0)

    def _embed(self, texts: List[str]) -> List[List[float]]:
        r = self._client.post(
            JINA_API_URL,
            headers={
                "Authorization": f"Bearer {self.api_key}",
                "Content-Type": "application/json",
            },
            json={
                "model": self.model,
                "input": texts,
                "dimensions": self.dims,
            },
        )
        r.raise_for_status()
        data = r.json()["data"]
        data.sort(key=lambda x: x["index"])
        return [d["embedding"] for d in data]

    def embed_documents(self, texts: List[str]) -> List[List[float]]:
        return self._embed(texts)

    def embed_query(self, text: str) -> List[float]:
        return self._embed([text])[0]


_embeddings = None


def get_embeddings() -> JinaEmbeddings:
    global _embeddings
    if _embeddings is None:
        key = os.getenv("JINA_API_KEY", "")
        if not key:
            raise RuntimeError(
                "JINA_API_KEY not set. Add it to .env before calling /api/copilot/ingest."
            )
        _embeddings = JinaEmbeddings(api_key=key)
    return _embeddings


def _load_pdf(path: str) -> List:
    docs = PyMuPDFLoader(path).load()
    for i, d in enumerate(docs):
        d.metadata["page"] = int(d.metadata.get("page", i)) + 1
    return docs


def _load_md(path: str) -> List:
    docs = TextLoader(path, encoding="utf-8").load()
    for d in docs:
        d.metadata["page"] = 1
    return docs


def ingest_paths(paths: List[str], persist: bool = True) -> Dict:
    docs = []
    for p in paths:
        if p.lower().endswith(".pdf"):
            docs.extend(_load_pdf(p))
        elif p.lower().endswith((".md", ".txt")):
            docs.extend(_load_md(p))

    for d in docs:
        d.metadata["source"] = os.path.basename(d.metadata.get("source", "doc"))

    splitter = RecursiveCharacterTextSplitter(
        chunk_size=800,
        chunk_overlap=120,
        separators=["\n\n", "\n", ". ", " "],
    )
    chunks = splitter.split_documents(docs)
    if not chunks:
        raise ValueError("No chunks produced — check the input files.")

    vs = FAISS.from_documents(chunks, get_embeddings())
    if persist:
        os.makedirs(INDEX_DIR, exist_ok=True)
        vs.save_local(INDEX_DIR)

    return {"files": len(paths), "pages": len(docs), "chunks": len(chunks)}


def ingest_default_corpus() -> Dict:
    paths = glob.glob("docs/rules/*.md")
    reports = sorted(glob.glob("Krynthis_*.pdf"), key=os.path.getmtime, reverse=True)
    if reports:
        paths.append(reports[0])
    if not paths:
        raise FileNotFoundError(
            "No rule docs (docs/rules/*.md) or Krynthis_*.pdf reports found to ingest."
        )
    return ingest_paths(paths, persist=True)


def load_index() -> FAISS:
    if not os.path.exists(INDEX_DIR):
        raise FileNotFoundError(
            "Copilot index missing. Call POST /api/copilot/ingest first."
        )
    return FAISS.load_local(
        INDEX_DIR, get_embeddings(), allow_dangerous_deserialization=True
    )


def retrieve(question: str, k: int = 4) -> List:
    return load_index().similarity_search(question, k=k)
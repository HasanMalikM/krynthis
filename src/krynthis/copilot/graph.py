import os
import re
import json
import time
from typing import TypedDict, List, Optional

import httpx
from langchain_core.documents import Document

from .ingestion import retrieve
from .schemas import GradeResult, VerifyResult
from . import prompts


class AgentState(TypedDict):
    question: str
    rewritten_question: Optional[str]
    documents: List[Document]
    generation: str
    grounding_status: bool
    grounding_score: float
    citations: List[dict]
    retry_count: int
    query_retry_count: int
    trace: List[str]


GEMINI_API_BASE = "https://generativelanguage.googleapis.com/v1beta"
GEMINI_CHAT_MODEL = os.getenv("GEMINI_CHAT_MODEL", "gemini-3.5-flash-lite")


def _client() -> httpx.Client:
    proxy = os.getenv("PA_PROXY")
    if proxy:
        return httpx.Client(proxy=proxy, timeout=60.0)
    return httpx.Client(timeout=60.0)


def _gemini_call(system: str, user: str, json_mode: bool = False,
                 max_retries: int = 4) -> str:
    """Call Gemini generateContent with retry on 429 (quota) and 503 (high demand)."""
    key = os.getenv("GEMINI_API_KEY", "")
    if not key:
        raise RuntimeError("GEMINI_API_KEY not set.")
    url = f"{GEMINI_API_BASE}/models/{GEMINI_CHAT_MODEL}:generateContent?key={key}"
    payload = {
        "contents": [{"role": "user", "parts": [{"text": user}]}],
        "systemInstruction": {"parts": [{"text": system}]},
        "generationConfig": {"temperature": 0},
    }
    if json_mode:
        payload["generationConfig"]["responseMimeType"] = "application/json"

    last_err = None
    for attempt in range(max_retries):
        with _client() as c:
            r = c.post(url, json=payload)
        if r.status_code in (429, 503):
            last_err = r.text
            # Backoff: 10s, 20s, 30s, 40s — gives the RPM window time to reset
            time.sleep(10 * (attempt + 1))
            continue
        if r.status_code >= 400:
            raise RuntimeError(f"Gemini error {r.status_code}: {r.text[:300]}")
        data = r.json()
        try:
            return data["candidates"][0]["content"]["parts"][0]["text"]
        except (KeyError, IndexError) as e:
            raise RuntimeError(f"Unexpected Gemini response: {json.dumps(data)[:300]}") from e
    raise RuntimeError(f"Gemini 429/503 after {max_retries} retries: {str(last_err)[:200]}")


def _gemini_json(system: str, user: str) -> dict:
    raw = _gemini_call(system, user, json_mode=True)
    raw = raw.strip()
    if raw.startswith("```"):
        raw = re.sub(r"^```[a-z]*\n?", "", raw)
        raw = re.sub(r"\n?```$", "", raw)
    return json.loads(raw)


def retrieve_node(state: AgentState) -> AgentState:
    q = state.get("rewritten_question") or state["question"]
    docs = retrieve(q, k=4)
    return {
        **state,
        "documents": docs,
        "trace": state.get("trace", []) + [f"retrieve('{q[:60]}') -> {len(docs)}"],
    }


def _rewrite_query(question: str) -> str:
    return _gemini_call(prompts.REWRITE_SYSTEM,
                        prompts.REWRITE_USER.format(question=question)).strip()


def grade_node(state: AgentState) -> AgentState:
    relevant = []
    for d in state["documents"]:
        user = prompts.GRADE_USER.format(
            question=state["question"],
            source=d.metadata.get("source", "doc"),
            page=d.metadata.get("page", 1),
            chunk=d.page_content[:1500],
        )
        data = _gemini_json(prompts.GRADE_SYSTEM, user)
        if data.get("is_relevant") or data.get("relevant"):
            relevant.append(d)

    trace = state["trace"] + [f"grade -> {len(relevant)}/{len(state['documents'])}"]
    if not relevant and state.get("query_retry_count", 0) < 1:
        rq = _rewrite_query(state["question"])
        trace.append(f"rewrite('{rq[:60]}')")
        return {**state, "documents": relevant, "rewritten_question": rq,
                "query_retry_count": 1, "trace": trace}
    return {**state, "documents": relevant, "trace": trace}


def _context(docs: List[Document]) -> str:
    return "\n\n".join(
        f"[{d.metadata.get('source', 'doc')} p.{d.metadata.get('page', 1)}] {d.page_content}"
        for d in docs
    )


def _extract_citations(answer: str, docs: List[Document]) -> List[dict]:
    hits = re.findall(r"\[([^\]]+?)\s+p\.(\d+)\]", answer)
    seen, out = set(), []
    by_key = {(d.metadata.get("source", "doc"), d.metadata.get("page", 1)):
              d.page_content for d in docs}
    for src, pg in hits:
        key = (src.strip(), int(pg))
        if key in seen:
            continue
        seen.add(key)
        out.append({"source": key[0], "page": key[1],
                    "snippet": by_key.get(key, "")[:200]})
    return out


def generate_node(state: AgentState) -> AgentState:
    if not state["documents"]:
        return {**state, "generation": prompts.REFUSAL, "citations": [],
                "trace": state["trace"] + ["generate -> refuse (no docs)"]}

    strict = state.get("retry_count", 0) > 0
    user_tmpl = prompts.GENERATE_STRICT_USER if strict else prompts.GENERATE_USER
    user = user_tmpl.format(
        context=_context(state["documents"]),
        question=state["question"],
    )
    ans = _gemini_call(prompts.GENERATE_SYSTEM, user).strip()
    return {**state, "generation": ans,
            "citations": _extract_citations(ans, state["documents"]),
            "trace": state["trace"] + [f"generate(strict={strict})"]}


def verify_node(state: AgentState) -> AgentState:
    if state["generation"].strip() == prompts.REFUSAL:
        return {**state, "grounding_status": True, "grounding_score": 1.0,
                "trace": state["trace"] + ["verify -> refusal, skip"]}

    user = prompts.VERIFY_USER.format(
        context=_context(state["documents"]),
        answer=state["generation"],
    )
    data = _gemini_json(prompts.VERIFY_SYSTEM, user)
    supported = data.get("supported")
    if supported is None:
        supported = data.get("is_supported", False)
    score = data.get("grounding_score", 0.0)
    return {
        **state,
        "grounding_status": bool(supported),
        "grounding_score": float(score),
        "trace": state["trace"] + [
            f"verify supported={supported} score={score:.2f}"
        ],
    }


def should_retry(state: AgentState) -> str:
    if state["grounding_status"]:
        return "end"
    return "end" if state.get("retry_count", 0) >= 2 else "regenerate"


def bump_retry(state: AgentState) -> AgentState:
    return {**state, "retry_count": state.get("retry_count", 0) + 1}


def build_graph():
    from langgraph.graph import StateGraph, END
    g = StateGraph(AgentState)
    g.add_node("retrieve", retrieve_node)
    g.add_node("grade", grade_node)
    g.add_node("generate", generate_node)
    g.add_node("verify", verify_node)
    g.add_node("bump_retry", bump_retry)
    g.set_entry_point("retrieve")
    g.add_edge("retrieve", "grade")
    g.add_edge("grade", "generate")
    g.add_edge("generate", "verify")
    g.add_conditional_edges("verify", should_retry,
                            {"end": END, "regenerate": "bump_retry"})
    g.add_edge("bump_retry", "generate")
    return g.compile()


GRAPH = build_graph()


def run_copilot_query(question: str) -> dict:
    final = GRAPH.invoke({
        "question": question, "rewritten_question": None, "documents": [],
        "generation": "", "grounding_status": False, "grounding_score": 0.0,
        "citations": [], "retry_count": 0, "query_retry_count": 0, "trace": [],
    })
    return {
        "answer": final["generation"],
        "verified": final["grounding_status"],
        "retries": final["retry_count"],
        "grounding_score": final["grounding_score"],
        "citations": final["citations"],
        "trace": final["trace"],
    }

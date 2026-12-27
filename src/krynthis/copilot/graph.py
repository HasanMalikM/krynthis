import os
import re
from typing import TypedDict, List, Optional

from langchain_groq import ChatGroq
from langchain_core.documents import Document
from langchain_core.prompts import ChatPromptTemplate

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


def _llm(json_mode: bool = False):
    kw = dict(
        model=os.getenv("GROQ_MODEL", "llama-3.3-70b-versatile"),
        temperature=0,
        api_key=os.getenv("GROQ_API_KEY"),
    )
    if json_mode:
        kw["model_kwargs"] = {"response_format": {"type": "json_object"}}
    return ChatGroq(**kw)


def retrieve_node(state: AgentState) -> AgentState:
    q = state.get("rewritten_question") or state["question"]
    docs = retrieve(q, k=4)
    return {
        **state,
        "documents": docs,
        "trace": state.get("trace", []) + [f"retrieve('{q[:60]}') -> {len(docs)}"],
    }


def _rewrite_query(question: str) -> str:
    p = ChatPromptTemplate.from_messages([
        ("system", prompts.REWRITE_SYSTEM),
        ("user", prompts.REWRITE_USER),
    ])
    return (p | _llm()).invoke({"question": question}).content.strip()


def grade_node(state: AgentState) -> AgentState:
    chain = (
        ChatPromptTemplate.from_messages([
            ("system", prompts.GRADE_SYSTEM),
            ("user", prompts.GRADE_USER),
        ])
        | _llm(json_mode=True).with_structured_output(GradeResult)
    )

    relevant = []
    for d in state["documents"]:
        r: GradeResult = chain.invoke({
            "question": state["question"],
            "source": d.metadata.get("source", "doc"),
            "page": d.metadata.get("page", 1),
            "chunk": d.page_content[:1500],
        })
        if r.is_relevant:
            relevant.append(d)

    trace = state["trace"] + [f"grade -> {len(relevant)}/{len(state['documents'])}"]
    if not relevant and state.get("query_retry_count", 0) < 1:
        rq = _rewrite_query(state["question"])
        trace.append(f"rewrite('{rq[:60]}')")
        return {
            **state,
            "documents": relevant,
            "rewritten_question": rq,
            "query_retry_count": 1,
            "trace": trace,
        }
    return {**state, "documents": relevant, "trace": trace}


def _context(docs: List[Document]) -> str:
    return "\n\n".join(
        f"[{d.metadata.get('source', 'doc')} p.{d.metadata.get('page', 1)}] "
        f"{d.page_content}"
        for d in docs
    )


def _extract_citations(answer: str, docs: List[Document]) -> List[dict]:
    hits = re.findall(r"\[([^\]]+?)\s+p\.(\d+)\]", answer)
    seen, out = set(), []
    by_key = {
        (d.metadata.get("source", "doc"), d.metadata.get("page", 1)): d.page_content
        for d in docs
    }
    for src, pg in hits:
        key = (src.strip(), int(pg))
        if key in seen:
            continue
        seen.add(key)
        out.append({
            "source": key[0],
            "page": key[1],
            "snippet": by_key.get(key, "")[:200],
        })
    return out


def generate_node(state: AgentState) -> AgentState:
    if not state["documents"]:
        return {
            **state,
            "generation": prompts.REFUSAL,
            "citations": [],
            "trace": state["trace"] + ["generate -> refuse (no docs)"],
        }

    strict = state.get("retry_count", 0) > 0
    user_tmpl = prompts.GENERATE_STRICT_USER if strict else prompts.GENERATE_USER
    chain = (
        ChatPromptTemplate.from_messages([
            ("system", prompts.GENERATE_SYSTEM),
            ("user", user_tmpl),
        ])
        | _llm()
    )
    ans = chain.invoke({
        "context": _context(state["documents"]),
        "question": state["question"],
    }).content.strip()

    return {
        **state,
        "generation": ans,
        "citations": _extract_citations(ans, state["documents"]),
        "trace": state["trace"] + [f"generate(strict={strict})"],
    }


def verify_node(state: AgentState) -> AgentState:
    if state["generation"].strip() == prompts.REFUSAL:
        return {
            **state,
            "grounding_status": True,
            "grounding_score": 1.0,
            "trace": state["trace"] + ["verify -> refusal, skip"],
        }

    chain = (
        ChatPromptTemplate.from_messages([
            ("system", prompts.VERIFY_SYSTEM),
            ("user", prompts.VERIFY_USER),
        ])
        | _llm(json_mode=True).with_structured_output(VerifyResult)
    )
    r: VerifyResult = chain.invoke({
        "context": _context(state["documents"]),
        "answer": state["generation"],
    })
    return {
        **state,
        "grounding_status": r.supported,
        "grounding_score": r.grounding_score,
        "trace": state["trace"] + [
            f"verify supported={r.supported} score={r.grounding_score:.2f}"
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
    g.add_conditional_edges(
        "verify", should_retry, {"end": END, "regenerate": "bump_retry"}
    )
    g.add_edge("bump_retry", "generate")
    return g.compile()


GRAPH = build_graph()


def run_copilot_query(question: str) -> dict:
    final = GRAPH.invoke({
        "question": question,
        "rewritten_question": None,
        "documents": [],
        "generation": "",
        "grounding_status": False,
        "grounding_score": 0.0,
        "citations": [],
        "retry_count": 0,
        "query_retry_count": 0,
        "trace": [],
    })
    return {
        "answer": final["generation"],
        "verified": final["grounding_status"],
        "retries": final["retry_count"],
        "grounding_score": final["grounding_score"],
        "citations": final["citations"],
        "trace": final["trace"],
    }
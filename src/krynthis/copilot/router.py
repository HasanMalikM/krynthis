import os
from fastapi import APIRouter, HTTPException, Header
from .schemas import (
    CopilotQueryRequest, CopilotQueryResponse,
    CopilotIngestResponse,
)
from .ingestion import ingest_default_corpus
from .graph import run_copilot_query

router = APIRouter(prefix="/api/copilot", tags=["copilot"])


def _require_key(x_copilot_key: str | None):
    expected = os.getenv("COPILOT_API_KEY")
    if expected and x_copilot_key != expected:
        raise HTTPException(401, "Invalid or missing X-Copilot-Key")


@router.post("/ingest", response_model=CopilotIngestResponse)
async def copilot_ingest(x_copilot_key: str | None = Header(default=None)):
    """Index docs/rules/*.md + latest Krynthis_*.pdf report."""
    _require_key(x_copilot_key)
    try:
        info = ingest_default_corpus()
    except FileNotFoundError as e:
        raise HTTPException(400, str(e))
    except Exception as e:
        raise HTTPException(500, f"Ingest failed: {e}")
    return CopilotIngestResponse(**info, status="indexed")


@router.post("/query", response_model=CopilotQueryResponse)
async def copilot_query(req: CopilotQueryRequest):
    try:
        return CopilotQueryResponse(**run_copilot_query(req.question))
    except FileNotFoundError as e:
        raise HTTPException(400, str(e))
    except Exception as e:
        raise HTTPException(500, f"Query failed: {e}")
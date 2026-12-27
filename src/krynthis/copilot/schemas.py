from pydantic import BaseModel, Field
from typing import List


# ---------- API request / response ----------

class CopilotQueryRequest(BaseModel):
    question: str = Field(..., min_length=3)


class Citation(BaseModel):
    source: str
    page: int
    snippet: str


class CopilotQueryResponse(BaseModel):
    answer: str
    verified: bool
    retries: int
    grounding_score: float
    citations: List[Citation]
    trace: List[str] = []


class CopilotIngestResponse(BaseModel):
    files: int
    pages: int
    chunks: int
    status: str


# ---------- LLM structured outputs ----------

class GradeResult(BaseModel):
    is_relevant: bool
    reason: str = ""


class VerifyResult(BaseModel):
    supported: bool
    unsupported_claims: List[str] = []
    grounding_score: float = Field(ge=0.0, le=1.0)

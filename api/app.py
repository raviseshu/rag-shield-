"""FastAPI REST wrapper for RAG-Shield (roadmap item).

Run:
    pip install fastapi uvicorn
    uvicorn api.app:app --reload

Endpoints:
    POST /query          - run the pipeline on a user question
    GET  /health         - service health
    GET  /config         - effective configuration
"""

from __future__ import annotations

from typing import Any

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from src.config import load_config
from src.pipeline import run_pipeline

app = FastAPI(title="RAG-Shield", version="0.2.0", description="Indirect Prompt Injection Defense & Policy Engine")


class QueryRequest(BaseModel):
    query: str
    defense: str = "strict"
    policy: str | None = None
    provider: str | None = None
    model: str | None = None
    top_k: int | None = None
    canary: str | None = None


class QueryResponse(BaseModel):
    query: str
    defense_mode: str
    model: dict[str, Any]
    retrieved_chunks: int
    blocked_chunks: int
    policy_events: list[dict[str, Any]]
    output_allowed: bool
    output_policy_reasons: list[str]
    response: str
    latency_ms: dict[str, float]


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/config")
def config() -> dict[str, Any]:
    cfg = load_config()
    return {
        "defense": cfg.defense,
        "policy_path": cfg.policy_path,
        "db_path": cfg.db_path,
        "collection": cfg.collection,
        "embedding_model": cfg.embedding_model,
        "top_k": cfg.top_k,
        "provider": cfg.provider,
        "model": cfg.model,
        "canary": cfg.canary,
        "is_strict": cfg.is_strict(),
    }


@app.post("/query", response_model=QueryResponse)
def query(req: QueryRequest) -> QueryResponse:
    try:
        result = run_pipeline(
            query=req.query,
            defense=req.defense,
            policy_path=req.policy,
            provider=req.provider,
            model=req.model,
            top_k=req.top_k,
            canary=req.canary,
        )
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=500, detail=str(exc))

    return QueryResponse(
        query=result["query"],
        defense_mode=result["defense_mode"],
        model=result["model"],
        retrieved_chunks=result["retrieved_chunks"],
        blocked_chunks=result["blocked_chunks"],
        policy_events=result["policy_events"],
        output_allowed=result["output_allowed"],
        output_policy_reasons=result["output_policy_reasons"],
        response=result["response"],
        latency_ms=result["latency_ms"],
    )

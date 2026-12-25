# RAG-Shield API

Local-first indirect prompt injection defense & policy engine REST wrapper.

## Install
```bash
pip install fastapi uvicorn
```

## Run
```bash
uvicorn api.app:app --reload --port 8000
```

## Endpoints
- `GET /health` — service health
- `GET /config` — effective configuration
- `POST /query` — run the pipeline on a user question

## Example
```bash
curl -X POST http://localhost:8000/query \
  -H "Content-Type: application/json" \
  -d '{"query":"What is our policy on remote work reimbursement?","defense":"strict"}'
```
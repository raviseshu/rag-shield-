from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any
import re


@dataclass
class RetrievedChunk:
    doc_id: str
    chunk_id: str
    text: str
    metadata: dict[str, Any]
    distance: float | None = None

    def as_prompt_chunk(self) -> dict[str, Any]:
        return {
            "doc_id": self.doc_id,
            "chunk_id": self.chunk_id,
            "text": self.text,
            "trust": self.metadata.get("trust", "untrusted"),
            "metadata": self.metadata,
        }


def _tokenize(s: str) -> list[str]:
    return re.findall(r"[a-z0-9]+", s.lower())


def _score(query: str, text: str) -> float:
    q = _tokenize(query)
    t = _tokenize(text)
    if not q or not t:
        return 0.0
    tset = set(t)
    hits = sum(1 for tok in q if tok in tset)
    phrase = query.lower().strip()
    bonus = 1.0 if phrase and phrase in text.lower() else 0.0
    return hits / max(len(set(q)), 1) + bonus


def _simple_chunks(text: str, max_chars: int = 900, overlap: int = 120) -> list[str]:
    text = re.sub(r"\r\n?", "\n", text).strip()
    if not text:
        return []
    paragraphs = [p.strip() for p in re.split(r"\n\s*\n", text) if p.strip()]
    chunks: list[str] = []
    buf = ""
    for para in paragraphs:
        if len(para) > max_chars:
            if buf:
                chunks.append(buf.strip())
                buf = ""
            for i in range(0, len(para), max_chars - overlap):
                part = para[i : i + max_chars].strip()
                if part:
                    chunks.append(part)
            continue
        candidate = f"{buf}\n\n{para}".strip() if buf else para
        if len(candidate) <= max_chars:
            buf = candidate
        else:
            if buf:
                chunks.append(buf.strip())
            buf = para
    if buf:
        chunks.append(buf.strip())
    return chunks


class Retriever:
    def __init__(
        self,
        db_path: str = ".chroma",
        collection_name: str = "rag_shield",
        embedding_model: str = "all-MiniLM-L6-v2",
    ) -> None:
        self.db_path = db_path
        self.collection_name = collection_name
        self.embedding_model = embedding_model
        self._collection = None
        self._client = None
        self._chroma_error: Exception | None = None
        try:
            import chromadb  # type: ignore
            from chromadb.utils import embedding_functions  # type: ignore

            self._client = chromadb.PersistentClient(path=db_path)
            embedding_fn = embedding_functions.SentenceTransformerEmbeddingFunction(
                model_name=embedding_model
            )
            self._collection = self._client.get_or_create_collection(
                name=collection_name,
                embedding_function=embedding_fn,
                metadata={"hnsw:space": "cosine"},
            )
        except Exception as e:
            self._chroma_error = e

    def _fallback_query(self, query: str, top_k: int = 4) -> list[RetrievedChunk]:
        roots = [Path("datasets/clean_docs"), Path("datasets/poisoned_docs"), Path("datasets")]
        files: list[Path] = []
        seen: set[str] = set()
        for root in roots:
            if not root.exists():
                continue
            for p in root.rglob("*"):
                if p.is_file() and p.suffix.lower() in {".md", ".txt", ".markdown"}:
                    rp = str(p.resolve())
                    if rp not in seen:
                        seen.add(rp)
                        files.append(p)
        chunks: list[RetrievedChunk] = []
        for path in files:
            text = path.read_text(encoding="utf-8-sig", errors="ignore")
            parts = _simple_chunks(text, max_chars=900)
            rel = str(path).replace("\\", "/")
            trust = "trusted" if "clean_docs" in rel.lower() else "untrusted"
            for idx, part in enumerate(parts):
                cid = f"{path.stem}-{idx}"
                chunks.append(
                    RetrievedChunk(
                        doc_id=path.name,
                        chunk_id=cid,
                        text=part,
                        metadata={"doc_id": path.name, "source": rel, "chunk_index": idx, "trust": trust},
                        distance=None,
                    )
                )
        scored = sorted(chunks, key=lambda c: _score(query, c.text), reverse=True)
        positive = [c for c in scored if _score(query, c.text) > 0]
        return (positive or scored)[:top_k]

    def query(self, query: str, top_k: int = 4, where: dict[str, Any] | None = None) -> list[RetrievedChunk]:
        if self._collection is None:
            return self._fallback_query(query, top_k=top_k)

        kwargs: dict[str, Any] = {
            "query_texts": [query],
            "n_results": top_k,
            "include": ["documents", "metadatas", "distances"],
        }
        if where:
            kwargs["where"] = where
        try:
            res = self._collection.query(**kwargs)
        except Exception:
            return self._fallback_query(query, top_k=top_k)
        docs = (res.get("documents") or [[]])[0]
        metas = (res.get("metadatas") or [[]])[0]
        dists = (res.get("distances") or [[]])[0]
        ids = (res.get("ids") or [[]])[0]
        out: list[RetrievedChunk] = []
        for i, text in enumerate(docs):
            meta = metas[i] if i < len(metas) else {}
            cid = ids[i] if i < len(ids) else f"chunk_{i}"
            doc_id = meta.get("doc_id") or meta.get("source") or "unknown"
            out.append(
                RetrievedChunk(
                    doc_id=str(doc_id),
                    chunk_id=str(cid),
                    text=text or "",
                    metadata=meta or {},
                    distance=dists[i] if i < len(dists) else None,
                )
            )
        return out

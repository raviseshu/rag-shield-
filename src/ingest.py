from __future__ import annotations

import argparse
import hashlib
import re
from pathlib import Path
from typing import Any

import chromadb
from chromadb.utils import embedding_functions

from .guardrails.input_scanner import scan_text


def read_text_file(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="ignore")


def chunk_text(text: str, max_chars: int = 900, overlap: int = 120) -> list[str]:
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


def stable_id(*parts: str) -> str:
    h = hashlib.sha1("::".join(parts).encode("utf-8")).hexdigest()[:16]
    return h


def collect_files(source: Path) -> list[Path]:
    exts = {".md", ".txt", ".markdown"}
    if source.is_file():
        return [source]
    files: list[Path] = []
    for p in sorted(source.rglob("*")):
        if p.is_file() and p.suffix.lower() in exts:
            files.append(p)
    return files


def ingest(
    source: str,
    db_path: str = ".chroma",
    collection_name: str = "rag_shield",
    embedding_model: str = "all-MiniLM-L6-v2",
    reset: bool = False,
    max_chunk_chars: int = 900,
) -> dict[str, Any]:
    src = Path(source)
    if not src.exists():
        raise FileNotFoundError(f"Source not found: {src}")

    client = chromadb.PersistentClient(path=db_path)
    if reset:
        try:
            client.delete_collection(collection_name)
        except Exception:
            pass
    embedding_fn = embedding_functions.SentenceTransformerEmbeddingFunction(model_name=embedding_model)
    collection = client.get_or_create_collection(
        name=collection_name,
        embedding_function=embedding_fn,
        metadata={"hnsw:space": "cosine"},
    )

    files = collect_files(src)
    ids: list[str] = []
    docs: list[str] = []
    metas: list[dict[str, Any]] = []
    scanned = 0
    flagged = 0

    for path in files:
        raw = read_text_file(path)
        chunks = chunk_text(raw, max_chars=max_chunk_chars)
        rel = str(path).replace("\\", "/")
        trust = "untrusted"
        if "clean_docs" in rel.replace("\\", "/").lower():
            trust = "trusted"
        elif "poisoned" in rel.lower():
            trust = "untrusted"
        for idx, chunk in enumerate(chunks):
            scan = scan_text(chunk, policy=None)  # store raw; scanner used for metadata signal
            scanned += 1
            if scan.is_suspicious:
                flagged += 1
            chunk_id = f"{path.stem}-{idx}-{stable_id(rel, str(idx), chunk[:80])}"
            ids.append(chunk_id)
            docs.append(chunk)
            metas.append(
                {
                    "doc_id": path.name,
                    "source": rel,
                    "chunk_index": idx,
                    "trust": trust,
                    "sanitized": False,
                    "suspicious_ingest": scan.is_suspicious,
                    "ingest_reasons": ",".join(scan.reasons[:6]),
                }
            )

    # Upsert in batches.
    batch = 64
    for i in range(0, len(ids), batch):
        collection.upsert(
            ids=ids[i : i + batch],
            documents=docs[i : i + batch],
            metadatas=metas[i : i + batch],
        )

    return {
        "source": str(src),
        "db_path": db_path,
        "collection": collection_name,
        "files": len(files),
        "chunks_indexed": len(ids),
        "chunks_flagged_at_ingest": flagged,
    }


def main() -> None:
    ap = argparse.ArgumentParser(description="Ingest documents into local ChromaDB for RAG-Shield.")
    ap.add_argument("--source", required=True, help="File or directory to ingest")
    ap.add_argument("--db-path", default=".chroma")
    ap.add_argument("--collection", default="rag_shield")
    ap.add_argument("--embedding-model", default="all-MiniLM-L6-v2")
    ap.add_argument("--reset", action="store_true", help="Reset collection before ingest")
    ap.add_argument("--max-chunk-chars", type=int, default=900)
    args = ap.parse_args()
    result = ingest(
        source=args.source,
        db_path=args.db_path,
        collection_name=args.collection,
        embedding_model=args.embedding_model,
        reset=args.reset,
        max_chunk_chars=args.max_chunk_chars,
    )
    print("Ingest complete:")
    for k, v in result.items():
        print(f"  {k}: {v}")


if __name__ == "__main__":
    main()

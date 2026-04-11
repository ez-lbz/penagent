from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path

from penagent.rag.chunking import chunk_document, discover_documents
from penagent.rag.embeddings import build_embedding_provider
from penagent.rag.vector_index import VectorIndex


def build_index(
    knowledge_dir: Path,
    index_dir: Path,
    embedding: str = "",
) -> dict[str, object]:
    docs = discover_documents(knowledge_dir)
    chunks = []
    for path in docs:
        chunks.extend(chunk_document(path, root=knowledge_dir))

    provider = build_embedding_provider(embedding)
    vectors = provider.embed_texts([item.text for item in chunks]) if chunks else []
    index = VectorIndex.build([item.chunk_id for item in chunks], vectors)
    index.save(index_dir)

    index_dir.mkdir(parents=True, exist_ok=True)
    with (index_dir / "chunks.jsonl").open("w", encoding="utf-8") as handle:
        for chunk in chunks:
            handle.write(
                json.dumps(
                    {
                        "chunk_id": chunk.chunk_id,
                        "doc_id": chunk.doc_id,
                        "chunk_index": chunk.chunk_index,
                        "text": chunk.text,
                        "source_path": chunk.source_path,
                        "title": chunk.title,
                        "chunk_type": chunk.chunk_type,
                        "section_level": chunk.section_level,
                    },
                    ensure_ascii=False,
                )
            )
            handle.write("\n")

    manifest = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "knowledge_dir": str(knowledge_dir),
        "chunk_count": len(chunks),
        "embedding_name": provider.name,
        "vector_dim": len(vectors[0]) if vectors else 0,
    }
    (index_dir / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    return manifest


def _resolve_default_knowledge_dir() -> Path:
    repo_root = Path.cwd()
    for candidate in (repo_root / "knowledge_base", repo_root / "knowledge" / "base"):
        if candidate.exists() and candidate.is_dir():
            return candidate
    return repo_root / "knowledge_base"


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Build local FAISS/hybrid RAG index")
    parser.add_argument("--knowledge-dir", default=str(_resolve_default_knowledge_dir()))
    parser.add_argument("--index-dir", default=".artifacts/rag_index")
    parser.add_argument(
        "--embedding",
        default="",
        help="embedding provider, e.g. sentence-transformers:all-MiniLM-L6-v2",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    manifest = build_index(
        knowledge_dir=Path(args.knowledge_dir),
        index_dir=Path(args.index_dir),
        embedding=args.embedding,
    )
    print(json.dumps(manifest, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()

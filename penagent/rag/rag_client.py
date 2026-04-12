from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path

from penagent.rag.chunking import DocumentChunk
from penagent.rag.embeddings import EmbeddingProvider, build_embedding_provider
from penagent.rag.lexical import LexicalIndex
from penagent.rag.vector_index import VectorIndex


@dataclass(slots=True)
class RetrievalResult:
    chunk_id: str
    source: str
    score: float
    snippet: str
    metadata: dict[str, object]


class HybridRagClient:
    def __init__(self, index_dir: Path, embedding_provider: EmbeddingProvider | None = None) -> None:
        self.index_dir = index_dir
        self.embedding_provider = embedding_provider
        self.manifest: dict[str, object] = {}
        self.chunks: dict[str, DocumentChunk] = {}
        self.vector_index: VectorIndex | None = None
        self.lexical_index: LexicalIndex | None = None

    def load(self) -> bool:
        manifest_path = self.index_dir / "manifest.json"
        chunks_path = self.index_dir / "chunks.jsonl"
        if not manifest_path.exists() or not chunks_path.exists():
            return False

        self.manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        if self.embedding_provider is None:
            self.embedding_provider = build_embedding_provider(str(self.manifest.get("embedding_name") or ""))

        loaded_chunks: list[DocumentChunk] = []
        with chunks_path.open("r", encoding="utf-8") as handle:
            for raw_line in handle:
                line = raw_line.strip()
                if not line:
                    continue
                payload = json.loads(line)
                chunk = DocumentChunk(
                    chunk_id=str(payload["chunk_id"]),
                    doc_id=str(payload["doc_id"]),
                    chunk_index=int(payload["chunk_index"]),
                    text=str(payload["text"]),
                    source_path=str(payload["source_path"]),
                    title=str(payload["title"]),
                    chunk_type=str(payload["chunk_type"]),
                    section_level=int(payload["section_level"]),
                )
                loaded_chunks.append(chunk)
                self.chunks[chunk.chunk_id] = chunk

        self.vector_index = VectorIndex.load(self.index_dir)
        self.lexical_index = LexicalIndex(loaded_chunks)
        return True

    def retrieve(self, query: str, top_k: int = 5) -> list[RetrievalResult]:
        if not query.strip() or self.vector_index is None or self.lexical_index is None or self.embedding_provider is None:
            return []

        semantic_hits = self.vector_index.search(
            self.embedding_provider.embed_query(query),
            top_k=max(top_k * 3, 8),
        )
        lexical_hits = self.lexical_index.search(query, top_k=max(top_k * 3, 8))

        merged_scores: dict[str, float] = {}
        for chunk_id, score in semantic_hits:
            merged_scores[chunk_id] = merged_scores.get(chunk_id, 0.0) + score * 0.75
        for chunk_id, score in lexical_hits:
            merged_scores[chunk_id] = merged_scores.get(chunk_id, 0.0) + score * 0.35

        results: list[RetrievalResult] = []
        for chunk_id, score in sorted(merged_scores.items(), key=lambda item: item[1], reverse=True):
            chunk = self.chunks.get(chunk_id)
            if chunk is None:
                continue
            bonus = 0.1 if chunk.chunk_type == "code" else 0.0
            if chunk.title and chunk.title.lower() in query.lower():
                bonus += 0.05
            final_score = score + bonus
            results.append(
                RetrievalResult(
                    chunk_id=chunk.chunk_id,
                    source=chunk.source_path,
                    score=final_score,
                    snippet=_trim_snippet(chunk.text),
                    metadata=chunk.metadata,
                )
            )
            if len(results) >= top_k:
                break
        return results


def _trim_snippet(text: str, max_len: int = 320) -> str:
    normalized = " ".join(text.split())
    if len(normalized) <= max_len:
        return normalized
    return normalized[: max_len - 3] + "..."

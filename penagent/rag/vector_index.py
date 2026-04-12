from __future__ import annotations

from dataclasses import dataclass
import json
import math
from pathlib import Path


@dataclass(slots=True)
class VectorIndexData:
    chunk_ids: list[str]
    vectors: list[list[float]]
    dim: int
    faiss_enabled: bool = False


class VectorIndex:
    def __init__(self, data: VectorIndexData) -> None:
        self.data = data
        self._faiss_index = None
        if data.faiss_enabled:
            self._init_faiss_index()

    @classmethod
    def build(cls, chunk_ids: list[str], vectors: list[list[float]]) -> "VectorIndex":
        dim = len(vectors[0]) if vectors else 0
        faiss_enabled = _faiss_available()
        data = VectorIndexData(
            chunk_ids=chunk_ids,
            vectors=vectors,
            dim=dim,
            faiss_enabled=faiss_enabled,
        )
        return cls(data)

    def save(self, index_dir: Path) -> None:
        index_dir.mkdir(parents=True, exist_ok=True)
        data_path = index_dir / "vectors.json"
        data_path.write_text(
            json.dumps(
                {
                    "chunk_ids": self.data.chunk_ids,
                    "vectors": self.data.vectors,
                    "dim": self.data.dim,
                    "faiss_enabled": self.data.faiss_enabled,
                },
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
        if self.data.faiss_enabled and self._faiss_index is not None:
            try:
                import faiss  # type: ignore

                faiss.write_index(self._faiss_index, str(index_dir / "index.faiss"))
            except Exception:
                pass

    @classmethod
    def load(cls, index_dir: Path) -> "VectorIndex":
        payload = json.loads((index_dir / "vectors.json").read_text(encoding="utf-8"))
        data = VectorIndexData(
            chunk_ids=[str(item) for item in payload.get("chunk_ids", [])],
            vectors=[[float(v) for v in row] for row in payload.get("vectors", [])],
            dim=int(payload.get("dim") or 0),
            faiss_enabled=bool(payload.get("faiss_enabled", False)),
        )
        index = cls(data)
        if data.faiss_enabled and (index_dir / "index.faiss").exists() and _faiss_available():
            try:
                import faiss  # type: ignore

                index._faiss_index = faiss.read_index(str(index_dir / "index.faiss"))
            except Exception:
                index._faiss_index = None
        return index

    def search(self, query_vector: list[float], top_k: int = 8) -> list[tuple[str, float]]:
        if not query_vector or not self.data.chunk_ids:
            return []
        if self._faiss_index is not None:
            try:
                return self._search_faiss(query_vector, top_k)
            except Exception:
                pass
        return self._search_python(query_vector, top_k)

    def _search_python(self, query_vector: list[float], top_k: int) -> list[tuple[str, float]]:
        scores: list[tuple[str, float]] = []
        for chunk_id, vector in zip(self.data.chunk_ids, self.data.vectors):
            score = _dot(query_vector, vector)
            scores.append((chunk_id, score))
        scores.sort(key=lambda item: item[1], reverse=True)
        return scores[:top_k]

    def _init_faiss_index(self) -> None:
        if not _faiss_available() or not self.data.vectors:
            return
        try:
            import faiss  # type: ignore
            import numpy as np  # type: ignore

            matrix = np.array(self.data.vectors, dtype="float32")
            index = faiss.IndexFlatIP(matrix.shape[1])
            index.add(matrix)
            self._faiss_index = index
        except Exception:
            self._faiss_index = None

    def _search_faiss(self, query_vector: list[float], top_k: int) -> list[tuple[str, float]]:
        import numpy as np  # type: ignore

        query = np.array([query_vector], dtype="float32")
        scores, positions = self._faiss_index.search(query, top_k)
        results: list[tuple[str, float]] = []
        for score, position in zip(scores[0], positions[0]):
            if position < 0 or position >= len(self.data.chunk_ids):
                continue
            results.append((self.data.chunk_ids[int(position)], float(score)))
        return results


def _dot(left: list[float], right: list[float]) -> float:
    if not left or not right:
        return 0.0
    return sum(a * b for a, b in zip(_normalize(left), _normalize(right)))


def _normalize(values: list[float]) -> list[float]:
    norm = math.sqrt(sum(v * v for v in values))
    if norm <= 0.0:
        return values
    return [v / norm for v in values]


def _faiss_available() -> bool:
    try:
        import faiss  # type: ignore  # noqa: F401

        return True
    except Exception:
        return False

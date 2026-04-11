from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from hashlib import sha1
import math
import os
import re


TOKEN_PATTERN = re.compile(r"[A-Za-z0-9_]+")


class EmbeddingProvider:
    name: str = "base"

    def embed_texts(self, texts: list[str]) -> list[list[float]]:
        raise NotImplementedError

    def embed_query(self, query: str) -> list[float]:
        return self.embed_texts([query])[0]


@dataclass(slots=True)
class HashEmbeddingProvider(EmbeddingProvider):
    dim: int = 256
    name: str = "hash-v1"

    def embed_texts(self, texts: list[str]) -> list[list[float]]:
        vectors: list[list[float]] = []
        for text in texts:
            vector = [0.0] * self.dim
            for token in _tokenize(text):
                bucket = int(sha1(token.encode("utf-8")).hexdigest(), 16) % self.dim
                vector[bucket] += 1.0
            vectors.append(_l2_normalize(vector))
        return vectors


class SentenceTransformerEmbeddingProvider(EmbeddingProvider):
    def __init__(self, model_name: str) -> None:
        from sentence_transformers import SentenceTransformer  # type: ignore

        self.name = f"sentence-transformers:{model_name}"
        self._model = SentenceTransformer(model_name)

    def embed_texts(self, texts: list[str]) -> list[list[float]]:
        values = self._model.encode(texts, normalize_embeddings=True)
        return [list(map(float, row)) for row in values]


def build_embedding_provider(preferred: str = "") -> EmbeddingProvider:
    provider = preferred.strip().lower()
    if provider.startswith("sentence-transformers:"):
        model_name = provider.split(":", 1)[1]
        try:
            return SentenceTransformerEmbeddingProvider(model_name=model_name)
        except Exception:
            return HashEmbeddingProvider()

    env_model = os.getenv("PENAGENT_EMBEDDING_MODEL", "").strip()
    if env_model:
        try:
            return SentenceTransformerEmbeddingProvider(model_name=env_model)
        except Exception:
            return HashEmbeddingProvider()

    return HashEmbeddingProvider()


def _tokenize(text: str) -> Iterable[str]:
    for item in TOKEN_PATTERN.findall(text.lower()):
        yield item


def _l2_normalize(values: list[float]) -> list[float]:
    norm = math.sqrt(sum(v * v for v in values))
    if norm <= 0.0:
        return values
    return [v / norm for v in values]

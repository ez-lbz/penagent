from __future__ import annotations

from collections import Counter
import math
import re

from penagent.rag.chunking import DocumentChunk


TOKEN_PATTERN = re.compile(r"[A-Za-z0-9_]+")


class LexicalIndex:
    def __init__(self, chunks: list[DocumentChunk]) -> None:
        self.chunks = chunks
        self._doc_lens: dict[str, int] = {}
        self._term_freq: dict[str, Counter[str]] = {}
        self._doc_freq: Counter[str] = Counter()
        for chunk in chunks:
            tokens = _tokenize(chunk.text)
            tf = Counter(tokens)
            self._term_freq[chunk.chunk_id] = tf
            self._doc_lens[chunk.chunk_id] = len(tokens)
            for term in tf:
                self._doc_freq[term] += 1
        self.avg_doc_len = (
            sum(self._doc_lens.values()) / len(self._doc_lens) if self._doc_lens else 0.0
        )

    def search(self, query: str, top_k: int = 8) -> list[tuple[str, float]]:
        tokens = _tokenize(query)
        if not tokens:
            return []
        scores: dict[str, float] = {}
        n_docs = max(len(self._doc_lens), 1)
        k1 = 1.5
        b = 0.75
        for chunk_id, tf in self._term_freq.items():
            doc_len = self._doc_lens.get(chunk_id, 0)
            score = 0.0
            for term in tokens:
                freq = tf.get(term, 0)
                if freq <= 0:
                    continue
                df = self._doc_freq.get(term, 0)
                idf = math.log(1 + (n_docs - df + 0.5) / (df + 0.5))
                denom = freq + k1 * (1 - b + b * doc_len / max(self.avg_doc_len, 1.0))
                score += idf * ((freq * (k1 + 1)) / max(denom, 1e-9))
            if score > 0:
                scores[chunk_id] = score
        ranked = sorted(scores.items(), key=lambda item: item[1], reverse=True)
        return ranked[:top_k]


def _tokenize(text: str) -> list[str]:
    return TOKEN_PATTERN.findall(text.lower())

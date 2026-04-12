from __future__ import annotations

from pathlib import Path

from penagent.models import ReconSnapshot
from penagent.rag.rag_client import HybridRagClient, RetrievalResult


class HeuristicKnowledgeBase:
    """Knowledge fallback used after direct evidence-driven planning."""

    def suggest_paths(
        self,
        snapshot: ReconSnapshot,
        hint_content: str | None = None,
    ) -> list[str]:
        suggestions: list[str] = []
        hint = (hint_content or "").lower()

        if "id" in hint or "参数" in hint or "注入" in hint:
            suggestions.append("parameter-injection")
        if "签名" in hint or "加密" in hint:
            suggestions.append("frontend-signature")

        for surface in snapshot.attack_surfaces:
            suggestions.extend(_map_surface_to_paths(surface))
        if not suggestions:
            suggestions.append("homepage-no-entry")
        return self._dedupe(suggestions)

    def _dedupe(self, values: list[str]) -> list[str]:
        ordered: list[str] = []
        for value in values:
            if value and value not in ordered:
                ordered.append(value)
        return ordered


class RetrievalKnowledgeBase:
    def __init__(
        self,
        rag_client: HybridRagClient | None = None,
        fallback: HeuristicKnowledgeBase | None = None,
    ) -> None:
        self.fallback = fallback or HeuristicKnowledgeBase()
        self.rag_client = rag_client
        self._rag_ready = bool(rag_client and rag_client.load())

    @classmethod
    def auto(cls, index_dir: str | Path = ".artifacts/rag_index") -> "RetrievalKnowledgeBase":
        index_path = Path(index_dir)
        if not index_path.exists():
            return cls(rag_client=None)
        client = HybridRagClient(index_path)
        return cls(rag_client=client)

    def retrieve(self, query: str, top_k: int = 5) -> list[dict[str, object]]:
        if not self._rag_ready or self.rag_client is None:
            return []
        hits = self.rag_client.retrieve(query=query, top_k=top_k)
        return [self._result_to_dict(item) for item in hits]

    def suggest_paths(self, snapshot: ReconSnapshot, hint_content: str | None = None) -> list[str]:
        heuristic_paths = self.fallback.suggest_paths(snapshot=snapshot, hint_content=hint_content)
        query = self._build_query(snapshot=snapshot, hint_content=hint_content)
        hits = self.retrieve(query, top_k=6)
        rag_paths: list[str] = []
        for hit in hits:
            snippet = str(hit.get("snippet") or "").lower()
            rag_paths.extend(_infer_paths_from_text(snippet))
        return self.fallback._dedupe(heuristic_paths + rag_paths)

    def suggest_payload_references(
        self,
        attack_path: str,
        snapshot: ReconSnapshot,
        hint_content: str | None,
        top_k: int = 3,
    ) -> list[dict[str, object]]:
        query = f"{attack_path} {self._build_query(snapshot=snapshot, hint_content=hint_content)}"
        hits = self.retrieve(query=query, top_k=top_k)
        if hits:
            return hits
        return [
            {
                "source": "heuristic",
                "score": 0.1,
                "snippet": f"fallback guidance for {attack_path}",
                "metadata": {"chunk_type": "heuristic", "title": "fallback"},
            }
        ]

    def _build_query(self, snapshot: ReconSnapshot, hint_content: str | None) -> str:
        return " ".join(
            [
                " ".join(snapshot.attack_surfaces),
                " ".join(snapshot.fingerprint_tags),
                hint_content or "",
            ]
        ).strip()

    def _result_to_dict(self, value: RetrievalResult) -> dict[str, object]:
        return {
            "chunk_id": value.chunk_id,
            "source": value.source,
            "score": value.score,
            "snippet": value.snippet,
            "metadata": dict(value.metadata),
        }


def _infer_paths_from_text(text: str) -> list[str]:
    paths: list[str] = []
    if "xss" in text:
        paths.append("xss-injection")
    if "xxe" in text or "xml" in text:
        paths.append("xxe-injection")
    if "prototype pollution" in text:
        paths.append("prototype-pollution")
    if "parameter" in text or "sql" in text:
        paths.append("parameter-injection")
    if "signature" in text or "frontend" in text:
        paths.append("frontend-signature")
    return paths


def _map_surface_to_paths(surface: str) -> list[str]:
    normalized = (surface or "").strip().lower()
    mapping = {
        "parameter-injection": ["parameter-injection"],
        "frontend-signature": ["frontend-signature"],
        "homepage-no-entry": ["homepage-no-entry"],
        "api-schema": ["enumerate-api-surface"],
        "api-endpoints": ["enumerate-api-surface", "run-shell-recon"],
        "auth-surface": ["probe-auth-surface", "enumerate-api-surface"],
        "authenticated-http": ["probe-auth-surface"],
        "graphql": ["enumerate-api-surface"],
        "admin": ["inspect-admin-surface"],
        "debug": ["inspect-admin-surface"],
        "upload": ["execute-python-poc", "fuzz-content-surface"],
    }
    return list(mapping.get(normalized, []))

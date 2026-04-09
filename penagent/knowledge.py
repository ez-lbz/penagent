from __future__ import annotations

from penagent.models import ReconSnapshot


class HeuristicKnowledgeBase:
    """Lightweight knowledge hints for the M1 single-challenge loop."""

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

        suggestions.extend(snapshot.attack_surfaces)
        if not suggestions:
            suggestions.append("homepage-no-entry")
        return self._dedupe(suggestions)

    def _dedupe(self, values: list[str]) -> list[str]:
        ordered: list[str] = []
        for value in values:
            if value and value not in ordered:
                ordered.append(value)
        return ordered

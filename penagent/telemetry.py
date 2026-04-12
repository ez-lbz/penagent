from __future__ import annotations

from dataclasses import asdict, dataclass, field
import json
from pathlib import Path
import sys

from penagent.models import Phase, RunState


@dataclass(slots=True)
class TraceEvent:
    index: int
    phase: str
    round_index: int
    step_index: int
    message: str
    tool: str = ""
    scenario: str = ""
    outcome: str = ""
    metadata: dict[str, str] = field(default_factory=dict)


class TraceRecorder:
    def __init__(self, console_enabled: bool = True) -> None:
        self.events: list[TraceEvent] = []
        self.console_enabled = console_enabled

    def record(
        self,
        state: RunState,
        message: str,
        tool: str = "",
        scenario: str = "",
        outcome: str = "",
        metadata: dict[str, str] | None = None,
    ) -> None:
        event = TraceEvent(
            index=len(self.events) + 1,
            phase=state.phase.value if isinstance(state.phase, Phase) else str(state.phase),
            round_index=state.round_index,
            step_index=state.step_index,
            message=message,
            tool=tool,
            scenario=scenario,
            outcome=outcome,
            metadata=dict(metadata or {}),
        )
        self.events.append(event)
        if self.console_enabled:
            print(self._format_event(event), file=sys.stderr, flush=True)

    def write_jsonl(self, path: str) -> None:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("w", encoding="utf-8") as handle:
            for event in self.events:
                handle.write(json.dumps(asdict(event), ensure_ascii=False))
                handle.write("\n")

    def _format_event(self, event: TraceEvent) -> str:
        parts = [
            f"[{event.index}]",
            f"phase={event.phase}",
            f"round={event.round_index}",
            f"step={event.step_index}",
            event.message,
        ]
        if event.tool:
            parts.append(f"tool={event.tool}")
        if event.scenario:
            parts.append(f"scenario={event.scenario}")
        if event.outcome:
            parts.append(f"outcome={event.outcome}")
        if event.metadata:
            compact = ", ".join(f"{key}={value}" for key, value in sorted(event.metadata.items()))
            if compact:
                parts.append(compact)
        return " | ".join(parts)

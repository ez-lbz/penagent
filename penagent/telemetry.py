from __future__ import annotations

from dataclasses import asdict, dataclass, field
import json
from pathlib import Path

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
    def __init__(self) -> None:
        self.events: list[TraceEvent] = []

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

    def write_jsonl(self, path: str) -> None:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("w", encoding="utf-8") as handle:
            for event in self.events:
                handle.write(json.dumps(asdict(event), ensure_ascii=False))
                handle.write("\n")

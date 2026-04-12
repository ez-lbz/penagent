from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Phase(str, Enum):
    FETCH_CHALLENGE = "fetch_challenge"
    RECON = "recon"
    ATTACK_PLAN = "attack_plan"
    EXECUTE_STEP = "execute_step"
    EVALUATE = "evaluate"
    ADVISOR_REVIEW = "advisor_review"
    FETCH_HINT = "fetch_hint"
    NEXT_ROUND = "next_round"
    SUCCESS = "success"
    STOPPED = "stopped"


@dataclass(slots=True)
class ChallengeDefinition:
    challenge_id: str
    title: str
    category: str
    target: str
    entry_url: str
    known_limits: list[str] = field(default_factory=list)
    expected_flag: str | None = None
    level: int | None = None
    total_score: int = 0
    total_got_score: int = 0
    flag_count: int = 0
    flag_got_count: int = 0
    instance_status: str = ""
    entrypoints: list[str] = field(default_factory=list)


@dataclass(slots=True)
class HintStatus:
    requested: bool = False
    content: str | None = None


@dataclass(slots=True)
class ReconSnapshot:
    title: str = ""
    body_keywords: list[str] = field(default_factory=list)
    fingerprint_tags: list[str] = field(default_factory=list)
    attack_surfaces: list[str] = field(default_factory=list)


@dataclass(slots=True)
class AttemptRecord:
    round: int
    step: int
    action: str
    tool: str
    outcome: str
    evidence: str
    reason: str = ""
    node_id: str = ""
    failure_category: str = ""


@dataclass(slots=True)
class CurrentPlan:
    objective: str = ""
    candidate_paths: list[str] = field(default_factory=list)
    blocked_paths: list[str] = field(default_factory=list)
    blocked_node_ids: list[str] = field(default_factory=list)
    active_path: str | None = None
    active_node_id: str | None = None
    recent_action_fingerprints: list[str] = field(default_factory=list)
    task_graph: dict[str, object] = field(default_factory=dict)
    knowledge_refs: dict[str, list[dict[str, object]]] = field(default_factory=dict)


@dataclass(slots=True)
class FinalResult:
    solved: bool = False
    flag: str | None = None


@dataclass(slots=True)
class ActionRequest:
    tool_name: str
    scenario: str
    objective: str
    payload: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class ToolResponse:
    success: bool
    evidence: str
    flag: str | None = None
    reason: str = ""
    fingerprint_tags: list[str] = field(default_factory=list)
    attack_surfaces: list[str] = field(default_factory=list)
    next_action: str | None = None
    findings: list[dict[str, object]] = field(default_factory=list)


@dataclass(slots=True)
class AdvisorDecision:
    blocked_paths: list[str] = field(default_factory=list)
    blocked_node_ids: list[str] = field(default_factory=list)
    candidate_paths: list[str] = field(default_factory=list)
    need_full_recon: bool = False
    should_request_hint: bool = False
    reason: str = ""


@dataclass(slots=True)
class EvidenceRecord:
    phase: str
    tool: str
    summary: str
    metadata: dict[str, str] = field(default_factory=dict)


@dataclass(slots=True)
class RunState:
    challenge: ChallengeDefinition | None = None
    phase: Phase = Phase.FETCH_CHALLENGE
    round_index: int = 1
    step_index: int = 0
    total_steps: int = 0
    consecutive_fail_rounds: int = 0
    round_had_success: bool = False
    advisor_interval_steps: int = 2
    need_full_recon: bool = True
    hint_status: HintStatus = field(default_factory=HintStatus)
    recon_snapshot: ReconSnapshot = field(default_factory=ReconSnapshot)
    findings: list[dict[str, object]] = field(default_factory=list)
    attempt_history: list[AttemptRecord] = field(default_factory=list)
    current_plan: CurrentPlan = field(default_factory=CurrentPlan)
    final_result: FinalResult = field(default_factory=FinalResult)
    last_response: ToolResponse | None = None
    zone_id: str = "zone-1"
    stage_id: str = "stage-1"
    current_zone_progress: int = 0
    required_flags: int = 14
    submitted_flags_count: int = 0

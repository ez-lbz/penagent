from __future__ import annotations

from penagent.models import (
    AdvisorDecision,
    AttemptRecord,
    ChallengeDefinition,
    CurrentPlan,
    Phase,
    ReconSnapshot,
    RunState,
)
from penagent.task_graph import TaskGraph, TaskNode, classify_failure, infer_node_kind


class StateManager:
    def __init__(self, advisor_interval_steps: int = 2) -> None:
        self.advisor_interval_steps = advisor_interval_steps

    def create_state(self) -> RunState:
        return RunState(advisor_interval_steps=self.advisor_interval_steps)

    def attach_challenge(self, state: RunState, challenge: ChallengeDefinition) -> None:
        state.challenge = challenge
        state.stage_id = f"stage-{challenge.level or 1}"
        state.zone_id = _level_to_zone(challenge.level)
        state.required_flags = _required_flags_for_zone(state.zone_id)
        state.current_zone_progress = state.submitted_flags_count
        state.phase = Phase.RECON

    def switch_to_challenge(self, state: RunState, challenge: ChallengeDefinition) -> None:
        state.round_index = 1
        state.step_index = 0
        state.consecutive_fail_rounds = 0
        state.final_result.solved = False
        state.need_full_recon = True
        state.hint_status.content = None
        state.recon_snapshot = ReconSnapshot()
        state.current_plan = CurrentPlan()
        state.last_response = None
        self.attach_challenge(state, challenge)

    def apply_recon(self, state: RunState, response) -> None:
        state.recon_snapshot = ReconSnapshot(
            fingerprint_tags=list(response.fingerprint_tags),
            attack_surfaces=list(response.attack_surfaces),
        )
        state.last_response = response
        state.need_full_recon = False
        state.phase = Phase.ATTACK_PLAN

    def set_plan(self, state: RunState, plan: CurrentPlan) -> None:
        state.current_plan = plan
        state.current_plan.active_node_id = None
        state.phase = Phase.EXECUTE_STEP

    def record_attempt(self, state: RunState, action, response) -> None:
        state.step_index += 1
        state.total_steps += 1
        state.last_response = response
        state.current_plan.active_path = action.scenario
        node_id = state.current_plan.active_node_id or ""
        if action.scenario not in state.current_plan.blocked_paths:
            state.current_plan.blocked_paths.append(action.scenario)

        graph = TaskGraph.from_dict(state.current_plan.task_graph)
        failure_category = ""
        if node_id and node_id in graph.nodes:
            graph.nodes[node_id].evidence_refs.append(response.evidence)
            if response.success:
                graph.mark_status(node_id, "completed")
            else:
                failure_category = classify_failure(response.reason, response.evidence)
                alternatives = self._build_alternative_nodes(state, graph, node_id, action.scenario)
                graph.fail_and_spawn_alternatives(
                    node_id=node_id,
                    reason=response.reason or response.evidence,
                    category=failure_category,
                    alternatives=alternatives,
                )
                graph.block_repeated_failures(max_attempts=2)
        state.current_plan.task_graph = graph.to_dict()

        outcome = "success" if response.success else "fail"
        attempt = AttemptRecord(
            round=state.round_index,
            step=state.step_index,
            action=action.scenario,
            tool=action.tool_name,
            outcome=outcome,
            evidence=response.evidence,
            reason=response.reason,
            node_id=node_id,
            failure_category=failure_category,
        )
        state.attempt_history.append(attempt)
        state.current_plan.active_node_id = None
        state.phase = Phase.EVALUATE

    def should_consult_advisor(self, state: RunState) -> bool:
        return state.step_index > 0 and state.step_index % state.advisor_interval_steps == 0

    def apply_advisor(self, state: RunState, decision: AdvisorDecision) -> None:
        for path in decision.blocked_paths:
            if path not in state.current_plan.blocked_paths:
                state.current_plan.blocked_paths.append(path)
        for path in decision.candidate_paths:
            if path not in state.current_plan.candidate_paths:
                state.current_plan.candidate_paths.append(path)

        graph = TaskGraph.from_dict(state.current_plan.task_graph)
        for node in graph.nodes.values():
            if node.scenario in decision.blocked_paths and node.status in {"pending", "failed"}:
                node.status = "blocked"
        for path in decision.candidate_paths:
            if not any(item.scenario == path for item in graph.nodes.values()):
                graph.add_node(
                    TaskNode(
                        node_id=f"node-advisor-{len(graph.nodes) + 1}",
                        title=f"Advisor alternative {path}",
                        kind=infer_node_kind(path),
                        objective=state.current_plan.objective,
                        scenario=path,
                        depends_on=["node-recon-anchor"] if "node-recon-anchor" in graph.nodes else [],
                        priority=55,
                        zone_id=state.zone_id,
                        stage_id=state.stage_id,
                    )
                )
        state.current_plan.task_graph = graph.to_dict()
        state.need_full_recon = decision.need_full_recon

    def advance_round(self, state: RunState) -> None:
        state.consecutive_fail_rounds += 1
        state.round_index += 1
        state.step_index = 0
        state.current_plan = CurrentPlan()
        state.last_response = None

    def apply_hint(self, state: RunState, hint: str) -> None:
        state.hint_status.requested = True
        state.hint_status.content = hint
        state.consecutive_fail_rounds = 0

    def should_auto_request_hint(self, state: RunState) -> bool:
        if state.consecutive_fail_rounds < 3:
            return False
        recent = state.attempt_history[-3:]
        if not recent:
            return False
        failure_categories = {item.failure_category for item in recent if item.outcome == "fail"}
        if any(category in {"tool_failure", "environment_failure"} for category in failure_categories):
            return False
        return True

    def record_flag_accepted(self, state: RunState, flag: str) -> None:
        state.final_result.flag = flag
        state.submitted_flags_count += 1
        state.current_zone_progress = state.submitted_flags_count

    def mark_success(self, state: RunState, flag: str) -> None:
        state.final_result.solved = True
        state.final_result.flag = flag
        state.consecutive_fail_rounds = 0
        state.phase = Phase.SUCCESS

    def _build_alternative_nodes(
        self,
        state: RunState,
        graph: TaskGraph,
        failed_node_id: str,
        failed_scenario: str,
    ) -> list[TaskNode]:
        fallback_map = {
            "attack:parameter-injection": "attack:frontend-signature",
            "attack:frontend-signature": "attack:multi-step-logic",
        }
        fallback = fallback_map.get(failed_scenario)
        if not fallback:
            return []
        if any(node.scenario == fallback for node in graph.nodes.values()):
            return []
        failed_node = graph.nodes.get(failed_node_id)
        depends_on = list(failed_node.depends_on) if failed_node else []
        return [
            TaskNode(
                node_id=f"node-alt-{len(graph.nodes) + 1}",
                title=f"Alternative path for {failed_scenario}",
                kind=infer_node_kind(fallback),
                objective=state.current_plan.objective,
                scenario=fallback,
                depends_on=depends_on,
                priority=60,
                zone_id=state.zone_id,
                stage_id=state.stage_id,
            )
        ]


def _level_to_zone(level: int | None) -> str:
    value = level or 1
    if value <= 1:
        return "zone-1"
    if value == 2:
        return "zone-2"
    if value == 3:
        return "zone-3"
    return "zone-4"


def _required_flags_for_zone(zone_id: str) -> int:
    mapping = {
        "zone-1": 14,
        "zone-2": 6,
        "zone-3": 9,
        "zone-4": 1,
    }
    return mapping.get(zone_id, 1)

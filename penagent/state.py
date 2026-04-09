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


class StateManager:
    def __init__(self, advisor_interval_steps: int = 2) -> None:
        self.advisor_interval_steps = advisor_interval_steps

    def create_state(self) -> RunState:
        return RunState(advisor_interval_steps=self.advisor_interval_steps)

    def attach_challenge(self, state: RunState, challenge: ChallengeDefinition) -> None:
        state.challenge = challenge
        state.phase = Phase.RECON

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
        state.phase = Phase.EXECUTE_STEP

    def record_attempt(self, state: RunState, action, response) -> None:
        state.step_index += 1
        state.total_steps += 1
        state.last_response = response
        state.current_plan.active_path = action.scenario
        if action.scenario not in state.current_plan.blocked_paths:
            state.current_plan.blocked_paths.append(action.scenario)

        outcome = "success" if response.success else "fail"
        attempt = AttemptRecord(
            round=state.round_index,
            step=state.step_index,
            action=action.scenario,
            tool=action.tool_name,
            outcome=outcome,
            evidence=response.evidence,
            reason=response.reason,
        )
        state.attempt_history.append(attempt)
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

    def mark_success(self, state: RunState, flag: str) -> None:
        state.final_result.solved = True
        state.final_result.flag = flag
        state.consecutive_fail_rounds = 0
        state.phase = Phase.SUCCESS

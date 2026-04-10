from __future__ import annotations

from penagent.knowledge import HeuristicKnowledgeBase
from penagent.models import ActionRequest, AdvisorDecision, CurrentPlan, RunState


class MainAgent:
    def __init__(self, knowledge_base: HeuristicKnowledgeBase | None = None) -> None:
        self.knowledge_base = knowledge_base or HeuristicKnowledgeBase()

    def build_recon_request(self, state: RunState) -> ActionRequest:
        challenge = state.challenge
        if challenge is None:
            raise ValueError("challenge must be loaded before recon")

        target = self._resolve_target(challenge.entry_url, challenge.target)
        return ActionRequest(
            tool_name="browser",
            scenario="recon:homepage",
            objective="收集首页特征并建立首轮攻击面",
            payload={"target": target},
        )

    def build_attack_plan(self, state: RunState) -> CurrentPlan:
        suggestions = self.knowledge_base.suggest_paths(
            snapshot=state.recon_snapshot,
            hint_content=state.hint_status.content,
        )
        return CurrentPlan(
            objective="获取可验证证据并尝试提交 flag",
            candidate_paths=[f"attack:{item}" for item in suggestions],
        )

    def choose_action(self, state: RunState, tool_registry) -> ActionRequest | None:
        if state.challenge is None:
            return None
        target = self._resolve_target(state.challenge.entry_url, state.challenge.target)
        for scenario in state.current_plan.candidate_paths:
            if scenario in state.current_plan.blocked_paths:
                continue
            tool_name = tool_registry.recommend_tool(scenario)
            if tool_name is None:
                continue
            return ActionRequest(
                tool_name=tool_name,
                scenario=scenario,
                objective=state.current_plan.objective,
                payload={"target": target},
            )
        return None

    def has_available_actions(self, state: RunState, tool_registry) -> bool:
        return self.choose_action(state, tool_registry) is not None

    def _resolve_target(self, entry_url: str, target: str) -> str:
        return entry_url or target


class AdvisorAgent:
    def review(self, state: RunState) -> AdvisorDecision:
        if not state.attempt_history:
            return AdvisorDecision(reason="当前无可复盘动作")

        last_attempt = state.attempt_history[-1]
        blocked_paths = [last_attempt.action] if last_attempt.outcome == "fail" else []
        recent_actions = [item.action for item in state.attempt_history[-2:]]
        repeated = len(recent_actions) == 2 and recent_actions[0] == recent_actions[1]
        reason = "最近两次动作重复失败，建议换路" if repeated else "冻结最近失败路径，避免同轮重复尝试"
        return AdvisorDecision(
            blocked_paths=blocked_paths,
            need_full_recon=False,
            reason=reason,
        )

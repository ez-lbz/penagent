from __future__ import annotations

import re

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
        state.round_had_success = False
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
        self._merge_findings(state, response.findings)
        state.last_response = response
        state.need_full_recon = False
        state.phase = Phase.ATTACK_PLAN

    def set_plan(self, state: RunState, plan: CurrentPlan) -> None:
        existing_plan = state.current_plan
        if existing_plan.task_graph and plan.task_graph:
            merged_graph = self._merge_task_graphs(
                current=TaskGraph.from_dict(existing_plan.task_graph),
                incoming=TaskGraph.from_dict(plan.task_graph),
            )
            plan.task_graph = merged_graph.to_dict()
        if existing_plan.blocked_paths:
            plan.blocked_paths = list(dict.fromkeys([*existing_plan.blocked_paths, *plan.blocked_paths]))
        if existing_plan.blocked_node_ids:
            plan.blocked_node_ids = list(dict.fromkeys([*existing_plan.blocked_node_ids, *plan.blocked_node_ids]))
        if existing_plan.knowledge_refs:
            merged_refs = dict(existing_plan.knowledge_refs)
            merged_refs.update(plan.knowledge_refs)
            plan.knowledge_refs = merged_refs
        state.current_plan = plan
        state.current_plan.active_node_id = None
        state.phase = Phase.EXECUTE_STEP

    def record_attempt(self, state: RunState, action, response) -> None:
        state.step_index += 1
        state.total_steps += 1
        state.last_response = response
        state.current_plan.active_path = action.scenario
        node_id = state.current_plan.active_node_id or ""

        graph = TaskGraph.from_dict(state.current_plan.task_graph)
        failure_category = ""
        if response.success:
            state.round_had_success = True
        if node_id and node_id in graph.nodes:
            graph.nodes[node_id].evidence_refs.append(response.evidence)
            if response.success:
                graph.mark_status(node_id, "completed")
                followups = self._build_followup_nodes_from_findings(state, graph, response.findings)
                for node in followups:
                    if node.node_id not in graph.nodes:
                        graph.add_node(node)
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
        self._merge_findings(state, response.findings)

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
        fingerprint = _action_fingerprint(action.scenario, action.payload, response.evidence)
        state.current_plan.recent_action_fingerprints.append(fingerprint)
        state.current_plan.recent_action_fingerprints = state.current_plan.recent_action_fingerprints[-8:]
        state.current_plan.active_node_id = None
        state.phase = Phase.EVALUATE

    def should_consult_advisor(self, state: RunState) -> bool:
        return state.step_index > 0 and state.step_index % state.advisor_interval_steps == 0

    def apply_advisor(self, state: RunState, decision: AdvisorDecision) -> None:
        for path in decision.blocked_paths:
            if path not in state.current_plan.blocked_paths:
                state.current_plan.blocked_paths.append(path)
        for node_id in decision.blocked_node_ids:
            if node_id not in state.current_plan.blocked_node_ids:
                state.current_plan.blocked_node_ids.append(node_id)
        for path in decision.candidate_paths:
            if path not in state.current_plan.candidate_paths:
                state.current_plan.candidate_paths.append(path)

        graph = TaskGraph.from_dict(state.current_plan.task_graph)
        for node in graph.nodes.values():
            if node.node_id in decision.blocked_node_ids and node.status in {"pending", "failed", "in_progress"}:
                node.status = "blocked"
            elif node.scenario in decision.blocked_paths and node.status in {"pending", "failed"}:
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
        if state.round_had_success:
            state.consecutive_fail_rounds = 0
        else:
            state.consecutive_fail_rounds += 1
        state.round_index += 1
        state.step_index = 0
        state.round_had_success = False
        previous_plan = state.current_plan
        state.current_plan = CurrentPlan(
            objective=previous_plan.objective,
            candidate_paths=list(previous_plan.candidate_paths),
            blocked_paths=list(previous_plan.blocked_paths),
            blocked_node_ids=list(previous_plan.blocked_node_ids),
            recent_action_fingerprints=[],
            task_graph=dict(previous_plan.task_graph),
            knowledge_refs=dict(previous_plan.knowledge_refs),
        )
        state.last_response = None

    def apply_hint(self, state: RunState, hint: str) -> None:
        state.hint_status.requested = True
        state.hint_status.content = hint
        state.consecutive_fail_rounds = 0
        state.round_had_success = False

    def should_auto_request_hint(self, state: RunState) -> bool:
        if state.consecutive_fail_rounds < 3:
            return False
        recent = state.attempt_history[-3:]
        if not recent:
            return False
        failure_categories = {item.failure_category for item in recent if item.outcome == "fail"}
        if any(category in {"tool_failure"} for category in failure_categories):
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
        state.round_had_success = True
        state.phase = Phase.SUCCESS

    def _build_alternative_nodes(
        self,
        state: RunState,
        graph: TaskGraph,
        failed_node_id: str,
        failed_scenario: str,
    ) -> list[TaskNode]:
        last_response = state.last_response
        if last_response is not None and last_response.reason == "paths-found":
            discovered_nodes = self._build_discovered_path_nodes(
                state=state,
                graph=graph,
                evidence=last_response.evidence,
                failed_scenario=failed_scenario,
            )
            if discovered_nodes:
                return discovered_nodes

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

    def _build_discovered_path_nodes(
        self,
        state: RunState,
        graph: TaskGraph,
        evidence: str,
        failed_scenario: str,
    ) -> list[TaskNode]:
        urls = _extract_urls(evidence)
        if not urls:
            return []
        urls = _prioritize_discovered_urls(urls)
        nodes: list[TaskNode] = []
        existing_targets = {node.payload.get("target", "") for node in graph.nodes.values()}
        for index, url in enumerate(urls[:5], start=1):
            if url in existing_targets:
                continue
            scenario = "attack:inspect-structured-resource" if _should_use_http_fetch(url) else "attack:inspect-discovered-path"
            tool_name = "http_request"
            nodes.append(
                TaskNode(
                    node_id=f"node-discovered-{len(graph.nodes) + index}",
                    title=f"Inspect discovered path {url}",
                    kind="validate",
                    objective=f"Follow up on path discovered from {failed_scenario}",
                    scenario=scenario,
                    tool_name=tool_name,
                    payload={"target": url},
                    depends_on=["node-recon-anchor"] if "node-recon-anchor" in graph.nodes else [],
                    priority=85 - index,
                    evidence_refs=[evidence],
                    zone_id=state.zone_id,
                    stage_id=state.stage_id,
                )
            )
        return nodes

    def _merge_task_graphs(self, current: TaskGraph, incoming: TaskGraph) -> TaskGraph:
        merged = TaskGraph(nodes=list(current.nodes.values()))
        for node in incoming.nodes.values():
            existing = merged.nodes.get(node.node_id)
            if existing is None:
                merged.add_node(node)
                continue
            if existing.status in {"completed", "failed", "blocked", "in_progress"}:
                node.status = existing.status
                node.failure_reason = existing.failure_reason or node.failure_reason
                node.failure_category = existing.failure_category or node.failure_category
                node.attempts = max(existing.attempts, node.attempts)
                node.evidence_refs = list(dict.fromkeys([*existing.evidence_refs, *node.evidence_refs]))
            merged.nodes[node.node_id] = node
        return merged

    def _merge_findings(self, state: RunState, findings: list[dict[str, object]]) -> None:
        if not findings:
            return
        existing_keys = {_finding_key(item) for item in state.findings}
        for finding in findings:
            if not isinstance(finding, dict):
                continue
            key = _finding_key(finding)
            if key in existing_keys:
                continue
            state.findings.append(dict(finding))
            existing_keys.add(key)

    def _build_followup_nodes_from_findings(
        self,
        state: RunState,
        graph: TaskGraph,
        findings: list[dict[str, object]],
    ) -> list[TaskNode]:
        if state.challenge is None:
            return []
        base_url = state.challenge.entry_url.rstrip("/")
        existing_targets = {node.payload.get("target", "") for node in graph.nodes.values()}
        nodes: list[TaskNode] = []
        for finding in findings:
            if not isinstance(finding, dict) or str(finding.get("kind")) != "endpoint":
                continue
            path = str(finding.get("path") or "").strip()
            if not path.startswith("/"):
                continue
            method = str(finding.get("method") or "GET").upper()
            payload = _build_endpoint_probe_payload(base_url=base_url, path=path, finding=finding)
            target = str(payload.get("target") or "")
            if target in existing_targets:
                continue
            signals = [str(item) for item in list(finding.get("signals") or [])]
            priority = 78
            if "auth" in signals:
                priority += 6
            if "admin" in signals or "debug" in signals:
                priority += 4
            nodes.append(
                TaskNode(
                    node_id=f"node-finding-{len(graph.nodes) + len(nodes) + 1}",
                    title=f"Probe discovered endpoint {path}",
                    kind="validate",
                    objective="Probe discovered endpoint from prior evidence",
                    scenario="attack:probe-discovered-endpoint",
                    tool_name="http_request",
                    payload=payload,
                    depends_on=["node-recon-anchor"] if "node-recon-anchor" in graph.nodes else [],
                    priority=priority,
                    evidence_refs=[str(finding.get("summary") or f"discovered endpoint {method} {path}")],
                    zone_id=state.zone_id,
                    stage_id=state.stage_id,
                )
            )
        return nodes[:6]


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


def _extract_urls(text: str) -> list[str]:
    pattern = re.compile(r"https?://[^,\s]+")
    ordered: list[str] = []
    for match in pattern.findall(text):
        normalized = match.rstrip(",")
        if normalized not in ordered:
            ordered.append(normalized)
    return ordered


def _prioritize_discovered_urls(urls: list[str]) -> list[str]:
    deduped: list[str] = []
    seen: set[str] = set()
    for url in urls:
        normalized = url.rstrip("/") if url.endswith("/") and not url.endswith("//") else url
        if normalized in seen:
            continue
        seen.add(normalized)
        deduped.append(normalized)
    return sorted(deduped, key=_discovered_url_priority)


def _discovered_url_priority(url: str) -> tuple[int, str]:
    lowered = url.lower()
    score = 0

    high_signal_keywords = (
        "openapi",
        "swagger",
        "api-doc",
        "docs",
        "redoc",
        "graphql",
        "schema",
        "spec",
        "admin",
        "debug",
        "test",
        "dev",
        "console",
    )
    low_signal_keywords = ("ping", "health", "metrics", "ready", "live")

    for keyword in high_signal_keywords:
        if keyword in lowered:
            score -= 10
    for keyword in low_signal_keywords:
        if keyword in lowered:
            score += 5

    if lowered.endswith(".json") or lowered.endswith(".yaml") or lowered.endswith(".yml"):
        score -= 3

    return (score, len(lowered), lowered)


def _should_use_http_fetch(url: str) -> bool:
    lowered = url.lower()
    if lowered.endswith((".json", ".yaml", ".yml", ".txt", ".xml")):
        return True
    if any(keyword in lowered for keyword in ("openapi", "swagger.json", "schema", "spec")):
        return True
    return False


def _build_endpoint_probe_payload(base_url: str, path: str, finding: dict[str, object]) -> dict[str, object]:
    method = str(finding.get("method") or "GET").upper()
    target = f"{base_url}{_fill_path_params(path)}"
    payload: dict[str, object] = {"target": target, "method": method}
    if bool(finding.get("requires_auth")):
        payload["headers"] = {"Authorization": "Bearer demo-token"}
    if method in {"POST", "PUT", "PATCH", "DELETE"} or bool(finding.get("requires_body")):
        payload["json"] = {"username": "admin", "password": "admin", "company_id": 1}
    return payload


def _fill_path_params(path: str) -> str:
    return re.sub(r"\{[^{}]+\}", "1", path)


def _finding_key(finding: dict[str, object]) -> tuple[str, str]:
    kind = str(finding.get("kind") or "")
    primary = str(finding.get("target") or finding.get("path") or finding.get("summary") or "")
    return (kind, primary)


def _action_fingerprint(scenario: str, payload: object, evidence: str) -> str:
    target = ""
    method = ""
    if isinstance(payload, dict):
        target = str(payload.get("target") or "")
        method = str(payload.get("method") or "")
    evidence_key = " ".join(str(evidence or "").split())[:120]
    return f"{scenario}|{method}|{target}|{evidence_key}"

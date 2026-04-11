from __future__ import annotations

from dataclasses import dataclass, field
from hashlib import sha1
from typing import Literal


NodeKind = Literal[
    "recon",
    "validate",
    "exploit",
    "post_exploit",
    "lateral",
    "privilege",
    "submit_flag",
]
NodeStatus = Literal["pending", "in_progress", "completed", "failed", "blocked", "deprecated"]


@dataclass(slots=True)
class TaskNode:
    node_id: str
    title: str
    kind: NodeKind
    status: NodeStatus = "pending"
    objective: str = ""
    scenario: str = ""
    tool_name: str = ""
    payload: dict[str, str] = field(default_factory=dict)
    depends_on: list[str] = field(default_factory=list)
    evidence_refs: list[str] = field(default_factory=list)
    knowledge_refs: list[str] = field(default_factory=list)
    failure_reason: str = ""
    priority: int = 50
    failure_category: str = ""
    attempts: int = 0
    zone_id: str = "zone-1"
    stage_id: str = "stage-1"

    def to_dict(self) -> dict[str, object]:
        return {
            "node_id": self.node_id,
            "title": self.title,
            "kind": self.kind,
            "status": self.status,
            "objective": self.objective,
            "scenario": self.scenario,
            "tool_name": self.tool_name,
            "payload": dict(self.payload),
            "depends_on": list(self.depends_on),
            "evidence_refs": list(self.evidence_refs),
            "knowledge_refs": list(self.knowledge_refs),
            "failure_reason": self.failure_reason,
            "priority": self.priority,
            "failure_category": self.failure_category,
            "attempts": self.attempts,
            "zone_id": self.zone_id,
            "stage_id": self.stage_id,
        }

    @classmethod
    def from_dict(cls, payload: dict[str, object]) -> "TaskNode":
        return cls(
            node_id=str(payload.get("node_id") or ""),
            title=str(payload.get("title") or ""),
            kind=str(payload.get("kind") or "exploit"),
            status=str(payload.get("status") or "pending"),
            objective=str(payload.get("objective") or ""),
            scenario=str(payload.get("scenario") or ""),
            tool_name=str(payload.get("tool_name") or ""),
            payload={str(k): str(v) for k, v in dict(payload.get("payload") or {}).items()},
            depends_on=[str(item) for item in list(payload.get("depends_on") or [])],
            evidence_refs=[str(item) for item in list(payload.get("evidence_refs") or [])],
            knowledge_refs=[str(item) for item in list(payload.get("knowledge_refs") or [])],
            failure_reason=str(payload.get("failure_reason") or ""),
            priority=int(payload.get("priority") or 50),
            failure_category=str(payload.get("failure_category") or ""),
            attempts=int(payload.get("attempts") or 0),
            zone_id=str(payload.get("zone_id") or "zone-1"),
            stage_id=str(payload.get("stage_id") or "stage-1"),
        )


class TaskGraph:
    def __init__(self, nodes: list[TaskNode] | None = None) -> None:
        self.nodes: dict[str, TaskNode] = {}
        for node in nodes or []:
            self.add_node(node)

    def add_node(self, node: TaskNode) -> None:
        if not node.node_id:
            raise ValueError("node_id is required")
        self.nodes[node.node_id] = node

    def to_dict(self) -> dict[str, object]:
        return {"nodes": [node.to_dict() for node in self.nodes.values()]}

    @classmethod
    def from_dict(cls, payload: dict[str, object] | None) -> "TaskGraph":
        if not payload:
            return cls()
        nodes_data = list(payload.get("nodes") or [])
        nodes = [TaskNode.from_dict(dict(item)) for item in nodes_data if isinstance(item, dict)]
        return cls(nodes=nodes)

    def mark_status(self, node_id: str, status: NodeStatus, reason: str = "", category: str = "") -> None:
        node = self.nodes.get(node_id)
        if node is None:
            return
        node.status = status
        if reason:
            node.failure_reason = reason
        if category:
            node.failure_category = category
        if status in {"failed", "blocked", "completed"}:
            node.attempts += 1

    def executable_nodes(self) -> list[TaskNode]:
        ready: list[TaskNode] = []
        for node in self.nodes.values():
            if node.status != "pending":
                continue
            if all(self.nodes.get(dep) and self.nodes[dep].status == "completed" for dep in node.depends_on):
                ready.append(node)
        ready.sort(key=lambda item: (-item.priority, item.node_id))
        return ready

    def fail_and_spawn_alternatives(
        self,
        node_id: str,
        reason: str,
        category: str,
        alternatives: list[TaskNode] | None = None,
    ) -> list[str]:
        self.mark_status(node_id, "failed", reason=reason, category=category)
        created: list[str] = []
        for node in alternatives or []:
            if node.node_id in self.nodes:
                continue
            self.add_node(node)
            created.append(node.node_id)
        return created

    def block_repeated_failures(self, max_attempts: int = 2) -> None:
        for node in self.nodes.values():
            if node.status == "failed" and node.attempts >= max_attempts:
                node.status = "blocked"


def normalize_attack_path(path: str) -> str:
    if path.startswith("attack:"):
        return path
    return f"attack:{path}"


def infer_node_kind(path: str) -> NodeKind:
    lowered = path.lower()
    if "recon" in lowered:
        return "recon"
    if "lateral" in lowered:
        return "lateral"
    if "privilege" in lowered:
        return "privilege"
    if "post" in lowered:
        return "post_exploit"
    if "validate" in lowered:
        return "validate"
    if "submit" in lowered:
        return "submit_flag"
    return "exploit"


def classify_failure(reason: str, evidence: str) -> str:
    lowered = f"{reason} {evidence}".lower()
    if "paths-found" in lowered:
        return "asset_discovered"
    if "tool" in lowered and ("missing" in lowered or "not found" in lowered):
        return "tool_failure"
    if "timeout" in lowered or "network" in lowered or "connection" in lowered:
        return "environment_failure"
    if "empty" in lowered or "no evidence" in lowered or "still" in lowered:
        return "no_evidence"
    if "repeat" in lowered or "duplicate" in lowered:
        return "path_repeated"
    if "invalid" in lowered or "reject" in lowered:
        return "hypothesis_failure"
    return "unknown_failure"


class GraphPlanner:
    def build_initial_graph(
        self,
        objective: str,
        candidate_paths: list[str],
        zone_id: str = "zone-1",
        stage_id: str = "stage-1",
    ) -> TaskGraph:
        recon_node = TaskNode(
            node_id="node-recon-anchor",
            title="Recon Snapshot Ready",
            kind="recon",
            status="completed",
            objective="existing recon snapshot reused",
            scenario="recon:homepage",
            zone_id=zone_id,
            stage_id=stage_id,
            priority=100,
        )
        graph = TaskGraph(nodes=[recon_node])
        for idx, path in enumerate(candidate_paths):
            scenario = normalize_attack_path(path)
            digest = sha1(f"{scenario}:{idx}".encode("utf-8")).hexdigest()[:10]
            node = TaskNode(
                node_id=f"node-{digest}",
                title=f"Execute {scenario}",
                kind=infer_node_kind(scenario),
                objective=objective,
                scenario=scenario,
                depends_on=[recon_node.node_id],
                priority=max(10, 90 - idx * 10),
                zone_id=zone_id,
                stage_id=stage_id,
            )
            graph.add_node(node)
        return graph

# PenAgent Minimal Skeleton

This repository contains an M1 skeleton for an authorized CTF-style penetration agent.
The implementation follows `架构文档.md` and is now aligned with the official platform API and MCP contracts under `docs/`.

## Scope (M1)

Implemented:

- Single challenge closed-loop state machine.
- `MainAgent` + `AdvisorAgent` coordination.
- Hint injection after consecutive failed rounds.
- Structured evidence records.
- Execution trace export (`jsonl`).
- Platform client alignment for both HTTP API and MCP.

Not implemented yet:

- Real browser/Kali exploitation toolchain integration.
- Multi-zone unlock/score orchestration logic.
- Asset graph / credential graph / session graph.

## Platform Alignment

`penagent/services.py` provides two production-oriented challenge clients:

- `HttpApiChallengeClient`
  - Header: `Agent-Token: <token>`
  - Endpoints:
    - `GET /challenges`
    - `POST /start_challenge`
    - `POST /submit`
    - `POST /hint`
    - `POST /stop_challenge`
- `McpChallengeClient`
  - MCP tool calls:
    - `list_challenges`
    - `start_challenge`
    - `submit_flag`
    - `view_hint`
    - `stop_challenge`
  - SDK caller uses header: `Authorization: Bearer <token>`

Both clients include:

- platform response unwrapping (`code/message/data` envelope compatible)
- safe challenge selection (`preferred_code` or first unsolved)
- entrypoint normalization (`host:port` -> `http://host:port`)
- rate limiting guard (default 0.35s interval, compatible with 3 req/s limit)

## Quick Start

```bash
python -m unittest discover -s tests -v
python -m penagent --backend demo --demo success
python -m penagent --backend demo --demo hint --trace-file ./.artifacts/hint-trace.jsonl
```

## CLI Backends

### Demo backend (fully local)

```bash
python -m penagent --backend demo --demo success
```

### HTTP API backend

```bash
python -m penagent \
  --backend api \
  --api-base-url http://<SERVER_HOST>/api \
  --agent-token <AGENT_TOKEN> \
  --challenge-code <OPTIONAL_CODE>
```

### MCP backend

```bash
python -m penagent \
  --backend mcp \
  --mcp-url http://<SERVER_HOST>/mcp \
  --agent-token <AGENT_TOKEN> \
  --challenge-code <OPTIONAL_CODE>
```

Environment variables are also supported:

- `PENAGENT_API_BASE_URL`
- `PENAGENT_MCP_URL`
- `PENAGENT_AGENT_TOKEN`

## Important Current Limitation

For `api` and `mcp` backends, reconnaissance/exploitation tools are still placeholder scripted adapters.
The platform integration path is aligned, but real attack execution modules are not wired in yet.

## Package Layout

- `penagent/models.py`: data contracts and run-state model.
- `penagent/agents.py`: `MainAgent` and `AdvisorAgent` logic.
- `penagent/orchestrator.py`: phase state machine and stop-on-success behavior.
- `penagent/state.py`: state transitions and counters.
- `penagent/tools.py`: tool index and scripted tool adapter.
- `penagent/services.py`: in-memory + HTTP API + MCP platform clients.
- `penagent/telemetry.py`: trace recorder and JSONL export.
- `tests/test_orchestrator.py`: state machine behavior tests.
- `tests/test_platform_clients.py`: API/MCP contract alignment tests.

## Safety Notes

This code is only for authorized competition/lab environments.
No real exploitation payloads are included.

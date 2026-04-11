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
- Real browser integration for `api`/`mcp` via `agent-browser`.

Not implemented yet:

- Standalone dirscan/Kali exploitation toolchain integration.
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

## Agent Browser Setup

`api` and `mcp` backends now use `agent-browser` as the real webpage interaction tool.
`demo` backend still uses scripted browser behavior for deterministic local demos.

Install CLI locally before running `api`/`mcp`:

```bash
npm install -g agent-browser
agent-browser install
```

Current browser execution relies on these CLI commands:

- `open <url> --json`
- `snapshot -i -c -d 5 --json`
- `get title --json`
- `get url --json`
- `eval <js> --json`

If the CLI is missing, execution does not silently fall back. It returns reason `tool-missing`
with evidence containing `agent-browser CLI not found`.

## Important Current Limitation

Real browser execution is already wired in for `api` and `mcp`, and the M1 runtime now routes
homepage, parameter-injection, and frontend-signature attack paths through `agent-browser`.
Standalone reconnaissance/exploitation modules such as `dirscan` and the wider Kali toolchain
are still not fully integrated yet.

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


## LLM Decision Engine Setup

PenAgent now supports an OpenAI-compatible decision engine for both `MainAgent` and `AdvisorAgent`.

Example with the provided MiniMax-compatible endpoint:

```bash
python -m penagent \
  --backend demo \
  --demo success \
  --llm-base-url https://tokenhub.tencentmaas.com/v1 \
  --llm-api-key <YOUR_API_KEY> \
  --llm-model ep-jsc7o0kw
```

Environment variables are also supported:

- `PENAGENT_LLM_BASE_URL`
- `PENAGENT_LLM_API_KEY`
- `PENAGENT_LLM_MODEL`
- `PENAGENT_LLM_TIMEOUT`



## Dotenv Setup

PenAgent will load a local `.env` file automatically when you run `python -m penagent`.

Recommended platform keys:

```dotenv
SERVER_HOST=example.com:8080
AGENT_TOKEN=<YOUR_AGENT_TOKEN>
```

If `PENAGENT_API_BASE_URL` or `PENAGENT_MCP_URL` is not set, PenAgent derives them from `SERVER_HOST` automatically:

- `http://example.com:8080/api`
- `http://example.com:8080/mcp`

Supported platform environment keys:

- `PENAGENT_API_BASE_URL`
- `PENAGENT_MCP_URL`
- `PENAGENT_AGENT_TOKEN`
- `PENAGENT_SERVER_HOST`
- `SERVER_HOST`
- `AGENT_TOKEN`

Supported LLM environment keys:

```dotenv
PENAGENT_LLM_BASE_URL=https://tokenhub.tencentmaas.com/v1
PENAGENT_LLM_API_KEY=<YOUR_API_KEY>
PENAGENT_LLM_MODEL=ep-jsc7o0kw
PENAGENT_LLM_TIMEOUT=20
```

Aliases are also accepted for LLM settings:

- `LLM_BASE_URL`
- `LLM_API_KEY`
- `LLM_MODEL`
- `LLM_TIMEOUT`

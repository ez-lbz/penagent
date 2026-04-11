# PenAgent LLM 决策引擎接入设计

## 背景

当前项目已经具备：

- 题目平台接入能力：`demo`、HTTP API、MCP
- 主流程状态机：`Orchestrator`
- 浏览器工具接入：`agent-browser`
- 双 agent 入口：`MainAgent`、`AdvisorAgent`

但真正的“决策大脑”仍然是本地启发式规则：

- [`penagent/agents.py`](E:\code\Tsec-Hackathon\penagent\penagent\agents.py) 中的 `MainAgent` 只会按固定规则生成 `recon`、`attack plan` 和 `action`
- `AdvisorAgent` 只会根据最近失败记录做简单冻结与提示判断

这意味着项目目前仍是“工具编排骨架”，而不是“由大模型驱动决策的智能渗透 agent”。

本次设计的目标，是将项目升级为：由外部 LLM API 负责核心决策，现有状态机、工具注册和平台接入层继续承担执行与编排职责。

## 目标

- 接入兼容 OpenAI Chat Completions 的 LLM API。
- 让 `MainAgent` 与 `AdvisorAgent` 都优先通过 LLM 生成结构化决策。
- 保持现有 `Orchestrator -> ToolRegistry -> ChallengeClient` 主流程不被推倒重写。
- 支持从 CLI 与环境变量注入 LLM 配置。
- 当 LLM 调用失败或输出不合法时，自动回退到当前启发式规则，保证系统可运行。
- 为后续切换到其他 OpenAI-compatible 网关保留扩展点。

## 非目标

- 不在本次引入多 provider SDK 抽象，如 Anthropic / Gemini / Azure OpenAI。
- 不在本次实现复杂 memory、RAG、长期经验库或多轮会话压缩。
- 不改变当前 phase 枚举与 orchestrator 状态机结构。
- 不把工具执行结果再次通过 LLM 做长链 ReAct 文本解析。
- 不在本次接入额外 exploit 工具链，如 dirscan、sqlmap、Kali 命令编排。

## 输入约束与外部接口

已知接入格式如下：

- 模型名称：`MiniMax-M2.7`
- Model ID：`ep-jsc7o0kw`
- Base URL：`https://tokenhub.tencentmaas.com/v1`
- API Key：用户提供，运行时注入

因此请求协议按 OpenAI-compatible Chat Completions 设计：

- URL：`POST {base_url}/chat/completions`
- Header：
  - `Authorization: Bearer <api_key>`
  - `Content-Type: application/json`
- Body 关键字段：
  - `model`
  - `messages`
  - `temperature`

本项目不依赖第三方 SDK，直接用标准库 HTTP 客户端发请求，减少依赖与接口不兼容风险。

## 方案选择

本次采用“独立 LLM 适配层 + 结构化 JSON 决策协议 + 本地 fallback”的方案。

原因：

- 与现有架构最兼容。`MainAgent` 与 `AdvisorAgent` 仍然保留为领域入口，只替换内部决策来源。
- 风险更可控。LLM 输出必须通过本地 schema 校验，非法输出不会直接污染状态机。
- 后续扩展更容易。若未来需要替换为其他 OpenAI-compatible 服务，只需要改配置，不改 agent 主逻辑。

不采用“直接在 `agents.py` 内拼 HTTP 请求”的原因：

- prompt、HTTP、解析、错误处理会与领域逻辑耦合
- 单元测试难以隔离
- 后续加重试、日志或 provider 切换成本高

## 总体架构

新增三个职责层：

### 1. LLM Client 层

新增 `penagent/llm.py`，负责：

- LLM 运行配置建模
- 发送 chat completions 请求
- 从响应中提取文本内容
- 处理超时、网络错误、HTTP 错误、空响应
- 把原始模型文本交回上层解析

该层不理解 `ActionRequest`、`CurrentPlan`、`AdvisorDecision` 等领域对象，只做传输与基础响应处理。

### 2. Agent 决策适配层

仍放在 `penagent/agents.py`，职责改为：

- 把 `RunState` 转换为适合 LLM 的结构化上下文
- 组装固定 system prompt 与 user prompt
- 调用 `LlmClient`
- 解析 LLM 返回 JSON
- 校验字段合法性
- 映射为领域对象
- 在失败时回退到现有 heuristic

### 3. Runtime 注入层

修改 `penagent/__main__.py`，负责：

- 从 CLI / 环境变量读取 LLM 配置
- 在创建 orchestrator 时构造 `LlmClient`
- 将其注入 `MainAgent` 与 `AdvisorAgent`

这样状态机、工具注册、题目客户端都不需要知道模型细节。

## 数据流设计

### `MainAgent.build_recon_request`

1. 读取 `challenge`、`round_index`、已知限制。
2. 生成最小上下文，要求 LLM 返回一个 `ActionRequest` JSON。
3. 本地校验：
   - `tool_name` 必须存在
   - `scenario` 必须为 `recon:homepage`
   - `payload.target` 必须存在
4. 校验通过则返回结构化结果。
5. 校验失败或 LLM 调用失败时，退回当前规则实现。

### `MainAgent.build_attack_plan`

1. 读取 `recon_snapshot`、`hint_status`、最近失败记录。
2. 让 LLM 输出 `CurrentPlan` 所需 JSON。
3. 本地校验：
   - `objective` 为字符串
   - `candidate_paths` 为列表
   - 每个 path 必须以 `attack:` 开头
4. 非法时回退到当前知识库建议逻辑。

### `MainAgent.choose_action`

1. 读取当前 plan、blocked paths、工具注册表中当前可用工具。
2. 让 LLM 从候选路径中选择下一步动作。
3. 本地校验：
   - `scenario` 必须在候选路径中
   - 不能落在 blocked paths 中
   - `tool_name` 必须与当前 registry 中已注册工具匹配
4. 非法时回退到当前顺序选择策略。

### `AdvisorAgent.review`

1. 读取最近尝试历史、hint 状态、当前轮次信息。
2. 让 LLM 输出 `AdvisorDecision` JSON。
3. 本地校验：
   - `blocked_paths` 与 `candidate_paths` 必须是字符串列表
   - `need_full_recon`、`should_request_hint` 必须是布尔值
   - `reason` 必须是字符串
4. 非法时回退到当前 advisor 规则逻辑。

## Prompt 协议

所有 agent 调用统一使用：

- 固定 system prompt
- 结构化 user prompt
- 严格 JSON 输出约束

### System Prompt 原则

- 场景限定为授权比赛 / 靶场环境
- 只允许输出单个 JSON 对象
- 不允许输出解释、Markdown、前后缀
- 不允许虚构 flag、页面内容、工具执行结果
- 必须只从提供的工具、候选路径和上下文中作出保守决策

### User Prompt 原则

- 只包含结构化上下文
- 不塞无关长文本
- 明确列出允许的工具名、场景名、当前状态字段
- 明确要求字段名与类型

### 响应解析策略

- 优先把响应整体当 JSON 解析
- 若失败，再尝试抽取首个 JSON 对象片段
- 若仍失败，视为 `invalid-json`
- 字段缺失、类型不对、值越界都视为 schema 校验失败

## 结构化输出 Schema

### Recon Action

```json
{
  "tool_name": "browser",
  "scenario": "recon:homepage",
  "objective": "收集首页特征并建立首轮攻击面",
  "payload": {
    "target": "http://target.local"
  }
}
```

### Attack Plan

```json
{
  "objective": "获取可验证证据并尝试提交 flag",
  "candidate_paths": [
    "attack:parameter-injection",
    "attack:frontend-signature"
  ]
}
```

### Next Action

```json
{
  "tool_name": "browser",
  "scenario": "attack:frontend-signature",
  "objective": "获取可验证证据并尝试提交 flag",
  "payload": {
    "target": "http://target.local"
  }
}
```

### Advisor Review

```json
{
  "blocked_paths": [
    "attack:homepage-no-entry"
  ],
  "candidate_paths": [
    "attack:parameter-injection"
  ],
  "need_full_recon": false,
  "should_request_hint": true,
  "reason": "连续失败且已有 hint 机制，建议冻结当前路径并切换。"
}
```

## 配置设计

新增 CLI 参数：

- `--llm-base-url`
- `--llm-api-key`
- `--llm-model`
- `--llm-timeout`

新增环境变量：

- `PENAGENT_LLM_BASE_URL`
- `PENAGENT_LLM_API_KEY`
- `PENAGENT_LLM_MODEL`
- `PENAGENT_LLM_TIMEOUT`

建议默认行为：

- 若 `base_url`、`api_key`、`model` 三者齐全，则启用 LLM
- 否则保持纯 heuristic 模式

这样可以保证：

- `demo` 仍可无配置运行
- `api` / `mcp` backend 可按需启用 LLM
- 测试环境无需真实 key

## 错误处理与回退策略

必须显式处理以下失败场景：

### LLM Client 层

- DNS / 网络失败
- 请求超时
- `401` / `403`
- `429`
- `5xx`
- 返回 JSON 结构不符合 OpenAI-compatible 预期
- `choices[0].message.content` 缺失或为空

### Agent 决策层

- 模型返回非 JSON 文本
- JSON 字段缺失
- JSON 字段类型错误
- 模型返回不存在的工具
- 模型返回不存在或不允许的场景
- 返回被 blocked 的路径

### 回退行为

- `MainAgent` 任一 LLM 决策失败时，执行当前启发式逻辑
- `AdvisorAgent.review()` 失败时，执行当前 review 规则
- 不新增新的异常向外冒泡打断 orchestrator

### 可观测性

至少记录以下信息到失败证据或 trace metadata：

- 失败阶段：`recon-plan` / `attack-plan` / `choose-action` / `advisor-review`
- 失败类型：`timeout` / `http-error` / `invalid-json` / `schema-error`
- 回退是否发生

本次不要求完整引入新的日志系统，但至少要让测试与运行结果可追溯。

## 文件边界

新增或修改文件如下：

- 新增 `penagent/llm.py`
  - LLM 配置模型
  - OpenAI-compatible HTTP client
  - 响应文本抽取
- 修改 `penagent/models.py`
  - 如有必要，新增 LLM 配置与决策解析辅助数据结构
- 修改 `penagent/agents.py`
  - 注入 `LlmClient`
  - 保留 heuristic fallback
  - 增加 JSON prompt / parse / validate 逻辑
- 修改 `penagent/__main__.py`
  - 注入 CLI / env LLM 配置
  - 构造带 `LlmClient` 的 agents
- 可能修改 `penagent/orchestrator.py`
  - 仅在需要补充 trace metadata 时做最小改动
- 新增 `tests/test_llm.py`
  - client 单测
- 新增 `tests/test_llm_agents.py`
  - MainAgent / AdvisorAgent 的 LLM 行为与 fallback 单测
- 修改 `tests/test_main_entrypoints.py`
  - 验证 CLI / env 注入
- 可能修改 `tests/test_orchestrator.py`
  - 保证集成路径仍然闭环

## 测试设计

采用“接口层 + agent 层 + 装配层”三层测试。

### 1. LLM Client 单元测试

新增 `tests/test_llm.py`，覆盖：

- 请求 URL 拼接正确：`{base_url}/chat/completions`
- Header 正确带 `Authorization: Bearer ...`
- body 正确带 `model`
- 超时、HTTP 错误、非法响应会返回稳定异常或错误结果

测试中通过注入假 transport 或 mock `urllib`，不访问真实网络。

### 2. Agent 单元测试

新增 `tests/test_llm_agents.py`，覆盖：

- `MainAgent.build_recon_request()` 能从合法 JSON 生成 `ActionRequest`
- `MainAgent.build_attack_plan()` 能从合法 JSON 生成 `CurrentPlan`
- `MainAgent.choose_action()` 能拒绝 blocked path
- `AdvisorAgent.review()` 能从合法 JSON 生成 `AdvisorDecision`
- LLM 返回非法 JSON 时，会 fallback 到启发式逻辑
- LLM 返回未知 tool / scenario 时，会 fallback

### 3. 入口与集成测试

修改 `tests/test_main_entrypoints.py`，覆盖：

- 无 LLM 配置时仍能正常构造 orchestrator
- 有 LLM 配置时会构造带 `LlmClient` 的 `MainAgent` / `AdvisorAgent`

修改或补充 `tests/test_orchestrator.py`，确保：

- success 流程仍然闭环
- hint 流程仍然闭环
- LLM fallback 不会破坏状态机推进

### 4. 手工验证

至少执行：

- `python -m unittest discover -s tests -v`
- 在设置 `PENAGENT_LLM_BASE_URL`、`PENAGENT_LLM_API_KEY`、`PENAGENT_LLM_MODEL` 后运行一次 demo 或真实 backend，确认系统可进入 LLM 决策路径

## 验收标准

满足以下条件才算本次工作完成：

- `MainAgent` 与 `AdvisorAgent` 均可通过 LLM 生成结构化决策
- LLM 配置可通过 CLI 与环境变量注入
- 你提供的 OpenAI-compatible 接口格式可直接适配
- LLM 返回非法内容时系统不会崩溃，而是回退到本地启发式逻辑
- 现有 demo / orchestrator 主流程保持可运行
- 新增与修改的测试全部通过

## 风险与权衡

- `MiniMax-M2.7` 的输出不一定严格遵守 JSON，因此本地 schema 校验与 fallback 是硬要求。
- 若平台运行环境对外网有隔离，最终实际部署时可能还需要把 `base_url` 替换为比赛网关映射地址；本设计保留了这种能力，但不把网关替换逻辑写死在代码中。
- 若后续需要更复杂的多轮推理、长上下文记忆或跨轮总结，当前设计仍需继续演进，但这不影响本次先把“大脑接进去”。

## 结论

本设计把项目从“启发式状态机”升级到“LLM 驱动决策 + 工具执行 + 状态机编排”的形态，并且以最小破坏方式兼容当前代码结构。它优先解决“LLM 没有真正成为 agent 大脑”的核心缺口，同时通过严格 JSON 协议和 fallback 保证运行稳定性。

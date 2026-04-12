# Agent Browser MVP Design

## 背景

当前项目的 `browser` 工具只是脚本回放占位实现。`api` 与 `mcp` backend 已经可以从平台拉取题目、获取 `entry_url`、提交 flag，但无法真实打开网页、抽取线索或从页面中提取候选 flag，因此无法完成最小可用的授权 Web 题目闭环。

本设计只解决一个问题：把占位 `browser` 替换为真实网页交互工具，让系统可以对授权靶场题目做最小范围的页面访问、同源探索与 flag 提取，并复用现有的 orchestrator 和提交流程。

## 目标

- 在 `api` 与 `mcp` backend 中接入真实 `agent-browser` 驱动的网页交互工具。
- 保持现有 `MainAgent -> ToolRegistry -> Orchestrator -> submit_flag` 主流程不变。
- 支持最小可用的网页解题闭环：
  - 打开 `entry_url`
  - 抽取首页与少量同源页面的结构化线索
  - 识别有限的攻击面标签
  - 从页面文本或源码中提取候选 flag
  - 将提取到的 flag 交给现有平台客户端提交流程

## 非目标

- 不接入 Kali 工具链，不实现真实 `dirscan`、`sqlmap`、命令执行或漏洞利用编排。
- 不实现跨域爬取、爆破、暴力枚举、凭据攻击。
- 不实现复杂的多轮浏览器代理规划或通用浏览器智能体。
- 不改变现有状态机结构，不新增新的 orchestrator phase。

## 方案选择

本次采用“`Recon + 同源轻交互 + Flag 提取` 的最小闭环”。

原因：

- 与当前架构最兼容。现有 orchestrator 已经把网页交互抽象成 `browser` 工具调用，不需要重写状态机。
- 改动范围清晰。只需要补齐真实 `browser` 工具，并把 `api` / `mcp` backend 的占位实现替换掉。
- 测试边界明确。可以把浏览器调用封装为命令执行依赖，用假 CLI 输出做单元测试，而不需要在测试中启动真实浏览器。

## 组件设计

### 1. `AgentBrowserTool`

新增真实浏览器工具类，替代 `api` / `mcp` backend 中当前的占位 `browser`。

职责：

- 接收现有 `ActionRequest`
- 针对 `recon:homepage` 与 `attack:frontend-signature` 执行浏览器会话
- 返回 `ToolResponse`

约束：

- 只允许访问目标 URL 同源页面
- 限制探索页数、交互步数和等待时间
- 不做破坏性输入，不提交非必要表单

### 2. 浏览器命令执行封装

新增一个轻量命令执行封装，用于调用 `agent-browser` CLI，并把 stdout/stderr/退出码转为 Python 结构。

职责：

- 调用 `agent-browser` 命令
- 为测试提供可注入的假执行器
- 在工具缺失、超时、执行失败时返回明确错误

### 3. 页面分析与 flag 提取

新增纯函数分析层，用于把浏览器返回的数据转换成现有领域对象。

职责：

- 提取标题、正文关键词、链接、表单、源码片段
- 过滤并保留同源高价值链接
- 识别攻击面标签：
  - `parameter-injection`
  - `frontend-signature`
  - `homepage-no-entry`
- 提取候选 flag，例如 `flag{...}`

### 4. 运行入口接入

- `demo` backend 保持 `ScriptedTool`，避免现有演示与测试被真实浏览器依赖污染。
- `api` / `mcp` backend 改为注册真实 `AgentBrowserTool`。
- 其余工具仍保留占位实现，直到后续再补齐。

## 数据流

### `recon:homepage`

1. orchestrator 获取 challenge，并把 `entry_url` 写入 state。
2. `MainAgent.build_recon_request()` 继续发出 `tool_name="browser"`、`scenario="recon:homepage"` 的请求。
3. `AgentBrowserTool` 打开目标 URL。
4. 工具使用 `agent-browser` CLI 读取页面快照、文本、链接、表单与源码摘要。
5. 工具在预算范围内继续访问少量同源高价值链接：
   - 含查询参数的链接
   - 路径包含 `flag`、`admin`、`debug`、`test`、`api`、`source` 的链接
   - 表单提交目标为同源的页面
6. 工具分析页面内容，生成：
   - `attack_surfaces`
   - `fingerprint_tags`
   - `evidence`
   - `flag`（如果发现候选值）
7. orchestrator 维持现有流程：
   - 无 flag：进入 `ATTACK_PLAN`
   - 有 flag：调用现有 `submit_flag`

### `attack:frontend-signature`

该场景仍由 `AgentBrowserTool` 执行，但不增加新的复杂策略。行为是：

- 继续在当前目标的同源范围内进行有限深度探索
- 读取页面中与前端签名、接口调用、源码暴露相关的线索
- 再次执行 flag 提取

本场景本质上是浏览器工具的第二次有限探索，而不是通用 JS exploit 引擎。

## 浏览器交互策略

每次工具调用都使用独立浏览器会话，避免不同 challenge 之间共享 cookie 或状态。

单次工具调用的预算固定：

- 最多访问 5 个页面
- 最多执行 2 次轻交互
- 单次命令超时 20 秒
- 总预算超时 60 秒

允许的轻交互：

- 点击同源导航链接
- 读取同源表单字段
- 对明显的 GET 查询型表单进行一次无破坏性提交

不允许的交互：

- 登录暴力尝试
- 大规模表单 fuzz
- 文件上传
- 跨域跳转后继续探索

## `ToolResponse` 映射规则

### 成功

- `success=True`
- `evidence` 包含本次访问摘要，例如页面标题、探索页面数、发现的关键链接或 flag 线索
- `fingerprint_tags` 包含从标题、脚本、meta、路径等提取的技术线索
- `attack_surfaces` 规则：
  - 发现可疑 query 参数、GET 表单或链接参数时，加入 `parameter-injection`
  - 发现明显前端签名、混淆脚本、签名提示、接口签名字段时，加入 `frontend-signature`
  - 若未发现任何高价值入口，则加入 `homepage-no-entry`
- `flag` 在命中候选 `flag{...}` 时填入

### 失败

- `success=False`
- `reason` 使用固定值之一：
  - `tool-missing`
  - `navigation-failed`
  - `timeout`
  - `command-failed`
  - `no-flag-found`
- `evidence` 必须写清上下文，例如“agent-browser 未安装”或“首页可访问但未发现 flag”

`no-flag-found` 不是系统异常，而是一次正常但无结果的浏览器执行。

## 错误处理

- 若系统未安装 `agent-browser`，工具直接返回 `tool-missing`，不回退到脚本占位实现。
- 若浏览器命令退出非 0，则返回 `command-failed`。
- 若页面无法打开或被重定向到空白错误页，则返回 `navigation-failed`。
- 若单次调用超过预算，则返回 `timeout`。
- 若发现多个候选 flag，按发现顺序返回第一个，其余候选值写入 `evidence` 便于复盘。

## 配置

新增最小配置常量，先不引入复杂配置系统：

- 浏览器最大页面数
- 最大轻交互次数
- 单次命令超时
- 总预算超时
- 同源高价值路径关键词
- flag 正则

常量放在浏览器工具模块内，后续如有需要再提炼。

## 文件修改规划

新增或修改的文件边界如下：

- 新增 `penagent/browser_tool.py`
  - `AgentBrowserTool`
  - CLI 执行封装
  - 页面分析与 flag 提取逻辑
- 修改 `penagent/__main__.py`
  - 新增真实 browser 工具注册逻辑
  - `api` / `mcp` backend 注入真实 browser
  - `demo` backend 保持现状
- 可能修改 `penagent/models.py`
  - 仅在现有 `ToolResponse` 字段不足时做最小补充
- 新增 `tests/test_browser_tool.py`
  - browser 工具单元测试
- 可能修改 `tests/test_orchestrator.py`
  - 如果需要补一条真实 browser 工具接入后的 orchestrator 行为验证

## 测试设计

采用 TDD。

### 单元测试

新增 `tests/test_browser_tool.py`，至少覆盖：

- 未安装 `agent-browser` 时返回 `tool-missing`
- CLI 返回页面文本后可以提取 `flag{...}`
- 只保留同源链接，不跟随外域链接
- 发现 query 参数时标记 `parameter-injection`
- 未发现有效攻击面时标记 `homepage-no-entry`
- CLI 输出异常时返回稳定的失败原因

测试中不启动真实浏览器。通过给 `AgentBrowserTool` 注入假执行器，模拟 CLI 返回值。

### 集成验证

- 现有 `tests/test_orchestrator.py` 必须继续通过
- 现有 `tests/test_platform_clients.py` 必须继续通过
- 可新增一条入口装配测试，确认：
  - `demo` backend 仍使用脚本化 browser
  - `api` / `mcp` backend 使用真实 `AgentBrowserTool`

### 手工验证

至少执行以下验证：

- `python -m unittest discover -s tests -v`
- 在未安装 `agent-browser` 的环境中运行 `api` 或 `mcp` backend，确认会得到明确的 `tool-missing` 失败证据，而不是静默成功或占位回放

## 验收标准

满足以下条件才算本次工作完成：

- 项目中已不存在 `api` / `mcp` backend 对占位 `browser` 的依赖
- `browser` 工具能真实尝试访问 `entry_url`
- 工具能在有限同源探索内提取候选 flag
- 找到 flag 后，现有 orchestrator 可继续完成提交流程
- 所有已有测试继续通过
- 新增 browser 工具测试通过
- 工具缺失时错误清晰、可追溯

## 风险与权衡

- 本机当前未安装 `agent-browser`。因此首次接入必须把“工具缺失”当作一等场景处理，否则运行期会直接崩溃。
- 仅靠最小浏览器探索无法解决需要真实漏洞利用的题目，但这符合 MVP 边界。
- 若 `agent-browser` CLI 输出格式与预期不一致，实现时需要把命令适配层做得更窄，优先保证最小闭环，而不是追求通用性。

## 结论

本设计在不重写现有 orchestrator 的前提下，把项目从“平台接入 + 脚本回放”推进到“平台接入 + 真实最小网页交互”。它优先解决当前最大的真实性缺口，并为后续接入更强的网页或利用工具保留清晰扩展点。

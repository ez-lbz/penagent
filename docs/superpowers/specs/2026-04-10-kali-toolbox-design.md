# PenAgent Kali 工具容器接入设计

## 背景

当前项目已经具备：

- 单题闭环的状态机编排
- 平台 API / MCP 接入
- `MainAgent` / `AdvisorAgent` 决策层
- `agent-browser` 浏览器工具

但工具执行环境层仍未真正落地。当前运行时中的 `dirscan` 仍是占位 `ScriptedTool`，更广义的 Kali 工具链也没有统一执行底座。这与架构文档中“基于 Kali Docker 构建统一运行环境”的要求不一致。

本次设计只解决一个问题：为项目补齐可复用的 Kali 工具容器底座，使后续 `ffuf`、`sqlmap`、Python 脚本与 Linux 命令都能在统一环境中被 agent 调用。

## 目标

- 新增项目专用 Kali 镜像定义文件。
- 新增 `docker-compose.yml` 以稳定启动工具容器。
- 在镜像中预装当前 agent 第一批必需工具：
  - `ffuf`
  - `sqlmap`
  - `python3`
  - `python3-pip`
  - `curl`
  - `ca-certificates`
  - `git`
- 使用腾讯镜像源进行 `apt` 安装。
- 使容器启动后可手动执行上述工具，为后续 agent 接入真实工具调用打基础。
- 若 `tasks.md` 中相关描述与本设计不一致，则同步修正 `tasks.md`，但不修改 `架构文档.md`。

## 非目标

- 本次不实现 agent 到 Docker 内工具的自动调用链。
- 本次不接入除 `ffuf` 之外的真实目录扫描器。
- 本次不引入大而全的安全工具集合，只安装当前明确需要的最小工具集。
- 本次不实现镜像发布、CI 构建或远程仓库推送。
- 本次不修改 `架构文档.md`。

## 设计选择

本次采用“项目内专用 Kali 工具容器”的方案，而不是直接依赖远程机裸环境安装。

原因：

- 与架构文档中的执行环境层要求一致。
- 能固化工具版本与安装方式，减少远程机差异。
- 后续 agent 调工具时只需面向固定容器接口，而不是假设宿主机环境。

不采用“仅在远程机直接安装 `ffuf`”的原因：

- 只能解决当前单一工具问题，后续还要重复处理 `sqlmap`、Python 脚本和命令执行环境。
- 工具版本与依赖容易随宿主机变化漂移。

## 文件结构

本次新增以下文件：

- `docker/Dockerfile.kali`
- `docker/docker-compose.yml`

目录放在项目内独立的 `docker/` 下，避免执行环境文件污染应用根目录，并为后续增加脚本、健康检查、字典或辅助配置预留空间。

## Dockerfile 设计

### 基础镜像

- 基于 `kalilinux/kali-rolling`

### 镜像源

- 覆盖 `apt` 源为腾讯镜像中的 Kali 源
- 在镜像构建阶段直接写入 `/etc/apt/sources.list`

### 安装工具

一次性执行：

- `apt-get update`
- `apt-get install -y --no-install-recommends`

安装列表：

- `ffuf`
- `sqlmap`
- `python3`
- `python3-pip`
- `curl`
- `ca-certificates`
- `git`

安装后清理：

- `rm -rf /var/lib/apt/lists/*`

### 运行目录与默认命令

- `WORKDIR /workspace`
- 默认命令使用长驻模式，例如 `tail -f /dev/null`

目的：

- 让容器保持在线，便于后续 agent 使用 `docker compose exec` 调用工具
- 不把业务逻辑写死到镜像入口点

## Compose 设计

### 服务定义

- 服务名：`kali-toolbox`
- 容器名：`penagent-kali-toolbox`

### 构建配置

- `build.context: ..`
- `build.dockerfile: docker/Dockerfile.kali`

原因：

- `docker-compose.yml` 位于 `docker/` 目录下
- 构建上下文需要覆盖整个项目根目录，便于后续挂载与扩展

### 挂载与工作目录

- 将项目根目录挂载到容器内 `/workspace`
- `working_dir: /workspace`

目的：

- 便于后续 agent 在容器内直接读写项目相关脚本、产物、字典与日志

### 交互配置

- `stdin_open: true`
- `tty: true`

目的是便于手工调试与后续执行 `docker compose exec`

## 运行方式

本次实现完成后，预期使用方式为：

```bash
docker compose -f docker/docker-compose.yml build
docker compose -f docker/docker-compose.yml up -d
docker compose -f docker/docker-compose.yml exec kali-toolbox ffuf -V
docker compose -f docker/docker-compose.yml exec kali-toolbox sqlmap --version
docker compose -f docker/docker-compose.yml exec kali-toolbox python3 --version
docker compose -f docker/docker-compose.yml exec kali-toolbox curl --version
```

这一步只验证容器与工具可用，不要求 agent 已经接入这些命令。

## 与当前代码的关系

当前运行时里的 `dirscan` 仍是占位实现，因此本次设计只是先提供执行环境底座。

后续接入顺序应为：

1. 先完成 `docker/Dockerfile.kali` 与 `docker/docker-compose.yml`
2. 再实现 `ffuf` 适配器，替换当前 `dirscan` 占位工具
3. 再把 `sqlmap`、Python 执行和 Linux 命令执行统一接入容器调用链

这符合“先补执行环境，再补真实工具适配”的最小路径。

## `tasks.md` 同步策略

如果 `tasks.md` 与本设计冲突，应最小同步为：

- 明确执行环境层的第一版落地物就是：
  - `docker/Dockerfile.kali`
  - `docker/docker-compose.yml`
- 明确第一批固化进容器的工具是：
  - `ffuf`
  - `sqlmap`
  - `python3`
  - `curl`

同步目标是让计划文档与实际实现路径一致，而不是重写任务规划。

## 验证方式

### 构建验证

```bash
docker compose -f docker/docker-compose.yml build
```

### 运行验证

```bash
docker compose -f docker/docker-compose.yml up -d
docker compose -f docker/docker-compose.yml exec kali-toolbox ffuf -V
docker compose -f docker/docker-compose.yml exec kali-toolbox sqlmap --version
docker compose -f docker/docker-compose.yml exec kali-toolbox python3 --version
docker compose -f docker/docker-compose.yml exec kali-toolbox curl --version
```

### 验收标准

满足以下条件才算本次工作完成：

- `docker/Dockerfile.kali` 可成功构建镜像
- `docker/docker-compose.yml` 可成功拉起容器
- 容器内可执行 `ffuf`、`sqlmap`、`python3`、`curl`
- 使用的是腾讯镜像源完成 `apt` 安装
- 若 `tasks.md` 相关描述不一致，已完成最小同步
- `架构文档.md` 未被修改

## 风险与权衡

- 腾讯镜像中的 Kali 源路径如果与官方源结构存在差异，构建时可能需要根据真实响应调整源地址。
- `sqlmap` 与 `ffuf` 在不同时间点的包名或版本可能变化，因此应优先以 `apt-cache` 实际可解析为准。
- 本次不接 agent 调容器链路，因此功能价值主要体现在“打底”，不是直接提升自动渗透能力。

## 结论

本设计把“执行环境层”从文档要求推进到真实文件与容器形态，为后续 `dirscan(ffuf)`、`sqlmap` 和 Linux 命令执行接入提供稳定底座。它满足当前用户约束：只做 Kali Docker 文件、使用腾讯镜像源、不修改 `架构文档.md`，并只在必要时同步 `tasks.md`。

# PenAgent Kali 工具容器本机验证副本设计

## 背景

当前项目已经新增了 Kali 工具容器的设计方向：

- 正式文件放在 `docker/` 目录下
- 远程 Ubuntu 机器使用腾讯镜像源
- 容器内预装 `ffuf`、`sqlmap`、`python3`、`curl` 等基础工具

但在当前 Windows 本机 Docker 环境中，构建正式文件时出现了新的环境性问题：`mirrors.tencentyun.com` 无法解析。因此，正式文件无法直接在本机完成验证，而远程 Ubuntu 机器又仍需要保留腾讯镜像源版本。

本次设计只解决一个问题：增加一套“本机测试副本”Docker 文件，让本机能先完成构建验证；副本验证通过后，再把已经证明有效的构建修复同步到正式文件中。

## 目标

- 为 Kali 工具容器新增本机测试副本：
  - `docker/Dockerfile.kali.local`
  - `docker/docker-compose.local.yml`
- 正式文件继续保留：
  - `docker/Dockerfile.kali`
  - `docker/docker-compose.yml`
- 本机副本使用 Kali 官方可解析镜像源完成构建验证。
- 正式文件继续保留腾讯镜像源，供远程 Ubuntu 机器使用。
- 除镜像源与 compose 指向差异外，本机副本与正式文件尽量保持一致。
- 本机验证通过后，将有效修复同步到正式文件，而不是让两套 Docker 逻辑长期漂移。

## 非目标

- 本次不改变“正式文件必须使用腾讯镜像源”的约束。
- 本次不把本机副本作为远程部署方案。
- 本次不实现 agent 到 Docker 容器的自动调用链。
- 本次不修改 `架构文档.md`。
- 本次不引入与工具容器无关的新依赖或 CI 配置。

## 设计选择

本次采用“双文件最小差异”方案，而不是把所有逻辑塞进单个 Dockerfile 里做自动 fallback。

原因：

- 正式文件的职责明确：远程 Ubuntu 上使用腾讯镜像源。
- 本机副本的职责明确：在当前 Windows 主机上完成构建与工具可用性验证。
- 两套文件只在镜像源与 compose 入口上分叉，便于后续同步有效修复。

不采用“单文件自动 fallback 镜像源”的原因：

- 会增加 Dockerfile 复杂度，降低可读性。
- 构建行为不透明，难以判断远程环境最终到底用的是哪个源。
- 与“正式文件固定使用腾讯镜像源”的要求冲突。

## 文件结构

### 正式文件

- `docker/Dockerfile.kali`
- `docker/docker-compose.yml`

用途：远程 Ubuntu 机器的正式构建与运行。

### 本机测试副本

- `docker/Dockerfile.kali.local`
- `docker/docker-compose.local.yml`

用途：当前 Windows 本机 Docker 验证。

## 正式文件职责

### `docker/Dockerfile.kali`

- 基于 `kalilinux/kali-rolling`
- 保持腾讯镜像源：
  - `ARG KALI_MIRROR=http://mirrors.tencentyun.com/kali`
- 保留已经验证有必要的滚动发行版同步步骤：
  - `apt-get update`
  - `apt-get -y full-upgrade`
- 再安装工具：
  - `ffuf`
  - `sqlmap`
  - `python3`
  - `python3-pip`
  - `curl`
  - `ca-certificates`
  - `git`
- `WORKDIR /workspace`
- `CMD ["tail", "-f", "/dev/null"]`

### `docker/docker-compose.yml`

- 服务名：`kali-toolbox`
- `container_name: penagent-kali-toolbox`
- `build.context: ..`
- `build.dockerfile: docker/Dockerfile.kali`
- 挂载项目根目录到 `/workspace`
- `stdin_open: true`
- `tty: true`
- `command: ["tail", "-f", "/dev/null"]`

## 本机测试副本职责

### `docker/Dockerfile.kali.local`

- 与正式 Dockerfile 的结构保持一致
- 唯一核心差异：镜像源改为本机可访问的官方源
- 建议：
  - `ARG KALI_MIRROR=http://http.kali.org/kali`

除此之外，其余步骤保持与正式文件一致：

- `kalilinux/kali-rolling`
- `apt-get update`
- `apt-get -y full-upgrade`
- 安装 `ffuf/sqlmap/python3/python3-pip/curl/ca-certificates/git`
- `WORKDIR /workspace`
- `CMD ["tail", "-f", "/dev/null"]`

### `docker/docker-compose.local.yml`

- 服务名仍然使用 `kali-toolbox`
- 构建上下文仍然使用项目根目录 `..`
- 唯一核心差异：
  - `build.dockerfile: docker/Dockerfile.kali.local`

其余配置与正式 compose 保持一致。

## 同步原则

本机副本验证通过后，应把“已经证明有效的通用修复”同步回正式文件。

本次明确需要同步的有效修复是：

- 在 `apt-get update` 之后执行 `apt-get -y full-upgrade`

这个修复与镜像源无关，属于 `kali-rolling` 的通用稳定性修复，因此应保留在正式文件中。

而以下差异不应同步回正式文件：

- 官方源替代腾讯源
- 本机专用 compose 文件名

## 测试策略

### 文件级测试

新增或更新测试，验证：

- 正式文件存在并继续指向腾讯镜像源
- 本机副本存在并指向官方 Kali 源
- 两个 compose 文件分别指向各自的 Dockerfile
- 两个 Dockerfile 都包含：
  - `apt-get update`
  - `apt-get -y full-upgrade`
  - 关键工具安装列表
  - `WORKDIR /workspace`
  - `CMD ["tail", "-f", "/dev/null"]`

### 本机构建验证

```bash
docker compose -f docker/docker-compose.local.yml build --no-cache
docker compose -f docker/docker-compose.local.yml up -d
docker compose -f docker/docker-compose.local.yml exec kali-toolbox ffuf -V
docker compose -f docker/docker-compose.local.yml exec kali-toolbox sqlmap --version
docker compose -f docker/docker-compose.local.yml exec kali-toolbox python3 --version
docker compose -f docker/docker-compose.local.yml exec kali-toolbox curl --version
```

### 远程正式验证

本机副本验证通过后，在远程 Ubuntu 上继续使用：

```bash
docker compose -f docker/docker-compose.yml build --no-cache
docker compose -f docker/docker-compose.yml up -d
```

## 验收标准

满足以下条件才算本次工作完成：

- `docker/Dockerfile.kali.local` 与 `docker/docker-compose.local.yml` 已落地
- 正式文件继续保留腾讯镜像源
- 本机副本改为官方 Kali 源
- 两套文件除镜像源与 compose 目标差异外，其余逻辑保持一致
- 文件级测试通过
- 本机副本可以在当前 Windows 主机完成 Docker 构建与工具版本验证
- 远程正式文件仍可由用户继续在 Ubuntu 上验证

## 风险与权衡

- 如果当前 Windows 本机对官方 Kali 源也存在网络限制，本机副本仍可能失败，但这时问题会从“腾讯源不可解析”转移为更通用的 Docker 网络问题。
- 两套 Docker 文件如果长期维护，容易产生漂移，因此必须坚持“最小差异”原则。
- 本次不接 agent 调容器链路，因此价值仍然主要体现在“执行环境验证打底”。

## 结论

本设计通过新增本机测试副本，把“本机无法访问腾讯镜像源”和“远程正式环境必须使用腾讯镜像源”这两个约束解耦。它允许先在本机验证构建修复是否有效，再把通用修复安全回灌到正式 Docker 文件中，而不破坏远程 Ubuntu 的正式构建路径。

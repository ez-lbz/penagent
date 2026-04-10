# PenAgent Kali 工具容器可配置镜像源设计

## 背景

当前项目需要补齐执行环境层，使后续 `ffuf`、`sqlmap`、Python 脚本与 Linux 命令能在统一的 Kali Docker 环境中执行。

先前方案尝试把“远程正式文件”和“本机验证副本”拆成两套 Docker 文件，但真实验证已经证明：

- Windows 本机对腾讯 Kali 镜像源解析失败
- 远程 Ubuntu 上腾讯 Kali 镜像源虽然可访问，但当前仓库快照依赖不闭合
- `apt-get -y full-upgrade` 是跨环境都成立的通用修复

因此，继续维护“正式文件 + 本机副本”两套 Dockerfile 的收益不高，且容易长期漂移。

## 目标

- 只保留一套正式 Docker 文件：
  - `docker/Dockerfile.kali`
  - `docker/docker-compose.yml`
- 将 Kali 镜像源改为可配置参数：`ARG KALI_MIRROR`
- 默认镜像源使用官方 Kali 源：`http://http.kali.org/kali`
- 保留 `apt-get update` 后的 `apt-get -y full-upgrade`
- 在同一 Dockerfile 内安装：
  - `ffuf`
  - `sqlmap`
  - `python3`
  - `python3-pip`
  - `curl`
  - `ca-certificates`
  - `git`
- 允许远程 Ubuntu 机器在需要时通过 `build args` 显式切换回腾讯镜像源，而不是把腾讯源写死在 Dockerfile 中。

## 非目标

- 本次不再维护 `docker/Dockerfile.kali.local` 或 `docker/docker-compose.local.yml`
- 本次不实现 agent 到 Docker 容器的自动调用链
- 本次不修改 `架构文档.md`
- 本次不引入 CI / 发布流程

## 设计选择

本次采用“单个正式 Dockerfile + 可配置镜像源参数”的方案。

原因：

- 本机和远程机都可以使用同一套 Docker 文件
- 默认官方源更适合作为通用可构建路径
- 远程机仍然保留切换腾讯源的能力
- 避免双份 Dockerfile / compose 长期漂移

不采用“双文件正式/副本”方案的原因：

- 需要长期维护两套几乎相同的文件
- 容易在镜像源之外的构建逻辑上产生漂移
- 你已经确认可以接受统一为单方案

## 文件结构

本次只保留：

- `docker/Dockerfile.kali`
- `docker/docker-compose.yml`

## Dockerfile 设计

### 基础镜像

- 基于 `kalilinux/kali-rolling`

### 镜像源参数

- 使用：`ARG KALI_MIRROR=http://http.kali.org/kali`

默认情况下使用官方 Kali 源。

如果远程 Ubuntu 机器后续仍想尝试腾讯源，可在构建时显式传入：

```bash
docker compose build --build-arg KALI_MIRROR=http://mirrors.tencentyun.com/kali
```

### 安装流程

依次执行：

1. 用 `KALI_MIRROR` 写入 `/etc/apt/sources.list`
2. `apt-get update`
3. `apt-get -y full-upgrade`
4. `DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends ...`
5. 清理 `/var/lib/apt/lists/*`

### 安装工具

- `ffuf`
- `sqlmap`
- `python3`
- `python3-pip`
- `curl`
- `ca-certificates`
- `git`

### 运行配置

- `WORKDIR /workspace`
- `CMD ["tail", "-f", "/dev/null"]`

## Compose 设计

### 服务定义

- 服务名：`kali-toolbox`
- 容器名：`penagent-kali-toolbox`

### 构建配置

- `build.context: ..`
- `build.dockerfile: docker/Dockerfile.kali`

### 挂载与工作目录

- 将项目根目录挂载到 `/workspace`
- `working_dir: /workspace`

### 交互配置

- `stdin_open: true`
- `tty: true`
- `command: ["tail", "-f", "/dev/null"]`

## 本机验证方式

默认官方源构建：

```bash
docker compose -f docker/docker-compose.yml build --no-cache
docker compose -f docker/docker-compose.yml up -d
docker compose -f docker/docker-compose.yml exec kali-toolbox ffuf -V
docker compose -f docker/docker-compose.yml exec kali-toolbox sqlmap --version
docker compose -f docker/docker-compose.yml exec kali-toolbox python3 --version
docker compose -f docker/docker-compose.yml exec kali-toolbox curl --version
```

## 远程 Ubuntu 验证方式

默认先用官方源验证：

```bash
docker compose -f docker/docker-compose.yml build --no-cache
docker compose -f docker/docker-compose.yml up -d
```

若后续仍需尝试腾讯源，再显式传入：

```bash
docker compose -f docker/docker-compose.yml build --build-arg KALI_MIRROR=http://mirrors.tencentyun.com/kali --no-cache
```

## 验收标准

满足以下条件才算本次工作完成：

- `docker/Dockerfile.kali` 只保留一套正式实现
- `docker/docker-compose.yml` 只指向这一套 Dockerfile
- Dockerfile 默认镜像源为官方 Kali 源
- Dockerfile 支持通过 `KALI_MIRROR` 覆盖镜像源
- Dockerfile 保留 `apt-get -y full-upgrade`
- 容器内可执行 `ffuf`、`sqlmap`、`python3`、`curl`
- `架构文档.md` 未被修改

## 风险与权衡

- 远程 Ubuntu 上若继续强行使用腾讯源，仍可能因为镜像同步不一致导致依赖求解失败；这是镜像仓库状态问题，不是 Dockerfile 语法问题。
- 单文件方案降低了维护成本，但也意味着“本机/远程差异”需要通过 `build args` 管理，而不是靠不同文件名区分。

## 结论

本设计将 Kali 工具容器收敛为一套正式文件，并把镜像源变成可配置参数。默认使用官方 Kali 源确保本机和大多数环境可构建，同时保留远程 Ubuntu 在必要时显式切换腾讯源的能力。这样可以消除双文件漂移风险，并把已经验证有效的 `full-upgrade` 修复保留在正式实现中。

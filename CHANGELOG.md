# Changelog

## Unreleased

- 告警管理默认查看未关闭告警，可按状态切换历史记录。日期筛选与页面统一使用北京时间。
- 人工研判支持按同一来源 IP、数据源和类别设置限时忽略或持续观察。观察期间，风险等级上升或命中次数达到指定值可重新进入队列。
- 防火墙黑白名单按源地址和目的地址分别管理。重置时回读两份名单，设备写入后核实结果并更新列表。白名单网段可查看并管理其中的单个设备地址。
- 黑名单支持预览并清理本地已解封历史。新增独立 HTTPS 入口的部署检查脚本。

- VMware 自动恢复支持按虚拟机启用强制重置。软重启失败后复核探测记录与宿主机进程，通知区分手动、定时和自动强制重置。
- 增加混合 Syslog 解析、VPN 活动审计、IP 归属地查询备选服务、运营摘要和离线攻击地图。
- 升级已有数据库前请备份并运行 `monitor3 migrate`，本次包含数据库迁移 0032 至 0035。
- 加入 Windows 和 Ubuntu 的独立 wheel 安装检查，验证内置规则、网页资源、数据库迁移和备份恢复。
- Compose 支持自定义本机访问端口、可选依赖和稳定的凭据加密密钥。镜像仅复制通用配置。
- 新增可选运行根目录和数据目录设置，修复非标准安装位置下的规则回退与设备配置错误提示。

## 3.0.30 — 2026-12-04

- 新增 Web 通知模板，可编辑、预览或恢复 11 类通知的默认正文。
- 资产监控按配置执行 Ping 和 TCP 探测，任一成功即视为本轮在线。状态通知逐项列出探测结果。
- 安全事件通知逐行显示事件信息和策略判定，时间使用北京时间。
- VPN 活动识别的 IPv4 地址池可通过部署环境配置，方便在不同网段使用。

## 3.0.29 — 2026-12-03

- 新增独立的防火墙名单管理面板，可查询和核对设备名单。手工写入适配受支持的源 IPv4 条目，默认关闭。

## 3.0.28 — 2026-12-03

- Web 支持新增和删除本地黑白名单。删除未尝试下发的黑名单时同时撤销对应任务，并写入审计。

## 3.0.27 — 2026-12-03

- 剧本支持目的 IP、网段、解析字段、时间和威胁情报等细分条件，回放可核对源地址和目标地址。
- 新增高危攻击处置通知模板，支持按采集设备和策略判定合并通知。

## 3.0.26 — 2026-12-03

- 管理员可通过 HTTPS 在 Web 登记、修改和移除华为防火墙候选设备，使用固定 SSH 主机公钥并加密保存密码。
- 新增区域封禁复核剧本，按源 IP 归属城市把拟自动封禁转为人工研判。
- 安全数据支持上传 IPv4、IPv6 离线地址库，优先复用北京时间当天已更新的 IP 归属记录。

## 3.0.25 — 2026-12-03

- 黑名单页面显示实际读取同步设备、封禁下发设备和下发模式，管理员可以选择服务器已登记的设备。
- 防火墙任务绑定到创建时的设备，切换目标不会转移历史任务。

## 3.0.24 — 2026-12-03

- 管理员可在采集设置新增、编辑和移除采集源。普通日志与华为 SSL VPN 审计可独立配置，移除保留历史记录。
- 支持导入和导出采集配置，目标服务器可重映射日志根目录。导入失败时整批撤销。
- VPN 会话按采集设备关联，避免多个网关同名用户的会话互相覆盖。

## 3.0.23 — 2026-12-03

- 采集设置将普通设备与 VPN 审计表单分区，同排设备的卡片、输入框和保存按钮对齐，长设备名与目录可换行。

## 3.0.22 — 2026-12-03

- 统一控制台各页面的卡片、标题、表格、筛选栏和弹窗尺寸与间距。
- 控制台及态势大屏按屏幕宽度重新排列，窄屏仍保留实时风险、攻击趋势和大屏导航。

## 3.0.21 — 2026-12-03

- 告警管理新增调查入口，集中展示原始事件摘要、命中策略、操作记录和同工作空间内的同源告警。
- 研判备注保存到现有审计日志，记录操作者与时间，沿用告警读取和操作权限。

## 3.0.1 — 2026-10-23

- 大库备份新增可选的只读压缩镜像校验器，保留 SHA-256、数据库检查及硬超时，不改写生产库。
- 隔离恢复复用刚验证的报告，并在复制时核对整文件摘要；继续独立校验恢复副本。
- 加固备份清单、过期任务租约恢复及控制台/大屏统计窗口一致性。
- 更新 SSH、加密、HTTP/TLS 和测试依赖安全版本下限；保留默认关闭自动执行的设置。
- 公网 IP 必须来自设备真实登录审计；无上游字段时明确显示缺失，不能由内网 IP 查询推算。

- Windows 的 `monitor3-api` 改用 Waitress，避免长期运行时使用 Flask 开发服务器；Linux/容器仍使用 Gunicorn。
- 增加无法访问 Docker Hub/PyPI 场景的 Linux 离线并行部署手册，明确跨平台清理、空库初始化、验收与回滚流程。
- VPN Worker 将华为登录审计与实时会话日志拆分为独立断点，补读当天 `%%01SSLVPN` 审计，并把迟到的公网 IP 与归属地合并到仍在线的活动会话。
- 基础设施心跳按服务采样周期显示“实时、周期内等待、超时”，避免主机、维护和 VPN Worker 被统一短阈值误报离线。
- 控制台聚合首页支持取消重叠刷新，静态 UI 资源启用短期缓存；控制台和态势大屏增加审计完整度、健康汇总及视觉层次优化。

## 3.0.0-dev

- Rebuilt the system around normalized events, SQLite WAL, transactional outbox,
  independent workers, versioned API, and systemd deployment.
- Added safe firewall modes: disabled, dry-run, and live.
- Added plugin contracts and Python entry-point discovery.
- Added reliable file-source checkpoints and packaged database migrations.
- Added vendor-specific Huawei IPS, DPTech IPS/WAF, and Topsec WAF parsers.
- Added a priority policy engine with source, category, severity, count, and geography conditions.
- Wired action, notification, and geolocation implementations through plugin factories.
- Added `monitor3 plugins`, `monitor3 doctor`, and `monitor3 migrate` commands.
- Added hashed API tokens, role-based authorization, trusted audit identities, and token lifecycle CLI commands.
- Added signed generic webhook and SMTP notification providers.
- Added an explicit storage backend protocol and safe rejection of unsupported PostgreSQL configuration.
- Decoupled enforcement and notification into independent outbox tasks so notification failures cannot repeat blocks.
- Added fanout notifications with partial/all-success behavior and delivery audit records.
- Added a verified, idempotent Linux nftables action provider without shell command execution.
- Wired IPv4/IPv6 CIDR whitelists into the decision transaction and added audited management APIs.
- Added an offline static threat-intelligence provider and tag/confidence policy conditions.
- Added notification suppression by stable deduplication key and Prometheus metrics.
- Added content-hash policy hot reload with last-known-good fallback and heartbeat diagnostics.
- Added side-effect-free `simulate` and historical log `replay` commands for SOC rule validation.
- Added consistent SQLite backups, SHA-256 manifests, integrity verification, guarded restore, and automatic pre-restore safety snapshots.
- Added authenticated policy status and simulation APIs.
- Added packaged runtime defaults and verified wheel resources for operation outside the source tree.
- Fixed SQLite context management so Windows file handles are reliably released.
- Added configurable batched retention, daily statistics aggregation, passive WAL checkpointing, and a one-shot maintenance command.
- Added readiness checks for configurable required workers plus database-size and unhealthy-service metrics.
- Unified healthy heartbeat semantics and refreshed action-worker heartbeats while processing busy queues.
- Added oldest-action and per-service heartbeat-age metrics, daily-statistics API, and audited dead-action retries.
- Added API request-size limits, security headers, trusted-proxy controls, authenticated-request rate limiting, and configuration validation.
- Throttled API-token usage timestamps to remove a high-frequency SQLite write-lock hotspot.
- Added opt-in Prometheus and Grafana deployment assets, six operational alert rules, and a provisioned SOC overview dashboard.
- Added weekly dependency auditing, Bandit static analysis, CycloneDX SBOM generation, and verified tag-triggered release artifacts.
- Replaced the broken minimal dashboard with a responsive Chinese SOC console for events, reviews, blacklist, workers, dead actions, and trends.
- Packaged CSP-compatible dashboard assets so source and wheel installations expose the same interface.
- Closed anonymous read access to all `/api/v1` operational data and added automatic dashboard authentication prompts.
- Added cooperative SIGINT/SIGTERM shutdown for all long-running workers so in-flight units finish before service exit.
- Expanded `doctor` validation across plugins, numeric bounds, retention, heartbeats, fanout channels, and plaintext-secret rejection.
- Added parity checks for source/package defaults and required runtime environment variables.
- Added environment-only generic Webhook URL injection and preflight validation for enabled notification providers.
- Added verified daily systemd backups, configurable automatic-backup retention, and safe pruning that preserves manual and pre-restore snapshots.
- Added isolated restore rehearsals that validate current migrations and required application tables without touching the live database.
- Added validated list pagination with `has_more`, consistent JSON 404/405 errors, and request IDs in every response header.
- Added repository-wide UTF-8 and mojibake regression checks for user-facing text assets.
- Added non-leaking JSON handling for unexpected API and readiness failures while retaining correlated server-side diagnostics.
- Serialized SQLite migrations with a cross-process write lock and removed `executescript` implicit commits to support concurrent service startup.
- Added concurrent duplicate-event regression coverage proving one event, decision, blacklist entry, and outbox action under write contention.
- Fixed concurrent first-connection WAL negotiation by applying busy timeout first and retrying only the initial journal-mode transition.
- Added geolocation failure caching and a configurable circuit breaker so provider outages degrade to `UNKNOWN` without dropping events.
- Made collector enrichment fail-open to safe `UNKNOWN`/empty intelligence while preserving parsed events and recording non-sensitive error types.
- Fixed Huawei firewall verification so echoed commands cannot masquerade as successful blocks, and added mandatory post-unblock state checks.
- Added `monitor3 release-check` for machine-readable production acceptance of database, disk, assets, workers, and recent verified backups.
- Added recursive layered configuration over packaged safe defaults plus secret-free production and Compose override templates.
- Expanded Compose to API, action, maintenance, collector, VPN, host, backup, and monitoring profiles with liveness gating and read-only log mounts.
- Stabilized release archive timestamps with `SOURCE_DATE_EPOCH` derived from the tagged source commit.

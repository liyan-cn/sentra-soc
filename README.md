# Sentra SOC · 云枢安全运营平台

把防火墙、WAF、IPS 和 VPN 的日志放到同一条时间线上。值班人员可以从一处异常高峰查到具体事件，核对受影响的资产，再跟踪研判和处置结果。

**[浏览全部 18 个页面](docs/tour.md)** · [安装部署](docs/installation.md) · [接入自己的设备](docs/environment-adaptation.md) · [版本变更](CHANGELOG.md)

> 下图由项目 Web 界面加载演示数据生成。地址、设备、坐标和统计值仅用于讲解，实际部署按接入数据展示。

## 数智中心

**交班时，先看有哪些风险需要跟进，再检查采集和处置服务是否正常。**

![数智中心，顶部六项指标，中部为感知节点、统一事件总线和实时风险，下方为趋势、威胁分布和服务心跳](docs/screens/overview.png)

| 从哪里看 | 图中读数 | 下一步 |
| --- | --- | --- |
| 24H 安全事件、风险源 IP | 22,673 条事件，658 个不同的来源 IP | 同一 IP 可以产生多条事件。去「事件中心」按来源、目标和时间核实。 |
| 待人工研判、联动封禁 | 11 个待处理案例，14 条封禁记录 | 已认领但未结案的案例仍计入待处理。封禁数包含待下发记录，到「黑白名单」查看设备回读。 |
| 健康服务、服务总数 | 12 个服务中有 12 个健康 | 这里检查平台服务心跳。业务主机是否在线，另看「资产管理」。 |

左侧 **感知节点** 把采集量和安全事件量分开。演示中的应用入口 WAF 处理了 210,125 行日志，识别出 11,000 条安全事件。中间的 **统一事件总线** 展示多种来源如何进入同一套分析流程。右侧 **实时风险** 列出最近的风险和判定，`OBSERVE` 表示观察，`MANUAL_REVIEW` 表示需要人工研判。

**跟着一条风险走。** 右上第一条是 `203.0.113.18` 发起的 Web 攻击。先在[事件中心](docs/tour.md#events)核对目标，再到[告警管理](docs/tour.md#alerts)查看调查进度，最后在[研判中心](docs/tour.md#reviews)检查聚合命中和处置依据。

## 实时安全态势感知

**展示大屏把公网来源、资产可用性和一天内的事件变化放在同一屏。** 从侧栏打开「展示大屏」或访问 `/screen`，可切换全屏。底部显示最近更新时间，页面每 30 秒刷新一次。

![实时安全态势感知，左侧为公网来源地图，右侧为在线资产分类饼图与近24小时事件折线图](docs/screens/screen.png)

- **左侧看来源。** 橙色节点标记可定位的公网来源，流动连线汇向红色 SOC 中心。广州 423 条、贵阳 301 条是事件量。地图最多标出 10 个来源地区，排除内网和保留地址。IP 归属地只能提供区域线索，连线仅示意关联。
- **右上看在线情况。** 176 项监控对象全部在线，包括 47 台物理机、116 台虚拟机、9 台网络设备和 4 个网络出口。扇区大小表示各类在线数量的占比，判断掉线要对照右侧的「在线 / 总数」。
- **右下看变化。** 北京时间 11 时达到每小时 4,774 条的峰值。回控制台对照同一时段的威胁类型、目标 IP 和设备，检查事件是否集中在某个入口。大屏的当前在线数无法单独证明峰值期间业务正常。

[继续逐页体验，从设备接入到报告下载 →](docs/tour.md)

## 部署说明

平台可在单节点自部署。项目沿用 Monitor 3.0 的 `monitor3` 命令和配置名称，便于已有环境升级。

> 默认关闭自动防火墙执行、通知和 AI。首次部署无真实数据时看板为空，不会生成伪造告警。请先在测试环境验证，勿直接连接未经授权的设备。

## 从这里开始

- [完整安装指南：Docker / Linux / Windows](docs/installation.md)
- [适配自己的设备、日志路径和网络环境](docs/environment-adaptation.md)
- [GitHub 发布前检查](docs/github-publishing.md)
- [分层配置](docs/configuration.md) · [架构](docs/architecture.md) · [扩展插件](docs/plugin-development.md)

## 功能

- 多厂商 Syslog 文件采集、解析失败记录、轮转恢复、采集与告警分开统计。
- 策略研判、人工审核、白名单、可选自动处置及操作审计。
- VPN 近期活动与登录来源关联；公网 IP 必须来自设备实际登录日志。
- 资产在线监测、受限内网网段发现、后台任务进度及失败重试。
- 安全态势大屏、小时趋势图、来源地区关联与基础设施心跳。
- Web 数据保留设置、SQLite 备份校验与隔离恢复演练。

## Docker 快速启动

下载并解压本仓库，在项目根目录执行：

```bash
cp .env.example .env
cp config/devices.yaml.example config/devices.yaml
mkdir -p logs
python -c "import secrets; print(secrets.token_urlsafe(32))"
```

把生成的随机值填入 `.env` 的 `MONITOR_ADMIN_TOKEN` 后：

```bash
docker compose config --quiet
docker compose up -d --build api action maintenance
```

访问 **http://127.0.0.1:5001**，使用自己的令牌进入控制台；展示大屏地址为 `/display`。
日志采集及 VPN 服务按需启用，详见[安装指南](docs/installation.md)。

## Windows 本地预览

安装项目依赖后，在项目根目录用 PowerShell 启动预览：

```powershell
.\.venv\Scripts\python.exe .\tools\preview_dashboard.py
```

打开 [数智中心](http://127.0.0.1:5081/) 或 [展示大屏](http://127.0.0.1:5081/display)，使用终端显示的临时访问令牌。直接双击 HTML 文件会跳过本地服务，页面无法加载样式、脚本和图表数据。预览使用临时空数据库。

如果浏览器访问本地预览端口超时，可导出带样式的数智中心离线页：

```powershell
.\.venv\Scripts\python.exe .\tools\preview_dashboard.py --offline .\Monitor3-offline.html
```

用浏览器打开导出的 HTML。离线页仅供查看布局，不连接监控服务。

## VMware Workstation 自动恢复

在资产管理中为虚拟机启用持续存活监控、填写归属物理机 IP，并设置设备单独的持续离线提醒或工作空间的统一提醒。然后由管理员打开同一资产行里「下线提醒」旁的「VMware 恢复」，按设备启用。

管理员可以在弹窗内选择「配置宿主机」，填写 Windows 账号和密码、VMX 路径及 PEM 格式的 WinRM 信任证书。凭据经 HTTPS 或本机 SSH 隧道提交后加密保存，使用宿主机的内网 IPv4 和 VMware Workstation 默认安装路径。如果使用本机隧道，将本机端口转发到 Monitor 服务的 Web 端口，并用 `http://127.0.0.1:本机端口` 打开页面。保存后需单独点击「启用自动恢复」。

在 Monitor 3.0 的部署环境安装可选依赖 `monitor3[vmware-recovery]`。在服务使用的配置中为实际目标填写以下字段。Windows 端使用可访问对应虚拟机文件、能查看该虚拟机运行状态的专用账号。WinRM 使用 HTTPS，宿主机证书须与连接地址匹配。

```yaml
vmware_recovery:
  enabled: true
  targets:
    "192.0.2.51":
      host_ip: "192.0.2.10"
      endpoint: "https://vmhost.example.test:5986/wsman"
      username: 'VMHOST\vm-service'
      password_env: "MONITOR_VMWARE_VMHOST_PASSWORD"
      ca_bundle: "/etc/monitor3/vmware-ca.pem"
      vmrun: 'C:\Program Files (x86)\VMware\VMware Workstation\vmrun.exe'
      vmx: 'D:\VMs\example\example.vmx'
```

使用配置文件时，在 API 和动作服务使用的受保护环境文件中设置对应的密码变量，并让服务重新加载配置。达到离线提醒条件后，每次离线最多触发一轮自动恢复。已关机的虚拟机尝试启动，运行中的虚拟机先尝试软重启。命令被接受后，以上线探测结果确认恢复。

**自动强制重置默认关闭，可能导致未落盘数据丢失。** 如需使用，请先核对资产 MAC 地址，再在「资产管理 → VMware 恢复」中为单台虚拟机开启。只有宿主机明确报告软重启失败或软重启命令超时，才会进入复核。系统等待至少 3 分钟，在 15 分钟内核对连续两轮离线记录并即时复测。期间任一探测成功即取消。再次确认 MAC、VMX 路径及原进程匹配，上次命令已结束后，最多强制重置一次。WinRM 通信中断或认证失败时，请人工核实宿主机状态。

## 项目结构

```text
src/monitor/       API、采集器、解析器、任务、数据库迁移和前端资源
config/            通用配置和设备示例；私有配置不提交
deploy/            可参考的服务、反向代理与监控模板
tests/             使用临时数据库和模拟依赖的回归测试
docs/              安装、适配与开发说明
.github/workflows/ 测试、依赖检查和发行产物工作流
```

## 开发与验证

要求 Python 3.11–3.13。创建虚拟环境后：

```bash
python -m pip install -e '.[dev]'
python -m pytest -q
monitor3 plugins
monitor3 doctor
```

Node.js 可选，用于运行 `node tests/wall_chart_check.cjs` 检查大屏绘制逻辑。
GitHub CI 的实际结果以你自己仓库执行的工作流为准；本地测试不代表所有部署环境已验证。

## 使用边界

SQLite WAL 仅支持单节点写入，不支持 PostgreSQL 或多节点共享数据库。
大量日志需要评估磁盘随机读性能、采集延迟和清理吞吐；备份超时不等于校验成功。
当前前端时间统一显示为 Asia/Shanghai，其他时区适配须同步调整显示与解析。
公网地址定位可能向第三方查询源 IP，部署前应评估隐私要求并配置自己的服务。

严禁上传真实日志、数据库、用户信息、服务器凭据或现场部署资料。
不要直接对公网开放 HTTP 管理端口；通过 HTTPS 可信反向代理访问。

## 贡献与许可

欢迎按 [CONTRIBUTING.md](CONTRIBUTING.md) 提交问题和改进。
漏洞或敏感配置问题请参考 [SECURITY.md](SECURITY.md)，不要发到公开 Issue。

沿用项目现有 [Apache-2.0 许可声明](LICENSE)。公开发布前，维护者需确认全部代码和素材的授权归属。

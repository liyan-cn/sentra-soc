# Sentra SOC · 哨域

让分散的安全日志，成为看得见的安全态势。

Self-hosted lightweight security operations platform. 基于 Monitor 3.0，保留 `monitor3` 命令和配置名称以兼容现有部署。

<img width="2559" height="1344" alt="image" src="https://github.com/user-attachments/assets/05bbe39e-0a89-4147-a465-db4f8361f498" />

<img width="2559" height="1347" alt="image" src="https://github.com/user-attachments/assets/da071565-5925-4651-8551-89a4020b66b8" />

版本变更和升级准备见 [CHANGELOG](CHANGELOG.md) 与 [安装指南](docs/installation.md)。

轻量级、可自部署的安全监控与态势展示平台。集中处理设备日志、告警研判、VPN 活动和资产状态，适合单节点部署及二次开发。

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

在 API 和动作服务使用的受保护环境文件中设置对应的密码变量，并让服务重新加载配置。界面只保存启用状态和绑定标识。监控继续使用原有探测及离线判定，达到提醒条件后每次离线最多提交一次恢复操作。已运行的虚拟机执行软重启，已关闭的虚拟机执行启动。执行响应超时或失败时，请在 VMware 恢复窗口查看记录并核对虚拟机实际状态。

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

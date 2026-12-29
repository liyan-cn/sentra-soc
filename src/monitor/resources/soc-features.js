'use strict';
const socNav=document.querySelector('.nav-scroll');
socNav.insertAdjacentHTML('beforeend',`<div class="soc-nav-group">SECURITY OPERATIONS</div>
  <button class="nav-item" data-view="workspace"><i>▦</i><span class="nav-label">工作空间</span></button>
  <button class="nav-item" data-view="assets"><i>▤</i><span class="nav-label">资产管理</span></button>
  <button class="nav-item" data-view="prevention"><i>△</i><span class="nav-label">风险预防</span></button>
  <button class="nav-item" data-view="alerts"><i>!</i><span class="nav-label">告警管理</span></button>
  <button class="nav-item" data-view="threats"><i>⌘</i><span class="nav-label">威胁管理</span></button>
  <button class="nav-item" data-view="reports"><i>▧</i><span class="nav-label">运营报告</span></button>
  <button class="nav-item" data-view="analysis"><i>✦</i><span class="nav-label">智能分析</span></button>
  <button class="nav-item" data-view="dataops"><i>⇄</i><span class="nav-label">安全数据</span></button>
  <button class="nav-item" data-view="logInputs"><i>⌁</i><span class="nav-label">采集设置</span></button>
  <button class="nav-item" data-view="notifications"><i>♧</i><span class="nav-label">通知设置</span></button>`);
document.querySelector('main').insertAdjacentHTML('beforeend',`
<section id="workspace" class="view"><div class="soc-note" id="workspaceInfo" role="status">正在读取工作空间…</div><div id="workspaceSummary" class="soc-grid"></div><article class="panel"><div class="panel-head"><h2>工作空间与集中运营</h2><span>单项目 · 集中运营 · 跨账号委托</span></div><div class="table-wrap"><table><thead><tr><th>名称</th><th>模式</th><th>区域</th><th>状态</th><th>说明</th></tr></thead><tbody id="workspaceRows"></tbody></table></div></article></section>
<section id="assets" class="view"><div class="soc-note">统一盘点物理机、虚拟机、网络与安全设备、应用和机房出口；支持资源标签、连通性校验和持续存活监控。</div><div class="soc-toolbar"><button id="newAsset">手动添加资源</button><button id="filterVmwareAssets" class="secondary">筛选虚拟机</button><button id="discoverAssets">网段自动探测</button><button id="importAssets" class="secondary">模板导入</button><button id="downloadAssetTemplate" class="secondary">下载模板</button><input id="assetImportFile" type="file" accept=".csv,text/csv" hidden><span class="spacer"></span><span class="soc-muted">Ping、SSH 22、RDP 3389 可组合探测</span></div><article class="panel"><div class="panel-head"><h2>资产清单</h2><span>按工作空间隔离 · 可编辑资源标签</span></div><div class="asset-bulk-toolbar"><span>已选择 <b id="assetSelectedCount">0</b> 项</span><button id="deleteSelectedAssets" class="danger" disabled>批量删除</button><span class="soc-muted">仅处理当前页所选资产</span></div><div class="table-wrap"><table><thead><tr><th><input id="assetSelectPage" type="checkbox" aria-label="选择当前页所有资产"></th><th>资产</th><th>类型</th><th>IP</th><th>MAC / 宿主机</th><th>机房</th><th>标签</th><th>重要性</th><th>状态</th><th>来源</th><th>操作</th></tr></thead><tbody id="assetRows"></tbody></table></div></article></section>
<section id="prevention" class="view"><div class="soc-note">此处汇总已录入的漏洞和基线检查结果。设备在线、攻击告警不会自动生成漏洞或合规结论。</div><div class="soc-split"><article class="panel"><div class="panel-head"><h2>漏洞管理</h2><button data-finding="vulnerabilities">录入漏洞</button></div><div class="table-wrap"><table><thead><tr><th>漏洞</th><th>资产</th><th>等级</th><th>状态</th></tr></thead><tbody id="vulnRows"></tbody></table></div></article><article class="panel"><div class="panel-head"><h2>基线检查</h2><button data-finding="baselines">录入基线结果</button></div><div class="table-wrap"><table><thead><tr><th>检查项</th><th>标准</th><th>等级</th><th>结果</th></tr></thead><tbody id="baselineRows"></tbody></table></div></article></div></section>
<section id="alerts" class="view"><div class="soc-note">告警管理是从安全事件中产生的可处置告警层，用于跟踪状态、MITRE 映射、抑制和关闭；研判中心则只显示策略升级为需人工确认的聚合案例。</div><div class="review-toolbar"><div><button class="secondary" data-alert-batch-status="investigating">批量转研判中</button><button data-alert-batch-status="closed">批量关闭</button><button class="danger" data-alert-batch-status="suppressed">批量抑制</button></div><span>已选择 <b id="alertSelectedCount">0</b> 项</span></div><article class="panel"><div class="panel-head"><h2>原始告警与精准告警</h2><span>多源汇聚 · MITRE ATT&CK</span></div><div class="table-wrap"><table><thead><tr><th class="select-cell"><input id="alertSelectAll" type="checkbox" aria-label="全选告警"></th><th>时间</th><th>告警</th><th>源 IP</th><th>源地区</th><th>目的 IP</th><th>数据源</th><th>等级</th><th>MITRE 技术</th><th>状态</th><th>操作</th></tr></thead><tbody id="alertRows"></tbody></table></div></article></section>
<section id="threats" class="view"><div class="soc-note">威胁管理维护“如何发现攻击”的检测模型，不是实时攻击列表。启用/停用只影响后续检测；新模型建议先到自动化剧本页面回放验证。</div><article class="panel"><div class="panel-head"><h2>威胁检测模型</h2><span>MITRE ATT&CK 映射 · 可启停</span></div><div class="table-wrap"><table><thead><tr><th>模型</th><th>战术</th><th>技术</th><th>等级</th><th>状态</th><th>操作</th></tr></thead><tbody id="threatRows"></tbody></table></div></article><article class="panel correlation-preview">
  <div class="panel-head"><h2>关联检测预览</h2><button id="runThreatCorrelations" type="button" class="secondary">分析近 1 小时</button></div>
  <p class="soc-note">按 10 分钟分组，查看同一来源触达多个目标、多个数据源报告同一来源和目标的线索。</p>
  <p id="threatCorrelationStatus" class="soc-muted" role="status"></p>
  <div class="table-wrap"><table><thead><tr><th>线索</th><th>时间段起点</th><th>源 IP</th><th>目的 IP</th><th>告警数</th><th>命中依据</th></tr></thead><tbody id="threatCorrelationRows"></tbody></table></div>
</article></section>
<section id="reports" class="view"><div class="soc-note">点击生成后会立即显示进度；报告基于当前周期告警快照生成，并完整记录模板、时间范围和操作人。</div><div class="soc-toolbar"><button data-report="daily">生成日报</button><button data-report="weekly">生成周报</button><button data-report="monthly">生成月报</button><button id="newReportTemplate" class="secondary">自定义模板</button><select id="reportTemplateSelect" class="secondary"><option value="">使用周期默认模板</option></select><span id="reportProgress" class="soc-muted">等待生成</span><span class="spacer"></span><span class="soc-muted">内置日报、周报、月报模板；报告保留生成时快照</span></div><article class="panel"><div class="panel-head"><h2>安全运营报告</h2><span>日报 · 周报 · 月报 · 可自定义</span></div><div class="table-wrap"><table><thead><tr><th>生成时间</th><th>报告</th><th>周期</th><th>摘要</th><th>生成人</th><th>操作</th></tr></thead><tbody id="reportRows"></tbody></table></div></article></section>
<section id="analysis" class="view"><div class="soc-split"><article class="panel"><div class="panel-head"><h2>GPT 安全趋势研判</h2><span id="aiState">正在检查</span></div><div class="soc-note">默认仅向模型发送事件数、来源数、等级分布和威胁 TOP10，不发送原始日志、账号、资产详情或密钥。</div><div class="soc-toolbar" style="padding:12px"><button id="runAi">分析近 24 小时</button></div><div id="aiResult" class="ai-result">配置接口后可生成态势摘要、攻击链推断、处置优先级和人工核实事项。</div></article><article class="panel"><div class="panel-head"><h2>历史分析</h2><span>全程审计</span></div><div class="table-wrap"><table><thead><tr><th>时间</th><th>类型</th><th>模型</th><th>状态</th></tr></thead><tbody id="aiRows"></tbody></table></div></article></div></section>
<section id="dataops" class="view"><div class="soc-grid" id="retentionCards"></div><div class="soc-split"><article class="panel"><div class="panel-head"><h2>安全数据导出</h2><span>CSV · 操作审计</span></div><div style="padding:18px"><p class="soc-muted">导出当前工作空间最近 10,000 条告警。导出行为写入审计日志。</p><button id="exportAlerts">导出告警 CSV</button></div></article><article class="panel"><div class="panel-head"><h2>通知渠道</h2><span>企微 · 邮件 · 短信网关</span></div><div style="padding:18px"><p class="soc-muted">密钥加密保存，修改后下一条通知立即生效，无需重启服务。</p><button id="configureNotifications">配置通知</button><div id="notificationSummary" class="soc-muted channel-summary">尚未加载</div></div></article></div></section>
<dialog id="assetDialog" class="soc-dialog"><form id="assetForm" method="dialog"><div class="dialog-head"><h2>添加监控资源</h2><button type="button" data-asset-close>×</button></div><div class="soc-form-grid"><label>资源名称<input id="assetName" required maxlength="120"></label><label>IP 地址<input id="assetIp" required placeholder="192.168.10.10"></label><label>资源类型<select id="assetType"><option value="virtual">虚拟机</option><option value="physical">物理机</option><option value="network">网络设备</option><option value="site">机房公网出口</option><option value="application">应用</option><option value="server">待确认服务器</option></select></label><label>所属机房<input id="assetSite" maxlength="120"></label><label>MAC 地址<input id="assetMac" maxlength="20" placeholder="02:00:00:00:00:01"></label><label>归属物理机 IP<input id="assetPhysicalHostIp" placeholder="虚拟机可填写，如 10.40.21.19"></label><label class="wide">资源标签<input id="assetTags" placeholder="业务系统, 数据库, 核心"></label><label>重要性<select id="assetCriticality"><option value="medium">中</option><option value="high">高</option><option value="critical">严重</option><option value="low">低</option></select></label><label class="check"><input id="assetMonitor" type="checkbox">启用持续存活监控</label><fieldset id="assetProbeFields" class="wide hidden"><legend>探测方式（任一成功即在线）</legend><label class="check"><input id="assetProbeIcmp" type="checkbox" checked>Ping / ICMP</label><label class="check"><input id="assetProbeTcp" type="checkbox">TCP / Telnet 端口</label><label>TCP 端口<input id="assetTcpPorts" placeholder="例如 22,3389,443"></label><button id="testAssetProbe" type="button" class="secondary">校验连通性</button><span id="assetProbeResult" class="soc-muted">启用监控前必须校验成功</span></fieldset></div><div class="dialog-actions"><button type="submit">保存资源</button><button type="button" class="secondary" data-asset-close>取消</button></div></form></dialog>
<dialog id="assetDiscoveryDialog" class="soc-dialog wide-dialog"><form id="assetDiscoveryForm"><div class="dialog-head"><h2>网段自动探测</h2><button type="button" data-discovery-close>×</button></div><p class="soc-muted">单次最多 /24（256 个地址）。在线主机自动加入资产，SSH 22 识别 Linux，RDP 3389 识别 Windows。</p><div class="soc-form-grid"><label class="wide">内网网段<input id="discoveryNetwork" required placeholder="例如 10.40.21.0/24"></label><label class="check"><input id="discoveryPing" type="checkbox" checked>Ping / ICMP</label><label class="check"><input id="discoverySsh" type="checkbox" checked>SSH 22</label><label class="check"><input id="discoveryRdp" type="checkbox" checked>RDP 3389</label><label>所属机房<input id="discoverySite" maxlength="120"></label><label>资源标签<input id="discoveryTags" value="自动探测"></label></div><div id="discoveryResult" class="probe-results hidden"></div><div class="dialog-actions"><button id="startAssetDiscovery" type="submit">开始探测并纳管</button><button type="button" class="secondary" data-discovery-close>取消</button></div></form></dialog>
<section id="notifications" class="view">
  <p id="notificationMode" class="soc-note" role="status"></p>
  <div id="notificationForms" class="channel-grid hidden">
    <form data-provider="wechat"><fieldset><legend>企业微信机器人</legend><label class="check"><input id="notifyWechatEnabled" type="checkbox">启用</label><label>Webhook（留空表示保留原值）<input id="notifyWechatWebhook" type="password" autocomplete="new-password"></label><button type="submit">保存此渠道</button><p data-provider-status class="soc-muted" role="status"></p></fieldset></form>
    <form data-provider="smtp"><fieldset><legend>邮件 SMTP</legend><label class="check"><input id="notifySmtpEnabled" type="checkbox">启用</label><label>服务器<input id="notifySmtpHost"></label><label>端口<input id="notifySmtpPort" type="number" min="1" max="65535" value="465"></label><label>用户名<input id="notifySmtpUsername"></label><label>密码（留空表示保留原值）<input id="notifySmtpPassword" type="password" autocomplete="new-password"></label><label>发件人<input id="notifySmtpFrom"></label><label>收件人（逗号分隔）<input id="notifySmtpTo"></label><label class="check"><input id="notifySmtpSsl" type="checkbox" checked>SSL</label><button type="submit">保存此渠道</button><p data-provider-status class="soc-muted" role="status"></p></fieldset></form>
    <form data-provider="sms_webhook"><fieldset><legend>短信 HTTP 网关</legend><label class="check"><input id="notifySmsEnabled" type="checkbox">启用</label><label>网关 URL（留空表示保留原值）<input id="notifySmsUrl" type="password" autocomplete="new-password"></label><label>访问令牌（可选）<input id="notifySmsToken" type="password" autocomplete="new-password"></label><label>手机号（逗号分隔）<input id="notifySmsRecipients"></label><button type="submit">保存此渠道</button><p data-provider-status class="soc-muted" role="status"></p></fieldset></form>
  </div>
</section>`);
Object.assign(viewText,{workspace:['工作空间','多项目、集中运营与委托管理'],assets:['资产管理','统一盘点并持续感知资产状态'],prevention:['风险预防','基线合规、漏洞发现与修复闭环'],alerts:['告警管理','各安全服务原始告警汇聚与精准检测'],threats:['威胁管理','检测模型、MITRE 映射和响应剧本'],reports:['运营报告','专业安全日报、周报和月报'],analysis:['智能分析','GPT 聚合趋势研判与大数据分析'],dataops:['安全数据','采集、保留、监控、导出与投递'],notifications:['通知设置','配置企业微信机器人、邮件和短信通知']});
const socEmpty=(n,msg='暂无数据')=>`<tr><td colspan="${n}" class="empty">${msg}</td></tr>`;
viewText.logInputs = ['采集设置','管理安全设备日志、VPN 日志和大屏活跃窗口'];
document.querySelector('main').insertAdjacentHTML('beforeend', `
<section id="logInputs" class="view">
  <p id="logInputsStatus" class="soc-note" role="status"></p>
  <article class="panel">
    <div class="panel-head"><h2>VPN 大屏统计</h2></div>
    <form id="vpnWindowForm" class="soc-form-grid hidden">
      <label>近期活跃窗口<select name="minutes" required></select></label>
      <button type="submit">保存窗口</button>
      <p class="wide soc-muted">5 分钟适合活动频繁的连接，15 分钟可减少静默连接过早从大屏消失。通常选 10 分钟。窗口只影响近期活跃统计。</p>
    </form>
  </article>
  <article class="panel">
    <div class="panel-head"><h2>设备日志与 VPN 审计</h2></div>
    <div id="logSourceTools" class="soc-toolbar hidden">
      <button type="button" id="newLogSource">新增采集源</button>
      <button type="button" id="exportLogSources" class="secondary">导出采集配置</button>
      <button type="button" id="importLogSources" class="secondary">导入采集配置</button>
    </div>
    <div id="sourceDrafts"></div>
    <div id="deviceLogInputs"></div>
  </article>
  <article class="panel">
    <div class="panel-head"><h2>待配置 Syslog 来源</h2><span>确认后进入设备接入</span></div>
    <p class="soc-note">新增设备时，先让设备向 Syslog 接收器发送日志。接收器按来源 IP 建目录并写入 .log 文件。发现后，在这里选择厂商解析器并确认，再到「设备接入」检查观察状态和解析质量。</p>
    <div class="table-wrap"><table>
      <thead><tr><th>来源 IP</th><th>识别结果</th><th>日志路径</th><th>最近收到</th><th>操作</th></tr></thead>
      <tbody id="syslogCandidateRows"></tbody>
    </table></div>
  </article>
</section>
<dialog id="logSourceDialog" class="soc-dialog" aria-labelledby="logSourceTitle">
  <form id="logSourceForm">
    <div class="dialog-head"><h2 id="logSourceTitle">新增采集源</h2><button type="button" data-close-dialog="logSourceDialog" aria-label="关闭">×</button></div>
    <p id="logSourceRoots" class="soc-muted"></p>
    <div class="soc-form-grid">
      <label>设备名称<input name="name" maxlength="80" required></label>
      <label>采集类型<select name="parser" required></select></label>
      <label>日志目录<input name="log_directory" placeholder="服务器上的绝对路径" maxlength="500" required></label>
      <label>文件匹配规则<input name="log_mask" value="*.log" maxlength="128" required></label>
      <div id="newVpnAuditFields" class="soc-form-grid wide hidden">
        <label>登录审计目录<input name="audit_directory" maxlength="500" placeholder="服务器上的绝对路径"></label>
        <label>登录审计文件匹配规则<input name="audit_mask" value="*.log" maxlength="128"></label>
      </div>
    </div>
    <p id="logSourceError" role="status"></p>
    <div class="dialog-actions"><button type="submit" class="secondary" value="draft">暂存配置</button><button type="submit" value="activate">新增并采集</button><button type="button" class="secondary" data-close-dialog="logSourceDialog">取消</button></div>
  </form>
</dialog>
<dialog id="logImportDialog" class="soc-dialog" aria-labelledby="logImportTitle">
  <form id="logImportForm">
    <div class="dialog-head"><h2 id="logImportTitle">导入采集配置</h2><button type="button" data-close-dialog="logImportDialog" aria-label="关闭">×</button></div>
    <p class="soc-muted">同 ID 更新，其他来源保留。目标日志目录需要存在。路径不同可填写根目录映射。</p>
    <div class="soc-form-grid">
      <label class="wide">采集配置文件<input name="configuration" type="file" accept=".json,application/json" required></label>
      <label>原日志根目录<input name="old_root" maxlength="500" placeholder="例如 /home/syslog"></label>
      <label>目标日志根目录<input name="new_root" maxlength="500" placeholder="例如 /logs"></label>
    </div>
    <p id="logImportError" role="status"></p>
    <div class="dialog-actions"><button type="submit">导入并采集</button><button type="button" class="secondary" data-close-dialog="logImportDialog">取消</button></div>
  </form>
</dialog>`);

const vpnWindowForm = $('#vpnWindowForm');
const deviceLogInputs = $('#deviceLogInputs');
const logInputsStatus = $('#logInputsStatus');
const logInputHint = '可修改设备显示名、日志目录和文件匹配规则。目录必须存在，并位于设备卡片列出的范围内。';
const syslogCandidateRows = $('#syslogCandidateRows');
let syslogCandidates = [];
let logRegistrationRoots = [];

async function loadSyslogCandidates() {
  ensureListControls('syslog-candidates', '#syslogCandidateRows', [{name:'q', label:'IP / 识别结果'}]);
  syslogCandidates = await listApi('syslog-candidates','/api/v1/discovered-devices/candidates');
  syslogCandidateRows.innerHTML = syslogCandidates.map(row => `
    <tr><td>${esc(row.source_ip)}</td><td>${esc(row.source || '待识别')}</td>
    <td>${esc(row.log_glob)}</td><td>${fmt(row.last_seen_at)}</td>
    <td><button data-syslog-configure="${esc(row.id)}">确认采集</button></td></tr>
  `).join('') || socEmpty(5,'暂无待配置来源');
}
syslogCandidateRows.addEventListener('click', event => {
  const button = event.target.closest('[data-syslog-configure]');
  const row = button && syslogCandidates.find(item => item.id === button.dataset.syslogConfigure);
  if (row) confirmDevice(row).catch(error => show(error.message, true));
});

function renderLogDevice(device) {
  const discovered = device.origin === 'discovered';
  const applied = discovered ? 'Syslog 自动发现' : (device.pattern_applied ? '采集器已报告此规则' : '待采集器确认');
  const readOnly = discovered ? 'readonly' : '';
  return `
    <form data-log-device="${esc(device.id)}" class="log-device soc-form-grid">
      <header class="log-device-header">
        <h3>${esc(device.name)}</h3>
        <p class="soc-muted">${esc(parserTitle(device.parser))} · ${applied}${device.worker_seen_at ? ' · ' + fmt(device.worker_seen_at) : ''}</p>
      </header>
      <div class="log-device-body">
        <div class="log-device-fields">
          <label>设备显示名称<input name="name" value="${esc(device.name)}" maxlength="80" ${discovered ? "required" : ""}></label>
          ${!device.vpn ? `<label>日志解析规则<select name="parser">${device.parser_options.map(key => `<option value="${esc(key)}" ${key === device.parser ? "selected" : ""}>${esc(parserTitle(key))}</option>`).join("")}</select></label>` : ""}
          <label>${device.vpn ? '活动日志目录' : '安全日志目录'}
            <input name="log_directory" value="${esc(device.directory)}" maxlength="500" placeholder="留空恢复服务器默认目录" ${readOnly}>
          </label>
          <label>日志文件名或匹配规则
            <input name="log_mask" value="${esc(device.log_mask)}" placeholder="留空恢复默认" maxlength="128" ${readOnly}>
          </label>
          ${device.vpn ? `<label>登录审计目录
            <input name="audit_directory" value="${esc(device.audit_directory)}" maxlength="500" placeholder="留空恢复服务器默认目录">
          </label><label>登录审计文件名或匹配规则
            <input name="audit_mask" value="${esc(device.audit_mask)}" placeholder="留空恢复默认" maxlength="128">
          </label>` : ''}
        </div>
        <p class="soc-muted">${discovered ? '可修改设备名和解析规则。目录和文件名由 Syslog 接收器按来源 IP 分配。' : '允许目录：' + esc(device.allowed_roots.join('、') || '由服务器配置')}</p>
      </div>
      <div class="log-device-actions">
        <div class="log-action-buttons">
          <button type="submit">保存日志规则</button>
          <button type="button" class="danger" data-remove-log-source>移除采集源</button>
        </div>
        <p class="soc-muted" data-log-feedback role="status"></p>
      </div>
    </form>`;
}

function renderLogDeviceGroup(title, devices, className = '') {
  if (!devices.length) return '';
  return `<section class="log-device-group ${className}">
    <h3>${title}</h3><div class="log-device-grid">${devices.map(renderLogDevice).join('')}</div>
  </section>`;
}

async function loadLogInputs() {
  vpnWindowForm.classList.add('hidden');
  $('#logSourceTools').classList.add('hidden');
  deviceLogInputs.replaceChildren();
  logInputsStatus.textContent = '请输入管理员访问令牌查看设置。';
  if (!requireToken()) return;
  const loadingCandidates = loadSyslogCandidates().catch(error => {
    syslogCandidateRows.innerHTML = socEmpty(5, esc(error.message));
  });
  try {
    const data = await api('/api/v1/log-inputs');
    fleetState.parserLabels = data.parser_labels || fleetState.parserLabels;
    logRegistrationRoots = data.registration_roots || [];
    sourceDrafts=data.drafts||[];
    $('#sourceDrafts').innerHTML=sourceDrafts.map(d=>`<div class="soc-toolbar"><b>${esc(d.name)}</b>
      <span class="soc-muted">已暂存 · 未采集　${esc(d.log_directory)}　${esc(parserTitle(d.parser))}</span>
      <button type="button" class="secondary" data-resume="${esc(d.id)}">继续配置</button>
      <button type="button" class="danger" data-drop-draft="${esc(d.id)}">删除草稿</button></div>`).join('');
    $('#logSourceTools').classList.remove('hidden');
    const windowLabels = {5:'5 分钟 · 灵敏', 10:'10 分钟 · 推荐', 15:'15 分钟 · 宽容'};
    const windowSelect = vpnWindowForm.elements.minutes;
    windowSelect.replaceChildren(...data.vpn_window_presets.map(minutes =>
      new Option(windowLabels[minutes], String(minutes))));
    windowSelect.value = String(data.vpn_window_seconds / 60);
    vpnWindowForm.classList.remove('hidden');
    logInputsStatus.textContent = logInputHint;
    const securityDevices = renderLogDeviceGroup('安全设备', data.devices.filter(device => !device.vpn));
    const vpnDevices = renderLogDeviceGroup('VPN 设备与登录审计', data.devices.filter(device => device.vpn), 'vpn-log-group');
    deviceLogInputs.innerHTML = securityDevices + vpnDevices || '<p class="soc-muted">服务器尚未配置固定采集设备。</p>';
  } catch (error) {
    logInputsStatus.textContent = error.message;
    if (error.status !== 403) throw error;
  } finally {
    await loadingCandidates;
  }
}
loaders.logInputs = loadLogInputs;
vpnWindowForm.addEventListener('submit', async event => {
  event.preventDefault();
  event.submitter.disabled = true;
  try {
    const result = await api('/api/v1/log-inputs/vpn-window', {method:'PUT',
      body:JSON.stringify({minutes:Number(vpnWindowForm.elements.minutes.value)})});
    logInputsStatus.textContent = '已保存 · VPN 活跃窗口 ' + result.vpn_window_seconds / 60 + ' 分钟';
  } catch (error) { logInputsStatus.textContent = error.message; }
  finally { event.submitter.disabled = false; }
});
for(const logContainer of [deviceLogInputs,$('#accessContent')]){
logContainer.addEventListener('submit', async event => {
  const form = event.target.closest('[data-log-device]');
  if (!form) return;
  event.preventDefault();
  const feedback = form.querySelector('[data-log-feedback]');
  event.submitter.disabled = true;
  try {
    await api('/api/v1/log-inputs/devices/' + encodeURIComponent(form.dataset.logDevice), {
      method:'PUT', body:JSON.stringify(Object.fromEntries(new FormData(form)))
    });
    if (form.elements.parser) {
      form.querySelector('h3').textContent = form.elements.namedItem('name').value.trim();
      const info = form.querySelector('header p');
      info.textContent = parserTitle(form.elements.parser.value) + info.textContent.slice(info.textContent.indexOf(' ·'));
    }
    feedback.textContent = '已保存。等待采集器应用后，可刷新本页检查。';
    if(logContainer.id==='accessContent'){
      $('#accessDialog').close();
      show('采集配置已保存，等待采集器应用');
      await loadDiscovery();
    }
  } catch (error) { feedback.textContent = error.message; }
  finally { event.submitter.disabled = false; }
});

logContainer.addEventListener('click', async event => {
  const button = event.target.closest('[data-remove-log-source]');
  if (!button) return;
  const form = button.closest('[data-log-device]');
  if (!confirm(`移除「${form.elements.name.value}」并停止后续采集？已有日志将保留。`)) return;
  button.disabled = true;
  try {
    await api('/api/v1/log-inputs/devices/' + encodeURIComponent(form.dataset.logDevice), {method:'DELETE'});
    if(logContainer.id==='accessContent'){
      $('#accessDialog').close();
      show('已移除采集配置，历史日志已保留');
      await loadDiscovery();
      return;
    }
    await loadLogInputs();
    logInputsStatus.textContent = '采集源已移除。采集器将在下一轮停止读取，历史日志已保留。';
  } catch (error) {
    form.querySelector('[data-log-feedback]').textContent = error.message;
  } finally {
    button.disabled = false;
  }
});

}
const logSourceForm = $('#logSourceForm');
function updateNewVpnFields() {
  const vpn = logSourceForm.elements.parser.value === 'huawei_vpn';
  $('#newVpnAuditFields').classList.toggle('hidden', !vpn);
  for (const field of ['audit_directory','audit_mask']) {
    logSourceForm.elements[field].required = vpn;
    logSourceForm.elements[field].disabled = !vpn;
  }
}
logSourceForm.elements.parser.addEventListener('change', updateNewVpnFields);
let sourceDrafts=[];
$('#newLogSource').addEventListener('click',()=>editSourceDraft(null));
$('#sourceDrafts').addEventListener('click',async e=>{
  const {resume,dropDraft}=e.target.dataset;
  if(resume)return editSourceDraft(sourceDrafts.find(d=>d.id===resume));
  if(!dropDraft||!confirm('删除这条未启用的采集草稿？'))return;
  try{
    await api('/api/v1/log-inputs/drafts/'+encodeURIComponent(dropDraft),{method:'DELETE'});
    await loadLogInputs();
  }catch(err){show(err.message,true)}
});
async function editSourceDraft(draft){
  try {
    const parsers = await api('/api/v1/device-parsers');
    logSourceForm.reset();
    logSourceForm.elements.parser.replaceChildren(new Option('请选择采集类型', ''),
      ...parsers.map(row => new Option(row.label, row.parser)), new Option('华为 SSL VPN', 'huawei_vpn'));
    logSourceForm.dataset.draftId=draft?.id||'';
    $('#logSourceTitle').textContent=draft?'继续配置采集源':'新增采集源';
    for(const [key,value] of Object.entries(draft||{})){
      const input=logSourceForm.elements.namedItem(key);
      if(input)input.value=value;
    }
    updateNewVpnFields();
    $('#logSourceError').textContent = '目录未建好时可暂存。启用前会重新核对目录和文件规则。';
    $('#logSourceRoots').textContent = '允许目录：' + (logRegistrationRoots.join('、') || '请先配置服务器日志根目录');
    $('#logSourceDialog').showModal();
  } catch (error) { logInputsStatus.textContent = error.message; }
}

logSourceForm.addEventListener('submit', async event => {
  event.preventDefault();
  const draft=event.submitter?.value!=='activate';
  const buttons=logSourceForm.querySelectorAll('button[type=submit]');
  buttons.forEach(b=>b.disabled=true);
  try {
    const body=Object.fromEntries(new FormData(logSourceForm));
    if(logSourceForm.dataset.draftId)body.draft_id=logSourceForm.dataset.draftId;
    await api('/api/v1/log-inputs/'+(draft?'drafts':'devices'), {method:'POST',body:JSON.stringify(body)});
    $('#logSourceDialog').close();
    if(state.view==='discovery'){
      show(draft?'已暂存，可在采集设置中继续配置':'采集源已新增，等待下一轮采集');
      await loadDiscovery();
      return;
    }
    await loadLogInputs();
    logInputsStatus.textContent = draft?'已暂存，目录就绪后点击“继续配置”。':'采集源已新增，采集器将在下一轮读取。';
  } catch (error) { $('#logSourceError').textContent = error.message; }
  finally { buttons.forEach(b=>b.disabled=false); }
});

$('#exportLogSources').addEventListener('click', async () => {
  try {
    const configuration = await api('/api/v1/log-inputs/configuration');
    const url = URL.createObjectURL(new Blob([JSON.stringify(configuration, null, 2)], {type:'application/json'}));
    const link = Object.assign(document.createElement('a'), {href:url,download:'monitor3-log-inputs.json'});
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    logInputsStatus.textContent = '采集配置已导出。文件仅包含采集设置。';
  } catch (error) { logInputsStatus.textContent = error.message; }
});

const logImportForm = $('#logImportForm');
$('#importLogSources').addEventListener('click', () => {
  logImportForm.reset();
  $('#logImportError').textContent = '';
  $('#logImportDialog').showModal();
});
logImportForm.addEventListener('submit', async event => {
  event.preventDefault();
  event.submitter.disabled = true;
  try {
    const {configuration, old_root, new_root} = Object.fromEntries(new FormData(logImportForm));
    if (configuration.size > 1024 * 1024) throw new Error('配置文件不能超过 1 MB');
    let parsed;
    try { parsed = JSON.parse(await configuration.text()); }
    catch { throw new Error('请选择有效的 JSON 采集配置文件'); }
    const result = await api('/api/v1/log-inputs/configuration', {method:'POST',
      body:JSON.stringify({configuration:parsed,old_root,new_root})});
    $('#logImportDialog').close();
    await loadLogInputs();
    logInputsStatus.textContent = `采集配置已导入，共处理 ${result.devices} 个来源。`;
  } catch (error) { $('#logImportError').textContent = error.message; }
  finally { event.submitter.disabled = false; }
});
const wsHeader=()=>({'X-Workspace-ID':localStorage.getItem('monitor3_workspace')||'default'});
const assetFilters=[{name:'q',label:'关键字',placeholder:'名称 / IP / MAC / 宿主机'},{name:'ip',label:'IP'},{name:'site',label:'机房'},{name:'asset_type',label:'类型',type:'select',options:[['virtual','虚拟机'],['physical','物理机'],['network','网络设备'],['site','机房出口']]},{name:'status',label:'状态',type:'select',options:[['online','在线'],['offline','离线'],['degraded','异常'],['unknown','未知']]},{name:'source',label:'来源'}];
$('#filterVmwareAssets').addEventListener('click', () => {
  ensureListControls('assets', '#assetRows', assetFilters);
  const form = document.querySelector('[data-list-controls="assets"]');
  form.reset();
  form.elements.asset_type.value = 'virtual';
  form.requestSubmit();
});

const preventionFilters=[{name:'q',label:'关键字',placeholder:'漏洞 / 基线 / 资产 IP'},{name:'ip',label:'资产 IP'},{name:'severity',label:'等级',type:'select',options:[['critical','critical'],['high','high'],['medium','medium'],['low','low']]},{name:'status',label:'状态'},{name:'date_from',label:'开始日期',type:'date'},{name:'date_to',label:'结束日期',type:'date'}];
const investigationStatus = {open:'待处置', investigating:'研判中', closed:'已关闭', suppressed:'已抑制'};
const socAlertFilters=[{name:'q',label:'关键字',placeholder:'告警 / IP / 数据源'},{name:'src_ip',label:'源 IP'},{name:'dst_ip',label:'目的 IP'},{name:'source',label:'数据源'},{name:'severity',label:'等级',type:'select',options:[['critical','critical'],['high','high'],['medium','medium'],['low','low']]},
  {name:'status',label:'状态',type:'select',emptyLabel:'未关闭',options:[['all','全部'],...Object.entries(investigationStatus)]},
  {name:'date_from',label:'开始日期',type:'date'},{name:'date_to',label:'结束日期',type:'date'}];
async function loadWorkspace(){ensureListControls('workspaces','#workspaceRows',[{name:'q',label:'名称'},{name:'mode',label:'模式'},{name:'status',label:'状态'}]);const id=wsHeader()['X-Workspace-ID'];
 const [list,summary]=await Promise.allSettled([
   listApi('workspaces','/api/v1/workspaces'),
   api('/api/v1/workspaces/'+encodeURIComponent(id)+'/summary')
 ]);
 const rows=list.value||[],sum=summary.value||{};
 const active=rows.find(x=>x.id===id);
 $('#workspaceInfo').textContent='当前工作空间 · '+(active?.name||id)+' · '+id+
   (summary.status==='rejected'?' · 汇总读取失败，请检查工作空间和访问权限':' · 下方统计仅包含当前工作空间');
 const labels={assets:'资产',assets_online:'在线资产',open_alerts:'待处置告警',critical_alerts:'严重告警',open_vulnerabilities:'未修复漏洞',failed_baselines:'基线不合规',enabled_models:'启用模型',reports:'运营报告'};$('#workspaceSummary').innerHTML=Object.entries(labels).map(([k,v])=>`<div class="soc-card"><span>${v}</span><strong>${esc(sum[k]??'—')}</strong></div>`).join('');$('#workspaceRows').innerHTML=rows.map(x=>`<tr><td>${esc(x.name)}</td><td>${esc(({single:'单项目',central:'集中运营'})[x.mode]||x.mode)}</td><td>${esc(x.region||'--')}</td><td>${badge(x.status)}</td><td>${esc(x.description||'—')}</td></tr>`).join('')||socEmpty(5,list.status==='rejected'?'读取工作空间失败，请检查访问权限':'没有匹配的工作空间，请重置筛选')}
let assetCache=[];
$('#newAsset').insertAdjacentHTML('afterend',
  '<button id="openReminderDefaults" class="secondary">统一离线提醒</button>');
document.querySelector('main').insertAdjacentHTML('beforeend', `
<dialog id="reminderDefaultsDialog" class="soc-dialog">
  <form id="reminderDefaultsForm">
    <div class="dialog-head">
      <h2>统一离线提醒</h2>
      <button type="button" data-close-defaults aria-label="关闭">×</button>
    </div>
    <p class="soc-note">应用于当前工作空间内已启用存活监控的资产。设备已设独立规则时，优先使用独立规则。</p>
    <fieldset id="reminderDefaultsFields" class="soc-form-grid" disabled>
      <label class="wide">提醒方式<select name="mode">
        <option value="duration">连续离线满指定时长</option>
        <option value="daily">每天固定时间汇总</option>
      </select></label>
      <label id="defaultDurationField" class="wide">持续离线（小时）<input name="delay_hours" type="number" min="1" max="720" step="1" value="6" required></label>
      <label id="defaultTimeField" class="wide hidden">每天检查时间（北京时间）<input name="daily_time" type="time" value="09:00" required></label>
      <p id="reminderDefaultsHint" class="wide soc-muted"></p>
      <button type="submit">保存并启用</button>
      <button type="button" id="disableReminderDefaults" class="secondary" disabled>停用统一规则</button>
    </fieldset>
    <p id="reminderDefaultsStatus" role="status" class="soc-muted"></p>
  </form>
</dialog>`);
const defaultsDialog = $('#reminderDefaultsDialog');
const defaultsForm = $('#reminderDefaultsForm');
const defaultsFields = $('#reminderDefaultsFields');
const defaultsStatus = $('#reminderDefaultsStatus');
const disableDefaults = $('#disableReminderDefaults');
const defaultsPath = '/api/v1/assets/offline-reminder-defaults';
let defaultsHeaders;
function showDefaultsMode() {
  const daily = defaultsForm.elements.mode.value === 'daily';
  $('#defaultDurationField').classList.toggle('hidden', daily);
  $('#defaultTimeField').classList.toggle('hidden', !daily);
  defaultsForm.elements.delay_hours.disabled = daily;
  defaultsForm.elements.daily_time.disabled = !daily;
  $('#reminderDefaultsHint').textContent = daily
    ? '到点后的探测确认仍离线时，每天汇总一条通知。'
    : '从确认离线起计时，满设定时长后仍离线的设备各提醒一次。';
}
function renderDefaults(rule) {
  defaultsForm.elements.mode.value = rule?.mode || 'duration';
  defaultsForm.elements.delay_hours.value = rule?.delay_hours ?? 6;
  defaultsForm.elements.daily_time.value = rule?.daily_time || '09:00';
  showDefaultsMode();
  disableDefaults.disabled = !rule;
}
$('#openReminderDefaults').addEventListener('click', async () => {
  if (!requireToken()) return;
  defaultsHeaders = wsHeader();
  defaultsFields.disabled = true;
  defaultsStatus.textContent = '正在读取规则…';
  defaultsDialog.showModal();
  try {
    const rule = await api(defaultsPath, {headers:defaultsHeaders});
    renderDefaults(rule);
    defaultsStatus.textContent = rule ? '统一规则已启用 · 保存于 ' + fmt(rule.updated_at) : '统一规则未启用';
    defaultsFields.disabled = false;
  } catch (error) { defaultsStatus.textContent = error.message; }
});
defaultsForm.elements.mode.addEventListener('change', showDefaultsMode);
defaultsDialog.querySelector('[data-close-defaults]').addEventListener('click', () => defaultsDialog.close());
defaultsForm.addEventListener('submit', async event => {
  event.preventDefault();
  const {mode, delay_hours, daily_time} = defaultsForm.elements;
  const body = mode.value === 'daily'
    ? {mode:'daily', daily_time:daily_time.value}
    : {mode:'duration', delay_hours:delay_hours.valueAsNumber};
  defaultsFields.disabled = true;
  try {
    const rule = await api(defaultsPath, {method:'PUT', headers:defaultsHeaders, body:JSON.stringify(body)});
    renderDefaults(rule);
    defaultsStatus.textContent = rule.mode === 'daily'
      ? '已保存 · 每天 ' + rule.daily_time + '（北京时间）'
      : '已保存 · 连续离线 ' + rule.delay_hours + ' 小时再次提醒';
  } catch (error) { defaultsStatus.textContent = error.message; }
  finally { defaultsFields.disabled = false; }
});
disableDefaults.addEventListener('click', async () => {
  defaultsFields.disabled = true;
  try {
    await api(defaultsPath, {method:'DELETE', headers:defaultsHeaders});
    renderDefaults(null);
    defaultsStatus.textContent = '已停用统一规则。';
  } catch (error) { defaultsStatus.textContent = error.message; }
  finally { defaultsFields.disabled = false; }
});

document.querySelector('main').insertAdjacentHTML('beforeend', `
<dialog id="assetReminderDialog" class="soc-dialog">
  <form id="assetReminderForm">
    <div class="dialog-head"><h2>持续离线提醒</h2><button type="button" data-close-reminder aria-label="关闭">×</button></div>
    <p id="assetReminderTarget" class="soc-note"></p>
    <div class="soc-form-grid">
      <label>离线多少小时后再次提醒<input name="delay_hours" type="number" min="1" max="720" step="1" value="6" required></label>
      <label>备忘（可选）<input name="note" maxlength="300"></label>
    </div>
    <p class="soc-muted">从确认离线开始计时。达到设定时长后，下一轮检测仍离线才提醒一次。恢复后，下次离线重新计时。</p>
    <button id="saveReminderRule" type="submit" disabled>保存规则</button>
    <button id="disableReminderRule" type="button" class="secondary" disabled>停用规则</button>
    <p id="assetReminderRuleState" class="soc-muted"></p>
    <p id="assetReminderStatus" role="status" class="soc-muted"></p>
    <ul id="assetReminderList"></ul>
  </form>
</dialog>`);

document.querySelector('main').insertAdjacentHTML('beforeend', `
<dialog id="vmwareRecoveryDialog" class="soc-dialog">
  <form id="vmwareRecoveryForm">
    <div class="dialog-head"><h2>VMware 自动恢复</h2><button type="button" data-close-dialog="vmwareRecoveryDialog" aria-label="关闭">×</button></div>
    <p id="vmwareRecoveryAsset" class="soc-note"></p>
    <p>达到提醒条件且仍离线时，已关机的虚拟机尝试启动，运行中的虚拟机先尝试软重启。每次离线只触发一轮自动恢复。</p>
    <p id="vmwareRecoveryTrigger" class="soc-note"></p>
    <div class="winrm-setup" id="vmwareFallbackPanel" hidden>
      <strong id="vmwareFallbackState"></strong>
      <p>软重启失败或超时后，等待至少 3 分钟。15 分钟内连续两轮探测失败，复测仍离线，且宿主机确认原虚拟机仍在运行、上次命令已结束，才强制重置一次。任一探测成功即取消。强制重置可能丢失未保存的数据。</p>
      <button type="button" id="vmwareFallbackToggle" class="secondary" disabled></button>
    </div>
    <p id="vmwareRecoveryResult" class="soc-muted"></p>
    <p id="vmwareRecoveryStatus" role="status" class="soc-muted"></p>
    <div class="dialog-actions"><button type="button" class="secondary" id="openVmwareConfig">配置宿主机</button><button type="button" class="secondary" id="manualVmwareRestart" disabled>手动重启</button><button type="button" class="danger" id="hardVmwareReset" disabled>强制重置</button><button type="button" class="secondary" data-close-dialog="vmwareRecoveryDialog">关闭</button><button type="submit" disabled>启用自动恢复</button></div>
  </form>
</dialog>
<dialog id="vmwareConfigDialog" class="soc-dialog">
  <form id="vmwareConfigForm">
    <div class="dialog-head"><h2>配置 Windows 宿主机</h2><button type="button" data-close-dialog="vmwareConfigDialog" aria-label="关闭">×</button></div>
    <p id="vmwareConfigHost" class="soc-note"></p>
    <details id="winrmSetup" class="winrm-setup">
      <summary>WinRM HTTPS 配置命令</summary>
      <p>在 Windows 宿主机上用管理员 PowerShell 执行。完成后，将输出的完整 PEM 粘贴到下方证书框。</p>
      <label>云枢安全运营平台 服务器的来源 IP<input id="winrmMonitorAddress" inputmode="decimal" placeholder="填写 云枢安全运营平台 服务器内网 IP" autocomplete="off"></label>
      <label class="winrm-compatibility-option"><input type="checkbox" id="winrmBuiltinAdminCompatibility" aria-describedby="winrmBuiltinAdminHelp">内置管理员 WinRM 授权兼容（可选）</label>
      <p id="winrmBuiltinAdminHelp">仅当 WinRM 事件 192 报错误 5、且本机安全策略允许时勾选。先填写下方 Windows 账号。生成的命令会验证该账号是宿主机内置管理员（RID 500），并将其切换到完整令牌模式。</p>
      <textarea id="winrmSetupCommand" rows="7" readonly aria-label="WinRM HTTPS PowerShell 命令"></textarea>
      <button id="copyWinrmSetup" type="button" class="secondary" disabled>复制 PowerShell 命令</button>
      <span id="winrmSetupStatus" class="soc-muted" role="status"></span>
    </details>
    <div class="soc-form-grid">
      <label>Windows 账号<input name="username" maxlength="200" autocomplete="off" required></label>
      <label>Windows 密码<input name="password" type="password" maxlength="1024" autocomplete="new-password"></label>
      <label class="wide">虚拟机 VMX 路径<input name="vmx" maxlength="1024" placeholder="例如 D:&#92;VMs&#92;example.vmx" required></label>
      <label class="wide">WinRM 信任证书（PEM）<textarea name="ca_pem" rows="4" maxlength="16384" placeholder="-----BEGIN CERTIFICATE-----"></textarea></label>
    </div>
    <p class="soc-muted">使用资产中填写的归属物理机 IP，通过 WinRM HTTPS 连接。证书须与该 IP 匹配。Windows 端使用 VMware Workstation 的默认安装路径。</p>
    <p id="vmwareConfigStatus" class="soc-muted" role="status"></p>
    <div class="dialog-actions"><button type="button" class="secondary" data-close-dialog="vmwareConfigDialog">关闭</button><button type="button" class="secondary" id="discardVmwareConfigDraft" disabled>清除暂存</button><button type="button" class="secondary" id="saveVmwareConfigDraft" disabled>暂存</button><button type="button" class="secondary" id="testVmwareConfig" disabled>测试已保存配置</button><button type="submit" disabled>保存宿主机配置</button></div>
  </form>
</dialog>`);

const vmwareRecoveryDialog = $('#vmwareRecoveryDialog');
const vmwareRecoveryForm = $('#vmwareRecoveryForm');
const vmwareRecoverySave = vmwareRecoveryForm.querySelector('[type=submit]');
const vmwareConfigDialog = $('#vmwareConfigDialog');
const vmwareConfigForm = $('#vmwareConfigForm');
const vmwareConfigSave = vmwareConfigForm.querySelector('[type=submit]');
const openVmwareConfig = $('#openVmwareConfig');
const saveVmwareConfigDraft = $('#saveVmwareConfigDraft');
const discardVmwareConfigDraft = $('#discardVmwareConfigDraft');
let vmwareDraftExists = false;
let vmwareConfigCanSave = false;
let vmwareConfigCanTest = false;
let vmwareConfigCanDraft = false;
let localDraftKey = '';
function readLocalDraft(key) {
  try {
    const value = JSON.parse(sessionStorage.getItem(key));
    if (value && typeof value.username === 'string' && typeof value.vmx === 'string'
        && typeof value.monitor_ip === 'string') return value;
  } catch {}
  return null;
}
function saveLocalDraft(key, fields, monitorIp) {
  sessionStorage.setItem(key, JSON.stringify({
    username:fields.username.value, vmx:fields.vmx.value, monitor_ip:monitorIp
  }));
}
function updateVmwareConfigActions(busy = false) {
  vmwareConfigSave.disabled = busy || !vmwareConfigCanSave;
  saveVmwareConfigDraft.disabled = busy || !vmwareConfigCanDraft;
  discardVmwareConfigDraft.disabled = busy || !vmwareDraftExists;
  $('#testVmwareConfig').disabled = busy || !vmwareConfigCanTest;
}
function vmwareConfigPayload() {
  return {...Object.fromEntries(new FormData(vmwareConfigForm)), use_draft:vmwareDraftExists,
    monitor_ip:winrmSourceAddress.value.trim(), admin_compatibility:winrmBuiltinAdminCompatibility.checked};
}
const winrmSourceAddress = $('#winrmMonitorAddress');
const winrmBuiltinAdminCompatibility = $('#winrmBuiltinAdminCompatibility');
const winrmWindowsAccount = vmwareConfigForm.elements.username;
const winrmSetupCommand = $('#winrmSetupCommand');
const copyWinrmSetup = $('#copyWinrmSetup');
const winrmSetupStatus = $('#winrmSetupStatus');
let winrmHostAddress = '';
function isWinrmIpv4(value) {
  return /^(?:0|[1-9][0-9]{0,2})(?:\.(?:0|[1-9][0-9]{0,2})){3}$/.test(value)
    && value.split('.').every(part => Number(part) <= 255)
    && !value.startsWith('127.') && value !== '0.0.0.0';
}
function updateWinrmSetupCommand() {
  const monitorIp = winrmSourceAddress.value.trim();
  const account = winrmWindowsAccount.value.trim();
  const compatible = winrmBuiltinAdminCompatibility.checked;
  const addressesValid = isWinrmIpv4(winrmHostAddress) && isWinrmIpv4(monitorIp) && monitorIp !== winrmHostAddress;
  const valid = addressesValid && (!compatible || Boolean(account));
  copyWinrmSetup.disabled = !valid;
  winrmSetupStatus.textContent = !addressesValid ? '请确认宿主机 IP 和 云枢安全运营平台 来源 IP 均已填写。' :
    (!valid ? '请先填写要核对的 Windows 账号。' : '');
  const encodedAccount = compatible ? btoa(String.fromCharCode(...new TextEncoder().encode(account))) : '';
  const compatibilityCommand = compatible ? String.raw`
# 可选：仅在确认内置管理员的 WinRM 授权被拒时执行。
$winrmAccount = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${encodedAccount}'))
if (-not (Get-NetIPAddress -AddressFamily IPv4 -IPAddress $hostIp -ErrorAction SilentlyContinue)) {
    throw '当前 Windows 主机没有指定的宿主机 IP。'
}
$builtInAdmin = Get-CimInstance -ClassName Win32_UserAccount -Filter 'LocalAccount=True' |
    Where-Object { $_.SID -match '^S-1-5-21-(\d+-){3}500$' } | Select-Object -First 1
if (-not $builtInAdmin -or $winrmAccount -notin @($builtInAdmin.Name, ".\$($builtInAdmin.Name)", "$computerName\$($builtInAdmin.Name)")) {
    throw '填写的 Windows 账号与本机内置管理员（RID 500）不匹配。'
}
$policyPath = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
$adminPolicy = Get-ItemProperty -LiteralPath $policyPath
if ($adminPolicy.FilterAdministratorToken -eq 1) {
    Set-ItemProperty -LiteralPath $policyPath -Name FilterAdministratorToken -Value 0
}
Get-ItemProperty -LiteralPath $policyPath | Select-Object EnableLUA, FilterAdministratorToken
# 如需恢复原先启用的管理员批准模式，将 FilterAdministratorToken 改回 1。
` : '';
  winrmSetupCommand.value = valid ? String.raw`$ErrorActionPreference = 'Stop'
$hostIp = '${winrmHostAddress}'
$monitorIp = '${monitorIp}'
$computerName = $env:COMPUTERNAME
${compatibilityCommand}
$listeners = Get-WSManInstance -ResourceURI 'winrm/config/Listener' -Enumerate
$listener = $listeners | Where-Object { $_.Transport -eq 'HTTPS' -and $_.Address -in @("*", "IP:$hostIp") } | Select-Object -First 1

if ($listener) {
    $cert = Get-Item -LiteralPath "Cert:\LocalMachine\My\$($listener.CertificateThumbprint)"
} else {
    $params = @{
        Type = 'SSLServerAuthentication'
        Subject = "CN=$computerName"
        TextExtension = @("2.5.29.17={text}DNS=$computerName&IPAddress=$hostIp")
        CertStoreLocation = 'Cert:\LocalMachine\My'
        KeyExportPolicy = 'NonExportable'
    }
    $cert = New-SelfSignedCertificate @params
    New-WSManInstance -ResourceURI 'winrm/config/Listener' -SelectorSet @{Address='*'; Transport='HTTPS'} -ValueSet @{Hostname=$computerName; CertificateThumbprint=$cert.Thumbprint} | Out-Null
}

$ruleName = "Monitor3-WinRM-HTTPS-$hostIp-$monitorIp"
if (-not (Get-NetFirewallRule -Name $ruleName -ErrorAction SilentlyContinue)) {
    New-NetFirewallRule -Name $ruleName -DisplayName "WinRM HTTPS from 云枢安全运营平台 ($monitorIp)" -Direction Inbound -Action Allow -Protocol TCP -LocalAddress $hostIp -LocalPort 5986 -RemoteAddress $monitorIp | Out-Null
}

winrm enumerate winrm/config/listener
'-----BEGIN CERTIFICATE-----'
[Convert]::ToBase64String($cert.RawData, 'InsertLineBreaks')
'-----END CERTIFICATE-----'
` : '';
}
winrmSourceAddress.addEventListener('input', updateWinrmSetupCommand);
winrmBuiltinAdminCompatibility.addEventListener('change', updateWinrmSetupCommand);
winrmWindowsAccount.addEventListener('input', updateWinrmSetupCommand);
copyWinrmSetup.addEventListener('click', async () => {
  try {
    await navigator.clipboard.writeText(winrmSetupCommand.value);
    winrmSetupStatus.textContent = '已复制 PowerShell 命令。';
  } catch (_) {
    winrmSetupCommand.focus();
    winrmSetupCommand.select();
    winrmSetupStatus.textContent = '命令已选中，按 Ctrl+C 复制。';
  }
});
let vmwareRecoveryAsset;
let vmwareRecoverySettings;
const vmwareRestartButtons = [$('#manualVmwareRestart'), $('#hardVmwareReset')];
let vmwareRestartRequest;
function updateVmwareRecoveryControls() {
  const settings = vmwareRecoverySettings;
  $('#vmwareFallbackPanel').hidden = !settings?.enabled;
  $('#vmwareFallbackState').textContent = settings?.hard_fallback ? '自动强制重置已开启' : '自动强制重置已关闭';
  $('#vmwareFallbackToggle').textContent = settings?.hard_fallback ? '关闭自动强制重置' : '开启自动强制重置';
  $('#vmwareFallbackToggle').disabled = !settings?.bound || !settings?.ready;
  vmwareRecoverySave.textContent = settings?.enabled ? '停用自动恢复' : '启用自动恢复';
  vmwareRecoverySave.disabled = !settings || !(settings.ready || settings.enabled);
  const restartDisabled = vmwareRestartRequest === vmwareRecoveryAsset ||
    !settings?.ready || ['pending','running','retry'].includes(settings.last_run?.status);
  vmwareRestartButtons.forEach(button => { button.disabled = restartDisabled; });
}
async function openVmwareRecovery(asset) {
  vmwareRecoveryAsset = asset;
  vmwareRecoveryForm.reset();
  vmwareRecoverySettings = null;
  updateVmwareRecoveryControls();
  $('#vmwareRecoveryAsset').textContent = asset.label;
  $('#vmwareRecoveryStatus').textContent = '正在读取设置…';
  $('#vmwareRecoveryResult').textContent = '';
  $('#vmwareRecoveryTrigger').textContent = '正在读取触发条件…';
  vmwareRecoveryDialog.showModal();
  try {
    const settings = await api(asset.path, {headers:asset.headers});
    if (vmwareRecoveryAsset !== asset || !vmwareRecoveryDialog.open) return;
    vmwareRecoverySettings = settings;
    updateVmwareRecoveryControls();
    const trigger = settings.trigger;
    const ruleName = trigger?.scope === 'asset' ? '设备单独规则' : '工作空间统一规则';
    $('#vmwareRecoveryTrigger').textContent = trigger
      ? (trigger.mode === 'daily' ? `${ruleName} · 每天 ${trigger.daily_time}（北京时间）仍离线时触发`
        : `${ruleName} · 确认离线满 ${trigger.delay_hours} 小时且再次探测仍离线时触发`)
      : '尚未设置持续离线提醒，自动恢复暂时不会触发。请在资产行的「下线提醒」设置时长，或使用「统一离线提醒」。';
    $('#vmwareRecoveryStatus').textContent = settings.ready
      ? (settings.enabled && !settings.bound ? '宿主机绑定已失效，请停用后重新启用。'
        : settings.enabled ? '自动恢复已启用。' : '宿主机配置已保存，可以启用自动恢复。')
      : '请先点击「配置宿主机」填写 WinRM 账号、证书和虚拟机路径。';
    const run = settings.last_run;
    const labels = {pending:'等待执行', running:'正在执行', dead:'执行失败或结果待确认',
                    RESET_OK:'已接受软重启命令', HARD_RESET_OK:'已接受强制重置命令', START_OK:'已接受启动命令', SKIPPED:'条件已变化，已跳过'};
    $('#vmwareRecoveryResult').textContent = run
      ? '最近一次 · ' + fmt(run.updated_at) + ' · ' + (labels[run.last_error] || run.last_error || labels[run.status] || run.status)
      : '暂无执行记录';
  } catch (error) {
    if (vmwareRecoveryAsset === asset) {
      $('#vmwareRecoveryTrigger').textContent = '';
      $('#vmwareRecoveryStatus').textContent = error.message;
    }
  }
}
$('#assetRows').addEventListener('click', event => {
  const button = event.target.closest('[data-vmware-recovery]');
  if (!button || !requireToken()) return;
  const row = assetCache.find(item => item.id === button.dataset.vmwareRecovery);
  if (row) openVmwareRecovery({path:'/api/v1/assets/' + encodeURIComponent(row.id) + '/vmware-recovery',
    headers:wsHeader(), label:row.name + ' · ' + row.ip});
});
$('#vmwareFallbackToggle').addEventListener('click', async event => {
  const asset = vmwareRecoveryAsset;
  const settings = vmwareRecoverySettings;
  if (!settings?.enabled || !settings.bound || event.currentTarget.disabled) return;
  const next = !settings.hard_fallback;
  if (next && !confirm(`允许在软重启失败或超时、复核仍离线后强制重置 ${asset.label} 一次？未落盘数据可能丢失。`)) return;
  event.currentTarget.disabled = true;
  vmwareRecoverySave.disabled = true;
  try {
    const result = await api(asset.path, {method:'PUT', headers:asset.headers,
      body:JSON.stringify({enabled:true, hard_fallback:next})});
    if (vmwareRecoverySettings !== settings) return;
    settings.hard_fallback = result.hard_fallback;
    $('#vmwareRecoveryStatus').textContent = next ? '已允许自动强制重置。' : '已关闭自动强制重置，保留自动启动和软重启。';
  } catch (error) {
    if (vmwareRecoverySettings === settings) $('#vmwareRecoveryStatus').textContent = error.message;
  } finally {
    if (vmwareRecoverySettings === settings) updateVmwareRecoveryControls();
  }
});
vmwareRecoveryForm.addEventListener('submit', async event => {
  event.preventDefault();
  if (vmwareRecoverySave.disabled) return;
  const asset = vmwareRecoveryAsset;
  const enabled = !vmwareRecoverySettings.enabled;
  vmwareRecoverySave.disabled = true;
  $('#vmwareFallbackToggle').disabled = true;
  try {
    const result = await api(asset.path, {method:'PUT', headers:asset.headers,
      body:JSON.stringify({enabled})});
    if (vmwareRecoveryAsset === asset && vmwareRecoveryDialog.open) {
      vmwareRecoveryDialog.close();
      show(result.enabled ? 'VMware 自动恢复已启用' : 'VMware 自动恢复已停用');
    }
    if (state.view === 'assets') await loadAssets();
  } catch (error) {
    if (vmwareRecoveryAsset === asset) $('#vmwareRecoveryStatus').textContent = error.message;
  } finally {
    if (vmwareRecoveryAsset === asset) updateVmwareRecoveryControls();
  }
});

async function submitVmwareRestart(event) {
  const button = event.currentTarget;
  const asset = vmwareRecoveryAsset;
  if (button.disabled || !asset) return;
  const hardReset = button.id === 'hardVmwareReset';
  const message = hardReset
    ? `提交 ${asset.label} 的强制重置任务。确认仍离线后，运行中的虚拟机会被立即重置，未保存的数据可能丢失。请输入操作原因。`
    : `提交 ${asset.label} 的手动恢复任务。确认仍离线后，将尝试软重启或启动。请输入操作原因。`;
  const reason = prompt(message)?.trim();
  if (!reason) return;
  vmwareRestartRequest = asset;
  updateVmwareRecoveryControls();
  try {
    await api(asset.path + '/restart', {method:'POST', headers:asset.headers, body:JSON.stringify({reason, hard_reset:hardReset})});
    if (vmwareRecoveryAsset !== asset) return;
    vmwareRecoverySettings.last_run = {status:'pending'};
    $('#vmwareRecoveryResult').textContent = '手动恢复任务已入队。重新打开此窗口可查看执行结果。';
    $('#vmwareRecoveryStatus').textContent = '任务执行前会再次核对离线状态。';
  } catch (error) {
    if (vmwareRecoveryAsset === asset) $('#vmwareRecoveryStatus').textContent = error.message;
  } finally {
    if (vmwareRestartRequest === asset) vmwareRestartRequest = null;
    if (vmwareRecoveryAsset === asset) updateVmwareRecoveryControls();
  }
}
vmwareRestartButtons.forEach(button => button.addEventListener('click', submitVmwareRestart));

openVmwareConfig.addEventListener('click', async () => {
  const asset = vmwareRecoveryAsset;
  vmwareConfigForm.reset();
  localDraftKey = '';
  saveVmwareConfigDraft.textContent = '暂存';
  vmwareConfigForm.elements.password.disabled = true;
  vmwareConfigForm.elements.ca_pem.disabled = true;
  vmwareDraftExists = vmwareConfigCanSave = vmwareConfigCanTest = vmwareConfigCanDraft = false;
  updateVmwareConfigActions();
  $('#winrmSetup').open = false;
  winrmHostAddress = '';
  winrmSourceAddress.value = isWinrmIpv4(location.hostname) ? location.hostname : '';
  updateWinrmSetupCommand();
  $('#vmwareConfigHost').textContent = asset.label;
  $('#vmwareConfigStatus').textContent = '正在读取宿主机配置…';
  vmwareRecoveryDialog.close();
  vmwareConfigDialog.showModal();
  try {
    const config = await api(asset.path + '/config', {headers:asset.headers});
    if (vmwareRecoveryAsset !== asset || !vmwareConfigDialog.open) return;
    winrmHostAddress = config.host_ip;
    const fields = vmwareConfigForm.elements;
    if (!config.secure_configuration) {
      const workspace = new Headers(asset.headers).get('X-Workspace-ID') || 'default';
      localDraftKey = JSON.stringify(['vmware-form-v1',workspace,asset.path,config.host_ip]);
    }
    fields.password.disabled = fields.ca_pem.disabled = Boolean(localDraftKey);
    const draft = localDraftKey ? readLocalDraft(localDraftKey) : config.draft;
    vmwareDraftExists = Boolean(draft);
    fields.username.value = draft ? draft.username : config.username;
    fields.vmx.value = draft ? draft.vmx : config.vmx;
    const hasPassword = draft ? draft.has_password : config.has_password;
    fields.password.required = !hasPassword;
    fields.password.placeholder = hasPassword ? '留空保留已存密码' : '请输入宿主机密码';
    if (draft) {
      fields.ca_pem.value = draft.ca_pem || '';
      winrmSourceAddress.value = draft.monitor_ip;
      winrmBuiltinAdminCompatibility.checked = !localDraftKey && Boolean(draft.admin_compatibility);
    }
    fields.ca_pem.required = draft ? !draft.ca_pem : !config.has_certificate;
    updateWinrmSetupCommand();
    $('#vmwareConfigHost').textContent = config.host_ip ? '宿主机 ' + config.host_ip + ' · WinRM 5986' : '未设置宿主机 IP';
    const message = !config.monitored || !config.host_ip ? '请先在资产编辑中填写归属物理机 IP，并启用持续存活监控。'
      : !config.secure_configuration ? '请通过 HTTPS 或本机 SSH 隧道重新打开 云枢安全运营平台，再保存宿主机凭据。' : '';
    $('#vmwareConfigStatus').textContent = message || (draft ? '已恢复暂存配置，请继续填写后正式保存。' : '');
    vmwareConfigCanSave = !message;
    vmwareConfigCanTest = !message && config.has_password && config.has_certificate;
    vmwareConfigCanDraft = true;
    if (localDraftKey) {
      saveVmwareConfigDraft.textContent = '暂存到本页';
      fields.password.placeholder = '请通过 HTTPS 输入密码';
      fields.ca_pem.placeholder = '请通过 HTTPS 填写证书';
      $('#vmwareConfigStatus').textContent = (draft ? '已恢复本页暂存。' : '') +
        '当前连接仅可在本标签页暂存账号、VMX 路径和来源 IP。刷新可恢复，关闭标签页后失效。密码和证书请在 HTTPS 页面填写，本页草稿不会跨地址同步。';
    } else {
      fields.ca_pem.placeholder = '-----BEGIN CERTIFICATE-----';
    }
    updateVmwareConfigActions();
  } catch (error) {
    if (vmwareRecoveryAsset === asset) $('#vmwareConfigStatus').textContent = error.message;
  }
});
vmwareConfigForm.addEventListener('submit', async event => {
  event.preventDefault();
  if (vmwareConfigSave.disabled) return;
  const asset = vmwareRecoveryAsset;
  updateVmwareConfigActions(true);
  try {
    await api(asset.path + '/config', {method:'PUT', headers:asset.headers,
      body:JSON.stringify(vmwareConfigPayload())});
    if (vmwareRecoveryAsset !== asset || !vmwareConfigDialog.open) return;
    vmwareConfigForm.elements.password.value = '';
    vmwareConfigForm.elements.ca_pem.value = '';
    vmwareConfigForm.elements.password.required = false;
    vmwareConfigForm.elements.ca_pem.required = false;
    vmwareDraftExists = false;
    vmwareConfigCanTest = true;
    $('#vmwareConfigStatus').textContent = '配置已保存。可测试 WinRM、VMX 文件和 vmrun list。';
  } catch (error) {
    if (vmwareRecoveryAsset === asset) $('#vmwareConfigStatus').textContent = error.message;
  } finally {
    if (vmwareRecoveryAsset === asset) updateVmwareConfigActions();
  }
});
saveVmwareConfigDraft.addEventListener('click', async () => {
  const asset = vmwareRecoveryAsset;
  if (!asset || saveVmwareConfigDraft.disabled) return;
  updateVmwareConfigActions(true);
  try {
    if (localDraftKey) {
      try {
        saveLocalDraft(localDraftKey, vmwareConfigForm.elements, winrmSourceAddress.value.trim());
        vmwareDraftExists = true;
        $('#vmwareConfigStatus').textContent = '已暂存账号、VMX 路径和来源 IP。仅本标签页有效，关闭后失效。密码和证书未保存。';
      } catch {
        $('#vmwareConfigStatus').textContent = '浏览器无法暂存，请允许网站存储或使用 HTTPS 页面。';
      }
      return;
    }
    await api(asset.path + '/config/draft', {method:'PUT', headers:asset.headers,
      body:JSON.stringify(vmwareConfigPayload())});
    if (vmwareRecoveryAsset !== asset || !vmwareConfigDialog.open) return;
    vmwareDraftExists = true;
    const password = vmwareConfigForm.elements.password;
    if (password.value) {
      password.value = '';
      password.required = false;
      password.placeholder = '已加密暂存，留空保留密码';
    }
    $('#vmwareConfigStatus').textContent = '暂存成功，下次打开可继续填写。正式保存后才应用配置。';
  } catch (error) {
    if (vmwareRecoveryAsset === asset) $('#vmwareConfigStatus').textContent = error.message;
  } finally {
    if (vmwareRecoveryAsset === asset) updateVmwareConfigActions();
  }
});
discardVmwareConfigDraft.addEventListener('click', async () => {
  const asset = vmwareRecoveryAsset;
  if (!asset || discardVmwareConfigDraft.disabled) return;
  if (!confirm('清除暂存内容并重新读取已保存的配置？')) return;
  updateVmwareConfigActions(true);
  try {
    if (localDraftKey) sessionStorage.removeItem(localDraftKey);
    else await api(asset.path + '/config/draft', {method:'DELETE', headers:asset.headers});
    if (vmwareRecoveryAsset !== asset || !vmwareConfigDialog.open) return;
    vmwareConfigDialog.close();
    openVmwareConfig.click();
  } catch (error) {
    if (vmwareRecoveryAsset === asset) {
      $('#vmwareConfigStatus').textContent = error.message;
      updateVmwareConfigActions();
    }
  }
});
$('#testVmwareConfig').addEventListener('click', async event => {
  const asset = vmwareRecoveryAsset;
  const button = event.currentTarget;
  if (!asset || button.disabled) return;
  updateVmwareConfigActions(true);
  $('#vmwareConfigStatus').textContent = '正在测试已保存的宿主机配置…';
  try {
    await api(asset.path + '/config/test', {method:'POST', headers:asset.headers});
    if (vmwareRecoveryAsset === asset && vmwareConfigDialog.open) {
      $('#vmwareConfigStatus').textContent = 'WinRM、VMX 路径和 vmrun list 验证通过。首次通过将按通知设置投递。';
    }
  } catch (error) {
    if (vmwareRecoveryAsset === asset && vmwareConfigDialog.open) $('#vmwareConfigStatus').textContent = error.message;
  } finally {
    if (vmwareRecoveryAsset === asset && vmwareConfigDialog.open) updateVmwareConfigActions();
  }
});

const reminderDialog = $('#assetReminderDialog');
const reminderForm = $('#assetReminderForm');
const reminderStatus = $('#assetReminderStatus');
let reminderAsset;
const reminderPath = asset => '/api/v1/assets/' + encodeURIComponent(asset.id) + '/offline-reminders';
const reminderRulePath = asset => '/api/v1/assets/' + encodeURIComponent(asset.id) + '/offline-reminder-rule';
const saveReminderRule = $('#saveReminderRule');
const disableReminderRule = $('#disableReminderRule');
function renderReminderRule(rule) {
  reminderForm.elements.delay_hours.value = rule?.delay_hours ?? 6;
  reminderForm.elements.note.value = rule?.note ?? '';
  $('#assetReminderRuleState').textContent = rule
    ? '已启用 · 离线满 ' + rule.delay_hours + ' 小时再次提醒'
    : '未设置独立规则，按工作空间统一设置执行';
  disableReminderRule.disabled = !rule;
  saveReminderRule.disabled = false;
}
const reminderLabels = {
  pending:'旧版指定时间提醒 · 待检查', recovered:'已恢复，跳过', unverified:'未确认设备状态，已跳过',
  cancelled:'已取消', queued:'等待投递', running:'正在投递', retry:'等待重试',
  dead:'投递失败', succeeded:'通知渠道已接收', no_channel:'未启用通知渠道', suppressed:'已抑制'
};
async function showAssetReminders(asset) {
  const rows = await api(reminderPath(asset), {headers:asset.headers});
  if (reminderAsset !== asset || !reminderDialog.open) return;
  $('#assetReminderList').innerHTML = rows.map(row => {
    const status = row.status === 'queued'
      ? row.delivery_status === 'succeeded' ? row.notification_status || 'succeeded' : row.delivery_status || 'queued'
      : row.status;
    const cancel = row.status === 'pending'
      ? `<button type="button" class="secondary" data-cancel-reminder="${esc(row.id)}">取消提醒</button>` : '';
    return `<li>${fmt(row.due_at)} · ${esc(reminderLabels[status] || '等待投递')}${row.note ? ' · ' + esc(row.note) : ''} ${cancel}</li>`;
  }).join('') || '<li>暂无提醒</li>';
}
$('#assetRows').addEventListener('click', async event => {
  const button = event.target.closest('[data-asset-reminder]');
  if (!button || !requireToken()) return;
  const row = assetCache.find(item => item.id === button.dataset.assetReminder);
  if (!row) return;
  const asset = {id:row.id, headers:wsHeader()};
  reminderAsset = asset;
  reminderForm.reset();
  saveReminderRule.disabled = true;
  disableReminderRule.disabled = true;
  $('#assetReminderRuleState').textContent = '正在读取规则…';
  $('#assetReminderTarget').textContent = row.name + ' · ' + row.ip;
  reminderStatus.textContent = '';
  $('#assetReminderList').textContent = '';
  reminderDialog.showModal();
  try {
    const rule = await api(reminderRulePath(asset), {headers:asset.headers});
    if (reminderAsset !== asset || !reminderDialog.open) return;
    renderReminderRule(rule);
    await showAssetReminders(asset);
  }
  catch (error) { reminderStatus.textContent = error.message; }
});
reminderForm.addEventListener('submit', async event => {
  event.preventDefault();
  const asset = reminderAsset;
  const button = event.submitter;
  button.disabled = true;
  try {
    const result = await api(reminderRulePath(asset), {method:'PUT', headers:asset.headers,
      body:JSON.stringify({delay_hours:reminderForm.elements.delay_hours.valueAsNumber,
        note:reminderForm.elements.note.value})});
    if (reminderAsset !== asset || !reminderDialog.open) return;
    renderReminderRule(result);
    reminderStatus.textContent = '提醒规则已保存';
  } catch (error) {
    reminderStatus.textContent = error.message;
  } finally {
    button.disabled = false;
  }
});
disableReminderRule.addEventListener('click', async () => {
  const asset = reminderAsset;
  disableReminderRule.disabled = true;
  saveReminderRule.disabled = true;
  try {
    await api(reminderRulePath(asset), {method:'DELETE', headers:asset.headers});
    if (reminderAsset !== asset || !reminderDialog.open) return;
    renderReminderRule(null);
    reminderStatus.textContent = '提醒规则已停用';
  } catch (error) {
    if (reminderAsset !== asset || !reminderDialog.open) return;
    disableReminderRule.disabled = false;
    saveReminderRule.disabled = false;
    reminderStatus.textContent = error.message;
  }
});
reminderForm.addEventListener('click', async event => {
  if (event.target.closest('[data-close-reminder]')) reminderDialog.close();
  const button = event.target.closest('[data-cancel-reminder]');
  if (!button) return;
  const asset = reminderAsset;
  button.disabled = true;
  try {
    await api(reminderPath(asset) + '/' + encodeURIComponent(button.dataset.cancelReminder),
      {method:'DELETE', headers:asset.headers});
    reminderStatus.textContent = '提醒已取消';
    await showAssetReminders(asset);
  } catch (error) {
    reminderStatus.textContent = error.message;
    button.disabled = false;
  }
});
async function loadAssets(){ensureListControls('assets','#assetRows',assetFilters);const rows=await listApi('assets','/api/v1/assets',{headers:wsHeader()});assetCache=rows;$('#assetRows').innerHTML=rows.map(x=>{let a={};try{a=JSON.parse(x.attributes_json||'{}')}catch(e){}const network=[a.mac_address,a.physical_host_ip?`宿主 ${a.physical_host_ip}`:''].filter(Boolean).map(value=>`<span class="asset-network-line">${esc(value)}</span>`).join('')||'--';return `<tr><td><input class="asset-select" type="checkbox" value="${esc(x.id)}" aria-label="选择 ${esc(x.name)}"></td><td>${esc(x.name)}</td><td>${esc(x.asset_type)}</td><td>${esc(x.ip||'--')}</td><td>${network}</td><td>${esc(x.site||'--')}</td><td>${esc((a.tags||[]).join('、')||'--')}</td><td>${badge(x.criticality)}</td><td>${badge(x.status)}</td><td>${esc(x.source)}</td><td><div class="row-actions"><button class="secondary" data-asset-edit="${esc(x.id)}">编辑</button>${x.ip&&x.source==='host-monitor'&&a.monitor_enabled!==false?`<button class="secondary" data-asset-reminder="${esc(x.id)}">下线提醒</button>`:''}${x.asset_type==='virtual'?`<button class="secondary" data-vmware-recovery="${esc(x.id)}">VMware 恢复</button>${a.vmware_recovery?'<span class="badge ok">已启用</span>':''}`:''}</div></td></tr>`}).join('')||socEmpty(11);updateAssetSelection()}
function selectedAssetIds(){return [...document.querySelectorAll('.asset-select:checked')].map(x=>x.value)}
function updateAssetSelection(){const boxes=[...document.querySelectorAll('.asset-select')],selected=boxes.filter(x=>x.checked).length,all=$('#assetSelectPage');$('#assetSelectedCount').textContent=String(selected);$('#deleteSelectedAssets').disabled=selected===0;all.checked=boxes.length>0&&selected===boxes.length;all.indeterminate=selected>0&&selected<boxes.length}
async function loadPrevention(){
 const headers=wsHeader();
 await Promise.all([['vulnerabilities','#vulnRows'],['baselines','#baselineRows']].map(async ([key,target])=>{
   ensureListControls(key,target,preventionFilters);
   const body=$(target), vuln=key==='vulnerabilities';
   body.innerHTML=socEmpty(4,'正在读取…');
   try{
     const rows=await listApi(key,'/api/v1/'+key,{headers});
     const filtered=Object.values(listInfo(key).filters||{}).some(Boolean)||listInfo(key).page>1;
     const emptyMessage=filtered?'无匹配结果，请重置筛选':vuln?'尚未录入漏洞，可通过右上角录入漏洞。':'尚未录入基线检查结果，可通过右上角录入检查结论。';
     body.innerHTML=rows.map(x=>`<tr><td>${esc(vuln?[x.cve,x.title].filter(Boolean).join(' · '):x.title)}</td><td>${esc(vuln?x.asset_name||x.asset_ip||'—':[x.standard,x.asset_ip].filter(Boolean).join(' · '))}</td><td>${badge(x.severity)}</td><td>${badge(x.status)}</td></tr>`).join('')||socEmpty(4,emptyMessage);
   }catch(error){body.innerHTML=socEmpty(4,'数据读取失败 · '+esc(error.message))}
 }));
}
document.body.insertAdjacentHTML('beforeend',`<dialog id="findingDialog" class="soc-dialog"><form id="findingForm">
 <div class="dialog-head"><h2></h2><button type="button" class="secondary" data-close-dialog="findingDialog">关闭</button></div>
 <label>标题<input name="title" maxlength="300" required></label>
 <label>关联资产 IP（可选）<input name="ip" maxlength="45" placeholder="填写当前工作空间中的完整 IP"></label>
 <label>等级<select name="severity"><option value="low">低</option><option value="medium" selected>中</option><option value="high">高</option><option value="critical">严重</option></select></label>
 <label>漏洞编号（可选）<input name="cve" maxlength="100"></label>
 <label>检查标准<input name="standard" maxlength="100" required></label>
 <label>检查项编号<input name="control_id" maxlength="100" required></label>
 <label>检查结论<select name="status" required><option value="">请选择</option><option value="passed">通过</option><option value="failed">未通过</option><option value="waived">豁免</option><option value="unknown">未知</option></select></label>
 <span role="status"></span><button type="submit">保存记录</button>
</form></dialog>`);
const findingForm=$('#findingForm');
$('#prevention').addEventListener('click',e=>{
 const key=e.target.closest('[data-finding]')?.dataset.finding;
 if(!key||!requireToken())return;
 findingForm.reset();findingForm.dataset.kind=key;
 findingForm.querySelector('h2').textContent=key==='baselines'?'录入基线结果':'录入漏洞';
 findingForm.querySelector('[role=status]').textContent='';
 for(const name of ['standard','control_id','status','cve']){
   const field=findingForm.elements.namedItem(name);
   field.disabled=field.parentElement.hidden=(name==='cve')===(key==='baselines');
 }
 $('#findingDialog').showModal();
});
findingForm.addEventListener('submit',async e=>{
 e.preventDefault();
 const data=Object.fromEntries(new FormData(findingForm)), headers=wsHeader(),key=findingForm.dataset.kind;
 const button=findingForm.querySelector('[type=submit]'),status=findingForm.querySelector('[role=status]');
 if(button.disabled)return;
 button.disabled=true;status.textContent='正在保存…';
 try{
   if(data.ip.trim()){
     const rows=await api('/api/v1/assets?ip='+encodeURIComponent(data.ip.trim())+'&page_size=200',{headers});
     const matches=rows.filter(r=>r.ip===data.ip.trim());
     if(matches.length!==1)throw Error('未找到唯一匹配的资产，请核对 IP');
     data.asset_id=matches[0].id;
   }
   delete data.ip;
   await api('/api/v1/'+key,{method:'POST',headers,body:JSON.stringify(data)});
   $('#findingDialog').close();show('已保存记录');await loadPrevention();
 }catch(error){status.textContent=error.message}
 finally{button.disabled=false}
});
const selectedAlertIds=()=>[...document.querySelectorAll('.alert-select:checked')].map(x=>x.value);
document.body.insertAdjacentHTML('beforeend', `
<dialog id="alertInvestigation" class="soc-dialog wide-dialog" aria-labelledby="alertInvestigationTitle">
  <div class="dialog-head"><h2 id="alertInvestigationTitle">告警调查</h2>
    <button type="button" class="secondary" id="closeAlertInvestigation" aria-label="关闭告警调查">×</button></div>
  <div id="alertInvestigationBody" aria-live="polite"></div>
  <form id="alertInvestigationNote" class="hidden">
    <label for="alertNote">研判备注</label>
    <textarea id="alertNote" maxlength="1000" rows="3" required placeholder="记录已核实的证据或下一步"></textarea>
    <p id="alertNoteFeedback" role="status"></p>
    <div class="dialog-actions"><button type="submit">保存备注</button></div>
  </form>
</dialog>`);
let investigationRequest = 0;
function renderInvestigation({alert, event, decisions, history, related_alerts}) {
  const evidence = event
    ? `<p>${esc(event.device_id)} · ${esc(event.category)} · 入库 ${fmt(event.received_at)}</p>`
    : '<p>原始事件不可用，仍可查看告警及处理记录。</p>';
  const policy = decisions.map(row => `<li><strong>${esc(row.decision)} · ${esc(row.rule_id)} v${esc(row.rule_version)}</strong>
    <p>${esc(row.reason)} · 窗口命中 ${esc(row.window_count)} 次</p></li>`).join('');
  const activity = history.map(row => `<li><strong>${esc(row.actor)} · ${esc(row.action==='investigation_note'
    ? '研判备注' : (investigationStatus[row.status] || row.action))}</strong>
    <time>${fmt(row.created_at)}</time><p>${esc(row.reason || '无备注')}</p></li>`).join('');
  const related = related_alerts.map(row => `<li>
    <button type="button" class="secondary" data-alert-investigation="${esc(row.id)}">${esc(row.title)}</button>
    <p>${fmt(row.occurred_at)} · ${esc(row.source)} · 目的 IP ${esc(row.dst_ip || '未知')}</p></li>`).join('');
  return `<div class="soc-note"><strong>${esc(alert.title)}</strong> · ${badge(alert.severity)}
    · ${esc(investigationStatus[alert.status] || alert.status)}<p>${fmt(alert.occurred_at)} · ${esc(alert.source)}
    · ${esc(alert.src_ip || '未知')} → ${esc(alert.dst_ip || '未知')}</p>
    <p>处理人 ${esc(alert.assignee || '待认领')} · MITRE ${esc(alert.mitre_technique || '待映射')}</p></div>
    <section class="investigation-section"><h3>事件证据与策略依据</h3>${evidence}
    ${policy ? `<ul>${policy}</ul>` : '<p>暂无策略记录</p>'}</section>
    <section class="investigation-section"><h3>操作记录</h3>
    ${activity ? `<ul>${activity}</ul>` : '<p>暂无处理记录</p>'}</section>
    <section class="investigation-section"><h3>同源告警</h3>
    <p>同工作空间、同源 IP，告警发生前后各 24 小时，最多 20 条。</p>
    ${related ? `<ul>${related}</ul>` : '<p>此时间范围内没有同源告警。</p>'}</section>`;
}
async function openAlertInvestigation(id) {
  const dialog = $('#alertInvestigation'), body = $('#alertInvestigationBody'), form = $('#alertInvestigationNote');
  const requestId = ++investigationRequest;
  const endpoint = `/api/v1/alerts/${encodeURIComponent(id)}/investigation`;
  dialog.dataset.endpoint = endpoint;
  form.classList.add('hidden');
  form.reset();
  $('#alertNoteFeedback').textContent = '';
  body.textContent = '正在加载告警调查…';
  if (!dialog.open) dialog.showModal();
  dialog.scrollTop = 0;
  try {
    const result = await api(endpoint, {headers:wsHeader()});
    if (requestId !== investigationRequest || !dialog.open) return;
    body.innerHTML = renderInvestigation(result);
    form.classList.remove('hidden');
  } catch (error) {
    if (requestId === investigationRequest) body.textContent = error.message;
  }
}
$('#closeAlertInvestigation').addEventListener('click', () => $('#alertInvestigation').close());
document.addEventListener('click', event => {
  const button = event.target.closest('[data-alert-investigation]');
  if (button && requireToken()) openAlertInvestigation(button.dataset.alertInvestigation);
});
$('#alertInvestigationNote').addEventListener('submit', async event => {
  event.preventDefault();
  const note = $('#alertNote').value.trim();
  const feedback = $('#alertNoteFeedback');
  if (!note) { feedback.textContent = '请输入研判备注'; return; }
  const dialog = $('#alertInvestigation'), button = event.submitter;
  const {endpoint} = dialog.dataset, requestId = investigationRequest;
  const isCurrent = () => requestId === investigationRequest && dialog.open;
  feedback.textContent = '正在保存…';
  button.disabled = true;
  let saved = false;
  try {
    await api(endpoint+'/notes', {method:'POST', headers:wsHeader(), body:JSON.stringify({note})});
    saved = true;
    if (isCurrent()) {
      $('#alertNote').value = '';
      feedback.textContent = '研判备注已保存';
      const result = await api(endpoint, {headers:wsHeader()});
      if (isCurrent()) $('#alertInvestigationBody').innerHTML = renderInvestigation(result);
    }
  } catch (error) {
    if (isCurrent()) feedback.textContent = saved ? '研判备注已保存，请重新打开查看记录。' : error.message;
  } finally {
    button.disabled = false;
  }
});
function updateAlertSelection(){const boxes=[...document.querySelectorAll('.alert-select')],selected=boxes.filter(x=>x.checked).length,all=$('#alertSelectAll');$('#alertSelectedCount').textContent=String(selected);all.checked=boxes.length>0&&selected===boxes.length;all.indeterminate=selected>0&&selected<boxes.length}
async function loadAlerts(){
  ensureListControls('soc-alerts','#alertRows',socAlertFilters);
  const rows=await listApi('soc-alerts','/api/v1/alerts',{headers:wsHeader()},{status:'not_closed'});
  if (!rows.length && listInfo('soc-alerts').page > 1) {
    listInfo('soc-alerts').page = 1;
    return loadAlerts();
  }
  $('#alertRows').innerHTML=rows.map(x=>`<tr><td class="select-cell"><input class="alert-select" type="checkbox" value="${esc(x.id)}" aria-label="选择该告警"></td><td>${fmt(x.occurred_at)}</td><td>${esc(x.title)}</td><td>${esc(x.src_ip||'--')}</td><td>${esc(sourceLocationLabel(x.source_location))}</td><td>${esc(x.dst_ip||'--')}</td><td>${esc(x.source)}</td><td>${badge(x.severity)}</td><td class="mitre" title="MITRE ATT&CK 技术映射">${esc(x.mitre_technique||'待映射')}</td><td title="${esc(x.resolution||'')}">${badge(investigationStatus[x.status]||x.status)}</td><td><div class="row-actions"><button class="secondary" data-alert-investigation="${esc(x.id)}">调查</button><button class="secondary" data-alert-status="investigating" data-alert-id="${esc(x.id)}">研判中</button><button data-alert-status="closed" data-alert-id="${esc(x.id)}">关闭</button><button class="danger" data-alert-status="suppressed" data-alert-id="${esc(x.id)}">抑制</button></div></td></tr>`).join('')||socEmpty(11);updateAlertSelection()}
async function loadThreats(){ensureListControls('threat-models','#threatRows',[{name:'q',label:'模型 / MITRE'},{name:'severity',label:'等级'},{name:'enabled',label:'状态',type:'select',options:[['1','已启用'],['0','已停用']]}]);const rows=await listApi('threat-models','/api/v1/threat-models',{headers:wsHeader()});$('#threatRows').innerHTML=rows.map(x=>`<tr><td>${esc(x.name)}</td><td>${esc(x.mitre_tactic||'--')}</td><td class="mitre">${esc(x.mitre_technique||'--')}</td><td>${badge(x.severity)}</td><td>${badge(x.enabled?'enabled':'disabled')}</td><td><button class="secondary" data-threat-toggle="${esc(x.id)}" data-threat-enabled="${x.enabled?'false':'true'}">${x.enabled?'停用':'启用'}</button></td></tr>`).join('')||socEmpty(6)}
let downloadableReports = [];
function downloadReport(row) {
  const metrics = row.content || JSON.parse(row.content_json || '{}');
  const lines = [row.title, '统计周期  '+fmt(row.period_start)+' — '+fmt(row.period_end),
    '生成时间  '+fmt(row.created_at), '生成人  '+row.created_by, '', row.summary, '',
    '告警总数  '+metrics.events, '独立来源  '+metrics.unique_sources, '已关闭  '+metrics.closed,
    '', '告警等级', ...(metrics.severity || []).map(x=>x.severity+'    '+x.count),
    '', '主要威胁', ...(metrics.top_threats || []).map(x=>x.title+'    '+x.count)];
  if (metrics.template) lines.push('', '报告模板  '+metrics.template.name, ...metrics.template.sections);
  const link = document.createElement('a');
  link.href = URL.createObjectURL(new Blob(['\uFEFF'+lines.join('\r\n')], {type:'text/plain;charset=utf-8'}));
  link.download = row.title.replace(/[\\/:*?"<>|]/g,'-')+'.txt';
  link.click();
  setTimeout(()=>URL.revokeObjectURL(link.href),30000);
}
$('#reportRows').addEventListener('click',event=>{
  const button = event.target.closest('[data-download-report]');
  const row = button && downloadableReports.find(x=>x.id===button.dataset.downloadReport);
  if(row) downloadReport(row);
});
async function loadReports(){ensureListControls('reports','#reportRows',[{name:'q',label:'报告名称 / 摘要'},{name:'report_type',label:'周期',type:'select',options:[['daily','日报'],['weekly','周报'],['monthly','月报']]},{name:'date_from',label:'开始日期',type:'date'},{name:'date_to',label:'结束日期',type:'date'}]);const [rows,templates]=await Promise.all([listApi('reports','/api/v1/reports',{headers:wsHeader()}),api('/api/v1/report-templates?page_size=100',{headers:wsHeader()})]);$('#reportTemplateSelect').innerHTML='<option value="">使用周期默认模板</option>'+templates.map(x=>`<option value="${esc(x.id)}">${esc(x.name)} · ${esc(x.report_type)}</option>`).join('');downloadableReports = rows;$('#reportRows').innerHTML=rows.map(x=>`<tr><td>${fmt(x.created_at)}</td><td>${esc(x.title)}</td><td>${esc(x.report_type)}</td><td>${esc(x.summary)}</td><td>${esc(x.created_by)}</td><td><button class="secondary" data-download-report="${esc(x.id)}">下载报告</button></td></tr>`).join('')||socEmpty(6)}
async function loadAnalysis(){ensureListControls('ai-analyses','#aiRows',[{name:'q',label:'模型 / 分析类型'},{name:'status',label:'状态'},{name:'analysis_type',label:'分析类型'},{name:'date_from',label:'开始日期',type:'date'},{name:'date_to',label:'结束日期',type:'date'}]);const [status,rows]=await Promise.all([api('/api/v1/ai/status',{headers:wsHeader()}),listApi('ai-analyses','/api/v1/ai/analyses',{headers:wsHeader()})]);$('#aiState').textContent=status.enabled&&status.key_configured?`${status.model} · GPT 已启用`:'本地规则研判可用';$('#runAi').disabled=false;$('#aiRows').innerHTML=rows.map(x=>`<tr><td>${fmt(x.created_at)}</td><td>${esc(x.analysis_type)}</td><td>${esc(x.model)}</td><td>${badge(x.status)}</td></tr>`).join('')||socEmpty(4)}
async function loadNotificationChannels(){if(!state.token){$('#notificationSummary').textContent='设置管理员访问令牌后管理通知渠道';return []}const rows=await api('/api/v1/notification-channels',{headers:wsHeader()});const labels={wechat:'企业微信',smtp:'邮件',sms_webhook:'短信网关'};$('#notificationSummary').textContent=rows.length?rows.map(x=>`${labels[x.provider]}：${x.enabled?'已启用':'已停用'}${x.has_secret?' · 密钥已配置':''}`).join(' ｜ '):'当前使用服务器配置文件中的默认通知渠道';return rows}
const retentionLabels={security_events_days:'安全事件',parse_failures_days:'解析失败',host_checks_days:'主机探测',vpn_sessions_days:'VPN 会话',notification_logs_days:'通知日志',audit_logs_days:'审计日志'};
let retentionSnapshot={};
$('#dataops').insertAdjacentHTML('beforeend', `
  <article class="panel"><div class="panel-head"><h2>本地 IP 地址库</h2><span>IPv4 / IPv6</span></div>
    <form id="geoDatabaseUpload" class="soc-toolbar" style="padding:var(--panel-padding)">
      <label>选择 ip2region XDB 文件<input type="file" name="database" accept=".xdb" required></label>
      <button type="submit">上传并更新</button>
    </form>
    <p id="geoDatabaseStatus" class="soc-note" role="status">读取中…</p>
  </article>`);
async function readGeoDatabases() {
  const result = await api('/api/v1/data/ip-geolocation');
  $('#geoDatabaseStatus').textContent = result.databases.map(row => row.loaded
    ? `IPv${row.family} · 安装 ${fmt(row.updated_at)} · 库构建 ${fmt(row.built_at)}`
    : `IPv${row.family} · 未安装`).join(' ｜ ');
}
$('#geoDatabaseUpload').addEventListener('submit', async event => {
  event.preventDefault();
  if (!requireToken()) return;
  const file = event.currentTarget.elements.database.files[0];
  const status = $('#geoDatabaseStatus'), button = event.submitter;
  if (!file || file.size > 96*1024*1024) { status.textContent = '请选择不超过 96 MiB 的 XDB 文件'; return; }
  button.disabled = true;
  status.textContent = '正在上传并校验地址库…';
  try {
    const response = await fetch('/api/v1/data/ip-geolocation', {method:'PUT',
      headers:{Authorization:`Bearer ${state.token}`,'Content-Type':'application/octet-stream'},body:file});
    const reply = await response.json();
    if (!response.ok) throw new Error(reply.error?.message || '地址库上传失败');
    await readGeoDatabases();
    show(`IPv${reply.data.family} 地址库已更新`);
  } catch (error) { status.textContent = error.message; }
  finally { button.disabled = false; }
});
async function loadDataOps(){
  readGeoDatabases().catch(error => { $('#geoDatabaseStatus').textContent = error.message; });
  if(!$('#backupStatus'))$('#retentionCards').insertAdjacentHTML('beforebegin','<article class="panel"><div class="panel-head"><h2>数据库备份与恢复演练</h2><span>每天备份 · 保留最近2份 · 每周隔离演练</span></div><p id="backupStatus" class="soc-note">读取中…</p></article>');
  try{const b=await api('/api/v1/data/backup-status');const run=b.backup_run;const phase=run?.phase_label||'备份流程';const percent=Number.isFinite(run?.progress_percent)?` ${run.progress_percent}%（本阶段）`:'';const activity=run?.status==='running'?` · ${phase}${percent} · ${run.backup_verified?'备份已验证，后续流程进行中':'尚未完成验证'} · 状态更新 ${run.checked_at?fmt(run.checked_at):'未知'}`:['failed','interrupted','invalid'].includes(run?.status)?' · '+phase+'异常：'+(run.error||'请检查任务日志'):'';$('#backupStatus').textContent=`${b.message} · 最近备份 ${b.created_at?fmt(b.created_at):'无'} · 最近演练 ${b.backup_last_rehearsal?.checked_at?fmt(b.backup_last_rehearsal.checked_at):'尚未验证'}${activity}`;}catch(e){$('#backupStatus').textContent=e.status===403?'需要管理员权限查看备份状态':e.message;}
  retentionSnapshot=await api('/api/v1/data/retention',{headers:wsHeader()});
  $('#retentionCards').innerHTML=Object.entries(retentionLabels).map(([k,v])=>`<div class="soc-card"><label for="retain-${k}">${v}保留（天）</label><input id="retain-${k}" type="number" min="1" max="3650" step="1" value="${esc(retentionSnapshot[k])}"></div>`).join('');
  if(!$('#saveRetention'))$('#retentionCards').insertAdjacentHTML('afterend','<div class="soc-note">全局设置，由管理员保存，下个维护周期生效。缩短期限将分批清理过期数据库记录；不清理原始 Syslog 文件或备份。</div><div class="soc-toolbar"><input id="retentionReason" maxlength="500" placeholder="修改原因" aria-label="保留策略修改原因"><button id="saveRetention">保存保留设置</button><span id="retentionResult" role="status"></span></div>');
  try{await loadNotificationChannels()}catch(e){$('#notificationSummary').textContent='通知配置仅管理员可查看'}
}
document.addEventListener('click',async e=>{
  if(!e.target.closest('#saveRetention'))return;
  const values=Object.fromEntries(Object.keys(retentionLabels).map(k=>[k,Number($('#retain-'+k).value)]));
  if(Object.values(values).some(v=>!Number.isInteger(v)||v<1||v>3650)){show('保留天数须为 1–3650 的整数',true);return}
  const reason=$('#retentionReason').value.trim();if(!reason){show('请填写修改原因',true);return}
  const shorter=Object.keys(values).filter(k=>values[k]<retentionSnapshot[k]);
  if(shorter.length&&!confirm('以下项目将缩短保留期限，过期数据会在后续维护周期清理且无法通过本页面恢复：\n'+shorter.map(k=>`${retentionLabels[k]}：${retentionSnapshot[k]} → ${values[k]} 天`).join('\n')+'\n确认保存？'))return;
  $('#saveRetention').disabled=true;
  try{await api('/api/v1/data/retention',{method:'PUT',body:JSON.stringify({retention:values,reason,confirm_shortening:shorter.length>0})});retentionSnapshot={...retentionSnapshot,...values};$('#retentionResult').textContent='已保存，下个维护周期生效';show('保留策略已保存')}catch(x){show(x.message,true)}finally{$('#saveRetention').disabled=false}
});
Object.assign(loaders,{workspace:loadWorkspace,assets:loadAssets,prevention:loadPrevention,alerts:loadAlerts,threats:loadThreats,reports:loadReports,analysis:loadAnalysis,dataops:loadDataOps,notifications:loadNotificationSettings});
document.addEventListener('click',async e=>{const report=e.target.closest('[data-report]');if(report){if(!requireToken())return;const buttons=[...document.querySelectorAll('[data-report]')];buttons.forEach(x=>x.disabled=true);const old=report.textContent;report.textContent='正在生成…';$('#reportProgress').textContent=`正在生成${{daily:'日报',weekly:'周报',monthly:'月报'}[report.dataset.report]||'报告'}，请稍候`;try{const result=await api('/api/v1/reports/generate',{method:'POST',headers:wsHeader(),body:JSON.stringify({report_type:report.dataset.report,template_id:$('#reportTemplateSelect').value||undefined,reason:'Web 生成运营报告'})});$('#reportProgress').textContent=`生成完成：${result.title}`;const link=document.createElement('button');link.textContent='下载报告';link.type='button';link.onclick=()=>downloadReport(result);$('#reportProgress').append(' ',link);show(result.summary);await loadReports()}catch(x){$('#reportProgress').textContent=`生成失败：${x.message}`;show(x.message,true)}finally{report.textContent=old;buttons.forEach(x=>x.disabled=false)}}});
$('#newReportTemplate').addEventListener('click',async()=>{if(!requireToken())return;const name=prompt('模板名称：');if(!name)return;const type=prompt('周期（daily/weekly/monthly/custom）：','weekly');if(!type)return;const raw=prompt('章节名称，用逗号分隔：','态势摘要,告警趋势,风险处置,改进计划');const sections=(raw||'').split(/[,，]/).map(x=>x.trim()).filter(Boolean);if(sections.length<2){show('至少需要两个章节',true);return}try{await api('/api/v1/report-templates',{method:'POST',headers:wsHeader(),body:JSON.stringify({name,report_type:type,sections,reason:'Web 创建自定义报告模板'})});show('报告模板已创建');loadReports()}catch(x){show(x.message,true)}});
document.addEventListener('click',async e=>{const edit=e.target.closest('[data-asset-edit]');if(edit){const row=assetCache.find(x=>x.id===edit.dataset.assetEdit);if(row)openAssetEditor(row)}const alert=e.target.closest('[data-alert-status]');if(alert){if(!requireToken())return;const reason=prompt('请输入告警操作原因：');if(!reason)return;try{await api(`/api/v1/alerts/${encodeURIComponent(alert.dataset.alertId)}/status`,{method:'POST',headers:wsHeader(),body:JSON.stringify({status:alert.dataset.alertStatus,reason})});show('告警状态已更新');loadAlerts()}catch(x){show(x.message,true)}}const threat=e.target.closest('[data-threat-toggle]');if(threat){if(!requireToken())return;const reason=prompt('请输入模型启停原因：');if(!reason)return;try{await api(`/api/v1/threat-models/${encodeURIComponent(threat.dataset.threatToggle)}/toggle`,{method:'POST',headers:wsHeader(),body:JSON.stringify({enabled:threat.dataset.threatEnabled==='true',reason})});show('威胁模型状态已更新');loadThreats()}catch(x){show(x.message,true)}}});
$('#alertSelectAll').addEventListener('change',e=>{document.querySelectorAll('.alert-select').forEach(x=>{x.checked=e.target.checked});updateAlertSelection()});
$('#alertRows').addEventListener('change',e=>{if(e.target.matches('.alert-select'))updateAlertSelection()});
document.addEventListener('click',async e=>{const action=e.target.closest('[data-alert-batch-status]');if(!action)return;if(!requireToken())return;const ids=selectedAlertIds();if(!ids.length){show('请先选择需要处理的告警',true);return}const reason=prompt(`请输入批量操作原因（共 ${ids.length} 项）：`);if(!reason)return;try{const result=await api('/api/v1/alerts/batch-status',{method:'POST',headers:wsHeader(),body:JSON.stringify({ids,status:action.dataset.alertBatchStatus,reason})});show(`已批量更新 ${result.updated} 条告警`);loadAlerts()}catch(x){show(x.message,true)}});
$('#assetSelectPage').addEventListener('change',e=>{document.querySelectorAll('.asset-select').forEach(x=>{x.checked=e.target.checked});updateAssetSelection()});
$('#assetRows').addEventListener('change',e=>{if(e.target.matches('.asset-select'))updateAssetSelection()});
$('#deleteSelectedAssets').addEventListener('click',async()=>{if(!requireToken())return;const ids=selectedAssetIds();if(!ids.length)return;const labels=assetCache.filter(x=>ids.includes(x.id)).map(x=>x.name);if(!confirm(`确定删除所选 ${ids.length} 项资产吗？\n${labels.slice(0,8).join('、')}${labels.length>8?' 等':''}\n此操作不可撤销。`))return;const button=$('#deleteSelectedAssets');button.disabled=true;try{const result=await api('/api/v1/assets/batch-delete',{method:'POST',headers:wsHeader(),body:JSON.stringify({ids,reason:'Web 资产管理批量删除'})});show(`已删除 ${result.deleted} 项资产`);await loadAssets()}catch(x){show(x.message,true);updateAssetSelection()}});
$('#runAi').addEventListener('click',async()=>{if(!requireToken())return;$('#aiResult').textContent='正在生成聚合趋势研判……';try{const r=await api('/api/v1/ai/analyze',{method:'POST',headers:wsHeader(),body:JSON.stringify({hours:24,analysis_type:'trend',reason:'Web 发起趋势研判'})});$('#aiResult').textContent=r.analysis;loadAnalysis()}catch(x){$('#aiResult').textContent=x.message;show(x.message,true)}});
$('#exportAlerts').addEventListener('click',async()=>{if(!requireToken())return;try{const h={Authorization:`Bearer ${state.token}`,...wsHeader()};const r=await fetch('/api/v1/data/export/events.csv?limit=10000',{headers:h});if(!r.ok)throw new Error('导出失败');const a=document.createElement('a');a.href=URL.createObjectURL(await r.blob());a.download='monitor3-alerts.csv';a.click();setTimeout(()=>URL.revokeObjectURL(a.href),1000)}catch(x){show(x.message,true)}});

let assetProbeValidated=false;let editingAssetId='';
const assetPorts=()=>$('#assetTcpPorts').value.split(/[,，\s]+/).filter(Boolean).map(Number);
const assetProbeBody=()=>({ip:$('#assetIp').value.trim(),methods:[...($('#assetProbeIcmp').checked?['icmp']:[]),...($('#assetProbeTcp').checked?['tcp']:[])],ports:assetPorts(),success_policy:'any'});
function openAssetEditor(row){editingAssetId=row?.id||'';assetProbeValidated=Boolean(row&&row.status==='online');$('#assetForm h2').textContent=editingAssetId?'编辑监控资源':'添加监控资源';$('#assetName').value=row?.name||'';$('#assetIp').value=row?.ip||'';$('#assetType').value=row?.asset_type||'virtual';$('#assetSite').value=row?.site||'';$('#assetCriticality').value=row?.criticality||'medium';let attrs={};try{attrs=JSON.parse(row?.attributes_json||'{}')}catch(e){}const probe=attrs.probe||{};const methods=Array.isArray(probe.methods)?probe.methods:['icmp'];const monitored=Boolean(attrs.monitor_enabled||row?.source==='host-monitor');$('#assetTags').value=(attrs.tags||[]).join(',');$('#assetMac').value=attrs.mac_address||'';$('#assetPhysicalHostIp').value=attrs.physical_host_ip||'';$('#assetMonitor').checked=monitored;$('#assetProbeIcmp').checked=methods.includes('icmp');$('#assetProbeTcp').checked=methods.includes('tcp');$('#assetTcpPorts').value=(probe.ports||[]).join(',');$('#assetProbeFields').classList.toggle('hidden',!monitored);$('#assetProbeResult').textContent=assetProbeValidated?'现有监控已校验；修改探测参数后请重新校验':'启用监控前必须校验成功';$('#assetDialog').showModal()}
$('#newAsset').addEventListener('click',()=>{if(!requireToken())return;$('#assetForm').reset();$('#assetProbeIcmp').checked=true;openAssetEditor(null)});
document.querySelectorAll('[data-asset-close]').forEach(x=>x.addEventListener('click',()=>$('#assetDialog').close()));
$('#assetMonitor').addEventListener('change',e=>{$('#assetProbeFields').classList.toggle('hidden',!e.target.checked);assetProbeValidated=false});
['assetIp','assetProbeIcmp','assetProbeTcp','assetTcpPorts'].forEach(id=>$('#'+id).addEventListener('change',()=>{assetProbeValidated=false;$('#assetProbeResult').textContent='配置已变化，请重新校验'}));
$('#testAssetProbe').addEventListener('click',async()=>{if(!requireToken())return;try{const result=await api('/api/v1/assets/probe',{method:'POST',headers:wsHeader(),body:JSON.stringify(assetProbeBody())});assetProbeValidated=result.online;$('#assetProbeResult').textContent=result.online?`校验成功：${result.detail}`:`校验失败：${result.detail}`;show($('#assetProbeResult').textContent,!result.online)}catch(x){assetProbeValidated=false;show(x.message,true)}});
$('#assetForm').addEventListener('submit',async e=>{e.preventDefault();const monitor=$('#assetMonitor').checked;if(monitor&&!assetProbeValidated){show('请先执行连通性校验并确认成功',true);return}try{const payload={name:$('#assetName').value.trim(),ip:$('#assetIp').value.trim(),asset_type:$('#assetType').value,site:$('#assetSite').value.trim(),mac_address:$('#assetMac').value.trim(),physical_host_ip:$('#assetPhysicalHostIp').value.trim(),tags:$('#assetTags').value,criticality:$('#assetCriticality').value,monitor_enabled:monitor,probe:{...assetProbeBody(),failures:4,failure_confirm_minutes:30},reason:editingAssetId?'Web 编辑资源':'Web 手动添加资源'};await api(editingAssetId?`/api/v1/assets/${encodeURIComponent(editingAssetId)}`:'/api/v1/assets',{method:editingAssetId?'PUT':'POST',headers:wsHeader(),body:JSON.stringify(payload)});$('#assetDialog').close();show(editingAssetId?'资源已更新':'资源已添加'+(monitor?'，持续监控已启用':''));loadAssets()}catch(x){show(x.message,true)}});
$('#downloadAssetTemplate').addEventListener('click',async()=>{if(!requireToken())return;try{const r=await fetch('/api/v1/assets/template.csv',{headers:{Authorization:`Bearer ${state.token}`,...wsHeader()}});if(!r.ok)throw new Error('模板下载失败');const a=document.createElement('a');a.href=URL.createObjectURL(await r.blob());a.download='monitor3-assets-template.csv';a.click();setTimeout(()=>URL.revokeObjectURL(a.href),1000)}catch(x){show(x.message,true)}});
$('#importAssets').addEventListener('click',()=>{if(requireToken())$('#assetImportFile').click()});
$('#assetImportFile').addEventListener('change',async e=>{const file=e.target.files[0];if(!file)return;const form=new FormData();form.append('file',file);try{const r=await fetch('/api/v1/assets/import',{method:'POST',headers:{Authorization:`Bearer ${state.token}`,...wsHeader()},body:form});const payload=await r.json();if(!r.ok)throw new Error(payload.error?.message||'导入失败');show(`导入完成：成功 ${payload.data.created}，失败 ${payload.data.failed}`,payload.data.failed>0);loadAssets()}catch(x){show(x.message,true)}finally{e.target.value=''}});

async function trackDiscovery(job){const headers=wsHeader();sessionStorage.setItem('monitor3_last_discovery',JSON.stringify({id:job.id,headers}));for(let i=0;i<900;i++){if(job.status==='completed')return job.result;if(['failed','save_failed','interrupted'].includes(job.status)){const error=new Error(job.error||'任务未完成');error.discoveryJob=job;throw error;}$('#discoveryResult').textContent=`后台探测：${job.progress}/${job.total} · ${job.status==='queued'?'排队中':'运行中'}，关闭页面后可查看上次任务`;await new Promise(r=>setTimeout(r,1000));job=await api('/api/v1/assets/discovery-jobs/'+encodeURIComponent(job.id),{headers});}throw new Error('任务仍未完成，请稍后查看上次任务');}
function discoveryFailure(error){$('#discoveryResult').textContent=error.message;if(['save_failed','interrupted'].includes(error.discoveryJob?.status)&&error.discoveryJob?.result?.scan_complete){const b=document.createElement('button');b.type='button';b.textContent='重试保存（不重新扫描）';b.onclick=async()=>{b.disabled=true;try{const j=await api('/api/v1/assets/discovery-jobs/'+encodeURIComponent(error.discoveryJob.id)+'/retry-save',{method:'POST',headers:wsHeader()});const r=await trackDiscovery(j);$('#discoveryResult').textContent=`保存成功：新增 ${r.created} 项`;await loadAssets();}catch(e){discoveryFailure(e);}};$('#discoveryResult').append(b);}}
$('#discoverAssets').addEventListener('click',()=>{if(!requireToken())return;$('#assetDiscoveryForm').reset();$('#discoveryPing').checked=$('#discoverySsh').checked=$('#discoveryRdp').checked=true;$('#discoveryTags').value='自动探测';$('#discoveryResult').classList.add('hidden');const old=JSON.parse(sessionStorage.getItem('monitor3_last_discovery')||'null');if(old&&JSON.stringify(old.headers)===JSON.stringify(wsHeader())){const b=document.createElement('button');b.type='button';b.textContent='查看上次任务';b.onclick=async()=>{try{const j=await api('/api/v1/assets/discovery-jobs/'+encodeURIComponent(old.id),{headers:old.headers});const r=await trackDiscovery(j);$('#discoveryResult').textContent=`已完成：扫描 ${r.scanned}，在线 ${r.online}，新增 ${r.created}`;}catch(e){discoveryFailure(e);}};$('#discoveryResult').replaceChildren(b);$('#discoveryResult').classList.remove('hidden');}$('#assetDiscoveryDialog').showModal()});
document.querySelectorAll('[data-discovery-close]').forEach(x=>x.addEventListener('click',()=>$('#assetDiscoveryDialog').close()));
$('#assetDiscoveryForm').addEventListener('submit',async e=>{e.preventDefault();const button=$('#startAssetDiscovery'),old=button.textContent;button.disabled=true;button.textContent='正在探测网段…';$('#discoveryResult').classList.remove('hidden');$('#discoveryResult').textContent='正在从 SOC 服务器并发探测，/24 网段通常需要数秒，请勿重复提交。';try{let result=await api('/api/v1/assets/discover',{method:'POST',headers:wsHeader(),body:JSON.stringify({async:true,network:$('#discoveryNetwork').value.trim(),ping:$('#discoveryPing').checked,ssh:$('#discoverySsh').checked,rdp:$('#discoveryRdp').checked,site:$('#discoverySite').value.trim(),tags:$('#discoveryTags').value,reason:'Web 网段自动探测并纳管'})});result=await trackDiscovery(result);$('#discoveryResult').innerHTML=`<strong>探测完成</strong><span>扫描 ${result.scanned} 个地址，在线 ${result.online}，新纳管 ${result.created}，已存在 ${result.existing}</span>`+(result.assets.length?`<div class="discovery-assets">${result.assets.map(x=>`<em>${esc(x.ip)} · ${x.asset_type==='network'?'疑似网络设备':'待确认服务器'} · TTL ${esc(x.ttl??'--')} · ${esc(x.os_guess)} · ${esc(x.detail)}</em>`).join('')}</div>`:'');show(`网段探测完成：新增 ${result.created} 项资产`);await loadAssets()}catch(x){discoveryFailure(x);show(x.message,true)}finally{button.disabled=false;button.textContent=old}});

const notificationFields = {
  wechat: {name:'企业微信机器人', prefix:'Wechat', fields:{}, secrets:{webhook:'Webhook'}},
  smtp: {name:'邮件 SMTP', prefix:'Smtp',
    fields:{host:'Host', port:'Port', username:'Username', from:'From', to:'To', ssl:'Ssl'},
    secrets:{password:'Password'}},
  sms_webhook: {name:'短信 HTTP 网关', prefix:'Sms',
    fields:{recipients:'Recipients'}, secrets:{url:'Url', token:'Token'}}
};
const notificationInput = (channel, field) => $('#notify' + channel.prefix + field);
const managedNotifications = '已保存的渠道按启用状态投递。密钥加密保存，留空保留原值。';

async function loadNotificationSettings() {
  const grid = $('#notificationForms');
  const mode = $('#notificationMode');
  grid.classList.add('hidden');
  mode.textContent = state.token ? '正在读取通知设置…' : '请设置管理员访问令牌。';
  if (!requireToken()) return;
  try {
    const rows = await loadNotificationChannels();
    for (const [provider, channel] of Object.entries(notificationFields)) {
      const item = rows.find(row => row.provider === provider);
      notificationInput(channel, 'Enabled').checked = Boolean(item?.enabled);
      for (const [key, field] of Object.entries(channel.fields)) {
        const input = notificationInput(channel, field);
        const value = item?.config?.[key];
        if (input.type === 'checkbox') input.checked = value !== false;
        else input.value = Array.isArray(value) ? value.join(', ') : (value ?? (key === 'port' ? 465 : ''));
      }
      for (const field of Object.values(channel.secrets)) notificationInput(channel, field).value = '';
      const form = grid.querySelector('[data-provider="' + provider + '"]');
      form.querySelector('[data-provider-status]').textContent = item
        ? '已保存 · ' + (item.enabled ? '已启用' : '已停用') + ' · ' + fmt(item.updated_at)
        : '尚未配置';
      form.querySelector('[data-provider-test]').disabled = !item?.enabled;
      form.querySelector('[data-test-status]').textContent = '';
    }
    mode.textContent = rows.length ? managedNotifications
      : '系统当前使用服务器配置。首次保存渠道后，通知将改用网页设置。';
    grid.classList.remove('hidden');
  } catch (error) {
    mode.textContent = error.message;
    throw error;
  }
}

$('#configureNotifications').addEventListener('click', () => switchView('notifications'));
document.querySelectorAll('#notificationForms form').forEach(form => {
  const fields = form.querySelector('fieldset');
  const status = form.querySelector('[data-provider-status]');
  const testButton = document.createElement('button');
  testButton.type = 'button';
  testButton.className = 'secondary';
  testButton.dataset.providerTest = '';
  testButton.textContent = '发送测试通知';
  testButton.disabled = true;
  const testStatus = document.createElement('p');
  testStatus.className = 'soc-muted';
  testStatus.dataset.testStatus = '';
  testStatus.setAttribute('role', 'status');
  status.before(testButton);
  fields.append(testStatus);
  testButton.addEventListener('click', async () => {
    if (!requireToken()) return;
    fields.disabled = true;
    testStatus.textContent = '正在向已保存的渠道发送测试通知…';
    try {
      const result = await api('/api/v1/notification-channels/' + form.dataset.provider + '/test', {
        method:'POST', headers:wsHeader(), timeoutMs:45000
      });
      testStatus.textContent = '测试成功 · 渠道已接收 · ' + fmt(result.tested_at) + '，请查看收件端。';
    } catch (error) {
      testStatus.textContent = '测试未确认成功 · ' + error.message;
    } finally {
      fields.disabled = false;
    }
  });
  form.addEventListener('input', () => {
    testButton.disabled = true;
    testStatus.textContent = '配置有改动，请保存后再测试。';
  });
  form.addEventListener('submit', async event => {
    event.preventDefault();
    if (!requireToken()) return;
    const provider = form.dataset.provider;
    const channel = notificationFields[provider];
    const config = {};
    for (const [key, field] of Object.entries(channel.fields)) {
      const input = notificationInput(channel, field);
      config[key] = input.type === 'checkbox' ? input.checked : input.value.trim();
    }
    if (provider === 'smtp') config.starttls = !config.ssl;
    const payload = {name:channel.name, config, enabled:notificationInput(channel, 'Enabled').checked};
    for (const [key, field] of Object.entries(channel.secrets)) {
      payload[key] = notificationInput(channel, field).value.trim();
    }
    fields.disabled = true;
    status.textContent = '正在保存…';
    try {
      const result = await api('/api/v1/notification-channels/' + provider, {
        method:'PUT', headers:wsHeader(), body:JSON.stringify(payload)
      });
      for (const field of Object.values(channel.secrets)) notificationInput(channel, field).value = '';
      status.textContent = '保存成功 · ' + (result.enabled ? '已启用' : '已停用') + ' · ' + fmt(result.updated_at);
      testButton.disabled = !result.enabled;
      testStatus.textContent = result.enabled ? '可发送测试通知确认渠道是否可用。' : '';
      $('#notificationMode').textContent = managedNotifications;
    } catch (error) {
      status.textContent = '未确认保存成功 · ' + error.message;
    } finally {
      fields.disabled = false;
    }
  });
});

$('#runThreatCorrelations').addEventListener('click', async event => {
  if (!requireToken()) return;
  const button = event.currentTarget;
  const status = $('#threatCorrelationStatus');
  const rows = $('#threatCorrelationRows');
  button.disabled = true;
  rows.innerHTML = '';
  status.textContent = '正在分析当前工作空间的告警…';
  try {
    const result = await api('/api/v1/threat-models/correlations', {headers:wsHeader()});
    rows.innerHTML = result.matches.map(item => {
      const fanout = item.model === 'target_fanout';
      return `<tr><td>${fanout ? '单源多目标' : '多源交叉印证'}</td><td>${fmt(item.bucket)}</td>
        <td>${esc(item.src_ip)}</td><td>${esc(item.dst_ip || '—')}</td><td>${esc(item.alert_count)}</td>
        <td>${esc(item.evidence_count)} 个${fanout ? '不同目标' : '不同数据源'}</td></tr>`;
    }).join('') || socEmpty(6);
    status.textContent = `分析了 ${result.sample_size} 条告警，显示 ${result.matches.length} 条线索。`
      + (result.sample_limited ? '告警过多，按最新记录取样。' : '')
      + (result.results_limited ? '结果仅显示前 50 条。' : '');
  } catch (error) {
    status.textContent = error.message;
  } finally {
    button.disabled = false;
  }
});

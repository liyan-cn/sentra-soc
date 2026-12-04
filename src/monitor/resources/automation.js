'use strict';

const automationNavAnchor = document.querySelector('.nav-external');
automationNavAnchor.insertAdjacentHTML('beforebegin', `
  <button class="nav-item" data-view="discovery"><i>⌁</i><span class="nav-label">设备接入</span></button>
  <button class="nav-item" data-view="playbooks"><i>▷</i><span class="nav-label">自动化剧本</span></button>`);

document.querySelector('main').insertAdjacentHTML('beforeend', `
  <section id="discovery" class="view">
    <div class="mode-banner">请先在「采集设置」确认 Syslog 来源。确认后进入观察模式，只记录事件。</div>
    <div id="discoverySummary" class="automation-summary"></div>
    <article class="panel"><div class="panel-head"><h2>已配置 Syslog 来源</h2><button class="secondary" data-view="logInputs">打开采集设置</button></div>
      <div class="table-wrap"><table><thead><tr><th>来源 IP</th><th>状态</th><th>识别结果</th><th>置信度</th><th>解析成功率</th><th>字段完整率</th><th>样本</th><th>操作</th></tr></thead><tbody id="discoveryRows"></tbody></table></div>
    </article>
  </section>
  <section id="playbooks" class="view">
    <div class="mode-banner">事件入库、生成告警或资产上下线时可按条件通知。通知使用「通知设置」中已启用的渠道。回放和预览只读。</div>
    <div id="playbookSummary" class="automation-summary"></div>
    <article class="panel playbook-list"><div class="panel-head"><h2>剧本列表</h2><div class="row-actions"><button id="newPlaybook">新建剧本</button></div></div>
      <div class="playbook-toolbar"><label>通知剧本模板<select id="notificationPlaybookTemplate"><option value="event">严重安全事件</option><option value="highRisk">高危攻击处置</option><option value="alert">安全告警</option><option value="asset">资产上线</option><option value="vm">虚拟机上线</option><option value="offline">设备离线</option><option value="recovery">VMware 恢复结果</option></select></label><button id="newNotificationPlaybook" class="secondary">使用模板</button></div>
      <div class="table-wrap"><table><thead><tr><th>名称</th><th>ID</th><th>触发条件</th><th>状态</th><th>优先级</th><th>版本</th><th>更新时间</th><th>操作</th></tr></thead><tbody id="playbookRows"></tbody></table></div>
    </article>
    <div id="playbookEditor" class="automation-editor hidden">
      <h2>剧本定义</h2>
      <p class="quality-note">先预览命中范围，把 enabled 改为 true 并保存后启用。</p>
      <details id="playbookFields" class="quality-note"><summary>添加日志匹配条件</summary>
        <p>多个条件需同时满足。“是列表中任一值”可在同一条件下填写多个值。自定义解析字段可从事件详情的解析字段中选取。</p>
        <div class="playbook-field-grid">
          <label>字段 <select id="playbookField"></select></label>
          <label id="playbookCustomFieldLabel" hidden>实际字段路径 <input id="playbookCustomField" placeholder="attributes.product"></label>
          <label>运算符 <select id="playbookOperator"></select></label>
          <label>条件值 <input id="playbookFieldValue"></label>
          <button id="addPlaybookFilter" class="secondary">加入条件</button>
        </div>
        <p id="playbookFieldHint" aria-live="polite"></p>
      </details>
      <details class="quality-note"><summary>其他触发类型的字段</summary><p>资产可用 asset_type、name、site 和 src_network；资产上线可用 transition（initial 首次上线，recovered 恢复上线）。VMware 恢复可用 result。拟自动封禁可用 location_city。</p><p>日志通知可用 notification_group 设置合并范围，device_decision 按采集设备和策略判定合并，默认按来源、源 IP 和分类合并。同一事件同时匹配两个通知剧本时，优先告警剧本。</p></details>
      <textarea id="playbookJson" spellcheck="false"></textarea>
      <div class="editor-actions"><button id="savePlaybook">保存</button><button id="replayPlaybook" class="secondary">回放 / 预览</button><button id="closePlaybookEditor" class="secondary">关闭</button></div>
      <div id="replayResult" class="replay-result hidden"></div>
    </div>
  </section>
  <dialog id="deviceConfirmDialog" class="automation-dialog">
    <form id="deviceConfirmForm" method="dialog">
      <div class="dialog-head"><h2>配置 Syslog 来源</h2><button type="button" class="dialog-close" data-device-dialog-close aria-label="关闭">×</button></div>
      <p class="quality-note">请选择与设备匹配的厂商和产品类型。列表中没有时，再选择“其他”并手动填写。</p>
      <p id="deviceConfirmSource" class="quality-note"></p>
      <label>设备类型<select id="deviceParserSelect" required></select></label>
      <label id="deviceCustomTypeField">设备显示名称<input id="deviceCustomType" maxlength="80" placeholder="例如：某厂商下一代防火墙"></label>
      <label>确认依据<textarea id="deviceConfirmReason" maxlength="500" required placeholder="例如：已核对设备型号和日志样本"></textarea></label>
      <div class="editor-actions"><button type="submit">确认并进入观察模式</button><button type="button" class="secondary" data-device-dialog-close>取消</button></div>
    </form>
  </dialog>`);

viewText.discovery = ['设备接入', '查看已配置的 Syslog 来源并完成观察期验证'];
viewText.playbooks = ['自动化剧本', '通过历史回放、安全校验和审计实现低风险自动化'];

const percent = value => `${Math.round(Number(value || 0) * 100)}%`;
const meter = value => `<span class="quality-meter ${Number(value)<.75?'low':''}" style="--quality:${percent(value)}"><i></i><b>${percent(value)}</b></span>`;
const statusLabel = value => ({pending:'待确认',observing:'观察中',active:'已启用',ignored:'已忽略',error:'异常'})[value] || value;

async function loadDiscovery(){
  ensureListControls('discovered-devices','#discoveryRows',[{name:'q',label:'来源 IP / 识别结果'},{name:'source_ip',label:'来源 IP'},{name:'status',label:'状态',type:'select',options:[['pending','待确认'],['observing','观察中'],['active','已启用'],['ignored','已忽略']]},{name:'parser',label:'解析器'},{name:'date_from',label:'开始日期',type:'date'},{name:'date_to',label:'结束日期',type:'date'}]);
  const rows = await listApi('discovered-devices','/api/v1/discovered-devices');
  const count = status => rows.filter(row => row.status === status).length;
  $('#discoverySummary').innerHTML = [['已配置来源',rows.length],['异常',count('error')],['观察中',count('observing')],['正式启用',count('active')]].map(x=>`<div><span>${x[0]}</span><b>${x[1]}</b></div>`).join('');
  $('#discoveryRows').innerHTML = rows.length ? rows.map(row => `<tr><td><b>${esc(row.source_ip)}</b><div class="quality-note">${fmt(row.last_seen_at)}</div></td><td>${badge(statusLabel(row.status))}</td><td>${esc(row.name||row.source||'未识别')}<div class="quality-note">${esc(row.parser||'等待人工选择')}</div></td><td>${meter(row.confidence)}</td><td>${meter(row.parse_success_rate)}</td><td>${meter(row.field_completeness)}</td><td>${row.parsed_count}/${row.candidate_count}<div class="quality-note">共抽样 ${row.sample_count}</div></td><td><div class="row-actions">${row.status==='observing'?`<button data-device-promote="${esc(row.id)}">正式启用</button>`:''}${row.status==='active'?`<button class="secondary" data-device-observe="${esc(row.id)}">退回观察</button>`:''}</div></td></tr>`).join('') : empty(8,'尚无已配置的 Syslog 来源，请先到采集设置确认');
}

let pendingDeviceConfirmId='';
async function confirmDevice(row){
  if(!requireToken()) return;
  const parsers = await api('/api/v1/device-parsers');
  pendingDeviceConfirmId=row.id;
  const select=$('#deviceParserSelect');
  select.innerHTML='<option value="">请选择设备类型</option>'+parsers
    .map(x=>`<option value="${esc(x.parser)}">${esc(x.label)}</option>`).join('')+
    '<option value="__other__">其他（手动输入）</option>';
  select.value = parsers.some(item => item.parser === row.parser) ? row.parser : '';
  $('#deviceConfirmSource').textContent = row.source_ip + ' · ' + row.log_glob;
  $('#deviceCustomType').value = row.name || '';
  $('#deviceCustomType').required = false;
  $('#deviceConfirmReason').value='';
  $('#deviceConfirmDialog').showModal();
}
function closeDeviceConfirm(){
  pendingDeviceConfirmId='';
  $('#deviceConfirmDialog').close();
}
$('#deviceParserSelect').addEventListener('change',event=>{
  const custom=event.target.value==='__other__';
  $('#deviceCustomType').required=custom;
  if(custom) $('#deviceCustomType').focus();
});
$('#deviceConfirmForm').addEventListener('submit',async event=>{
  event.preventDefault();
  if(!pendingDeviceConfirmId) return;
  const selected=$('#deviceParserSelect').value;
  const customType=$('#deviceCustomType').value.trim();
  const reason=$('#deviceConfirmReason').value.trim();
  if(!selected||!reason||(selected==='__other__'&&!customType)) return;
  const parser=selected==='__other__'?'cef_security':selected;
  const body={parser,reason};
  if(customType) body.device_name=customType;
  try {
    await api(`/api/v1/discovered-devices/${encodeURIComponent(pendingDeviceConfirmId)}/confirm`,{method:'POST',body:JSON.stringify(body)});
    closeDeviceConfirm();
    show('采集设置已保存，可在「设备接入」查看观察状态');
    if (state.view === 'logInputs') await loadSyslogCandidates();
  } catch(error) {
    show(error.message,true);
  }
});
document.querySelectorAll('[data-device-dialog-close]').forEach(button=>button.addEventListener('click',closeDeviceConfirm));
async function changeDeviceMode(id,operation){
  if(!requireToken()) return;
  const reason=prompt(operation==='promote'?'请输入观察期验证结论：':'请输入退回观察模式的原因：'); if(!reason) return;
  await api(`/api/v1/discovered-devices/${encodeURIComponent(id)}/${operation}`,{method:'POST',body:JSON.stringify({reason})});
  show(operation==='promote'?'设备已正式启用策略和剧本':'设备已退回观察模式'); loadDiscovery();
}

const playbookTemplate = {id:'close-known-benign',name:'已确认低风险事件自动关闭',enabled:false,priority:100,trigger:'review_created',match:{decision:'MANUAL_REVIEW',source:'DPTECH_WAF',category_regex:'health.?check',severity:'low',count_lte:20},actions:[{type:'close_review',reason:'已确认的低风险事件，由剧本自动关闭'}]};
const notificationPlaybookTemplates = {
  event:['notify-security-event','严重安全事件通知','event_received',{severity:['critical']}],
  highRisk:['notify-high-risk-attack','高危攻击处置通知','event_received',{severity:'high',decision:['MANUAL_REVIEW','BLOCK','NOTIFY']}],
  alert:['notify-security-alert','高风险告警通知','alert_created',{severity:['high','critical']}],
  asset:['notify-asset-online','资产上线通知','asset_online',{transition:['initial','recovered']}],
  vm:['notify-vm-online','虚拟机上线通知','asset_online',{asset_type:['virtual','vm'],transition:['initial','recovered']}],
  offline:['notify-asset-offline','设备离线通知','asset_offline',{}],
  recovery:['notify-vmware-recovery','VMware 自动恢复结果通知','vmware_recovery_finished',{result:['RESET_OK','START_OK','FAILED']}],
};
const playbookTriggerLabels = {
  event_received:'事件入库', alert_created:'生成告警', asset_online:'资产确认上线', asset_offline:'设备确认离线', vmware_recovery_finished:'VMware 恢复完成',
  review_created:'生成研判单', whitelist_alert_created:'白名单命中并生成告警', block_proposed:'拟自动封禁',
};
let playbookCache=[];
let logFieldCatalog;
async function loadPlaybookFieldPicker() {
  if (!logFieldCatalog) logFieldCatalog = await api('/api/v1/playbooks/fields');
  const field = $('#playbookField');
  if (!field.options.length) {
    field.innerHTML = logFieldCatalog.fields.map(item =>
      `<option value="${esc(item.field)}">${esc(item.label)} · ${esc(item.field)}</option>`).join('');
    refreshPlaybookOperator();
  }
}
function selectedPlaybookField() {
  return logFieldCatalog.fields.find(item => item.field === $('#playbookField').value);
}
function refreshPlaybookOperator() {
  const field = selectedPlaybookField();
  $('#playbookCustomFieldLabel').hidden = field.field !== 'attributes.*';
  $('#playbookOperator').innerHTML = field.operators.map(op =>
    `<option value="${op}">${esc(logFieldCatalog.operators[op])}</option>`).join('');
  refreshPlaybookExample();
}
function refreshPlaybookExample() {
  const field = selectedPlaybookField();
  const op = $('#playbookOperator').value;
  const example = op === 'cidr' ? '192.0.2.0/24' : op === 'exists' ? true :
    op === 'in' ? JSON.stringify([field.example]) : field.example;
  $('#playbookFieldValue').value = '';
  $('#playbookFieldValue').placeholder = String(example);
  $('#playbookFieldHint').textContent = op === 'in' ? '列表使用 JSON 格式，例如 ["high","critical"]。' :
    field.kind === 'time' && op !== 'exists' ? '时间需带时区，例如 2026-12-03T00:00:00+08:00。' :
    op === 'exists' ? 'true 表示有值，false 表示缺少值。' : '';
}
async function appendPlaybookFilter() {
  await loadPlaybookFieldPicker();
  const editor = $('#playbookJson');
  let definition;
  try { definition = JSON.parse(editor.value); }
  catch { throw new Error('请先修正剧本 JSON 格式'); }
  if (!logFieldCatalog.triggers.includes(definition.trigger || 'review_created')) throw new Error('当前触发类型不支持日志字段条件');
  const selected = selectedPlaybookField();
  const field = selected.field === 'attributes.*' ? $('#playbookCustomField').value.trim() : selected.field;
  if (!field) throw new Error('请填写实际字段路径');
  const op = $('#playbookOperator').value;
  const raw = $('#playbookFieldValue').value.trim();
  if (!raw) throw new Error('请填写条件值');
  let value = raw;
  if (['in','exists'].includes(op) || selected.kind === 'number' || ['gte','lte'].includes(op) && selected.kind === 'attribute') {
    try { value = JSON.parse(raw); }
    catch { throw new Error('请检查数字、列表或 true / false 的格式'); }
  } else if (selected.kind === 'attribute' && op === 'eq') {
    try { value = JSON.parse(raw); } catch { /* plain text */ }
  }
  definition.match ??= {};
  definition.match.filters ??= [];
  definition.match.filters.push({field,op,value});
  editor.value = JSON.stringify(definition, null, 2);
  $('#replayResult').classList.add('hidden');
  show('已加入条件，可以回放预览');
}
async function loadPlaybooks(){
  ensureListControls('playbooks','#playbookRows',[{name:'q',label:'名称 / ID'},{name:'enabled',label:'状态',type:'select',options:[['1','已启用'],['0','已停用']]}]);
  const [rows,status] = await Promise.all([listApi('playbooks','/api/v1/playbooks'),api('/api/v1/playbooks/status')]); playbookCache=rows;
  $('#playbookSummary').innerHTML=[['剧本总数',rows.length],['已启用',rows.filter(x=>x.enabled).length],['执行版本',status.version||'--']].map(x=>`<div><span>${x[0]}</span><b>${esc(x[1])}</b></div>`).join('');
  $('#playbookRows').innerHTML=rows.length?rows.map(row=>`<tr><td>${esc(row.name)}</td><td>${esc(row.id)}</td><td>${esc(playbookTriggerLabels[row.definition?.trigger] || '生成研判单')}</td><td>${badge(row.enabled?'enabled':'disabled')}</td><td>${row.priority}</td><td>v${row.version}</td><td>${fmt(row.updated_at)}</td><td><div class="row-actions"><button data-playbook-edit="${esc(row.id)}">编辑</button><button class="secondary" data-playbook-replay="${esc(row.id)}">回放 / 预览</button></div></td></tr>`).join(''):empty(8,'尚未创建 Web 托管剧本');
}
function openPlaybook(definition) {
  $('#playbookJson').value = JSON.stringify(definition, null, 2);
  const editor = $('#playbookEditor');
  editor.classList.remove('hidden');
  $('#replayResult').classList.add('hidden');
  $('#playbookFields').open = false;
  editor.scrollIntoView({block: 'center'});
  $('#playbookJson').focus({preventScroll: true});
}
async function savePlaybook(){if(!requireToken())return;let definition;try{definition=JSON.parse($('#playbookJson').value)}catch(e){show('剧本 JSON 格式错误',true);return}const reason=prompt('请输入本次剧本变更原因：');if(!reason)return;await api(`/api/v1/playbooks/${encodeURIComponent(definition.id)}`,{method:'PUT',body:JSON.stringify({definition,reason})});show('剧本已保存，采集器将自动热加载');loadPlaybooks()}
async function replayDefinition(definition) {
  if (!requireToken()) return;
  const result = await api('/api/v1/playbooks/replay',{method:'POST',body:JSON.stringify({definition,limit:10000})});
  const target = $('#replayResult');
  const asset = result.preview === 'asset_inventory';
  const title = asset ? '当前受监控资产匹配预览' : result.preview === 'vmware_results' ? 'VMware 恢复结果只读回放' : '历史事件只读回放';
  const samples = (result.samples || []).slice(0, 8).map(row => [
    fmt(row.time || row.updated_at || row.last_checked_at), row.device_id || row.name || row.source,
    row.src_ip ? `${row.src_ip} → ${row.dst_ip || '未知目标'}` : row.ip, row.category, row.decision || row.result,
  ].filter(Boolean).join(' · '));
  target.textContent = [title, `检查 ${result.scanned} 条 · 命中 ${result.matched} 条 · 匹配率 ${percent(result.match_rate)}`,
    asset ? '实际发送以探测确认状态变化为准。' : '回放不会发送通知。', ...samples].join('\n');
  target.classList.remove('hidden');
}
async function replayById(id) {
  const row = playbookCache.find(item => item.id === id);
  if (!row) throw new Error('剧本列表已更新，请刷新后重试');
  openPlaybook(row.definition);
  await replayDefinition(row.definition);
}

loaders.discovery=loadDiscovery; loaders.playbooks=loadPlaybooks;
document.addEventListener('click',event=>{const b=event.target.closest('button');if(!b)return;if(b.dataset.devicePromote)changeDeviceMode(b.dataset.devicePromote,'promote').catch(e=>show(e.message,true));if(b.dataset.deviceObserve)changeDeviceMode(b.dataset.deviceObserve,'observe').catch(e=>show(e.message,true));if(b.dataset.playbookEdit){const row=playbookCache.find(x=>x.id===b.dataset.playbookEdit);if(row)openPlaybook(row.definition)}if(b.dataset.playbookReplay)replayById(b.dataset.playbookReplay).catch(e=>show(e.message,true))});
$('#newPlaybook').addEventListener('click',()=>openPlaybook(playbookTemplate));
$('#newPlaybook').insertAdjacentHTML('beforebegin','<button id="regionalReviewTemplate" class="secondary">区域封禁复核模板</button>');
$('#regionalReviewTemplate').addEventListener('click', () => {
  const saved = playbookCache.find(row => row.id === 'review-block-chengdu');
  openPlaybook(saved?.definition || {id:'review-block-chengdu', name:'成都源 IP 封禁转人工研判', enabled:false,
    priority:120, trigger:'block_proposed', match:{location_city:['成都','Chengdu']},
    actions:[{type:'require_review',reason:'成都源 IP 命中封禁条件，转人工研判'}]});
});
$('#newNotificationPlaybook').addEventListener('click', () => {
  const selected = $('#notificationPlaybookTemplate').value;
  const [id, name, trigger, match] = notificationPlaybookTemplates[selected];
  const saved = playbookCache.find(row => row.id === id);
  openPlaybook(saved?.definition || {
    id, name, enabled:false, priority:selected==='vm'?110:100, trigger, match,
    ...(selected==='highRisk'?{notification_group:'device_decision'}:{}),
    actions:[{type:'notify',reason:name}],
  });
});
$('#savePlaybook').addEventListener('click',()=>savePlaybook().catch(e=>show(e.message,true)));
$('#replayPlaybook').addEventListener('click',()=>{try{replayDefinition(JSON.parse($('#playbookJson').value)).catch(e=>show(e.message,true))}catch(e){show('剧本 JSON 格式错误',true)}});
$('#closePlaybookEditor').addEventListener('click',()=>$('#playbookEditor').classList.add('hidden'));
$('#playbookFields').addEventListener('toggle', event => {
  if (event.target.open) loadPlaybookFieldPicker().catch(error => show(error.message, true));
});
$('#playbookField').addEventListener('change', refreshPlaybookOperator);
$('#playbookOperator').addEventListener('change', refreshPlaybookExample);
$('#addPlaybookFilter').addEventListener('click', () => appendPlaybookFilter().catch(error => show(error.message, true)));

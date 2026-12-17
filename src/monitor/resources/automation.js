'use strict';

const automationNavAnchor = document.querySelector('.nav-external');
automationNavAnchor.insertAdjacentHTML('beforebegin', `
  <button class="nav-item" data-view="discovery"><i>⌁</i><span class="nav-label">设备接入</span></button>
  <button class="nav-item" data-view="playbooks"><i>▷</i><span class="nav-label">自动化剧本</span></button>`);

document.querySelector('main').insertAdjacentHTML('beforeend', `
  <section id="discovery" class="view">
    <article class="panel access-panel">
      <div class="panel-head"><h2>采集设备清单 <span id="fleetTotal"></span></h2>
        <div class="row-actions"><button type="button" class="secondary" data-view="logInputs">采集设置</button><button type="button" id="fleetNew" hidden>新增采集源</button></div>
      </div>
      <div class="access-filter">
        <label>设备、IP 或解析器<input type="search" id="fleetSearch" placeholder="搜索设备名称、来源 IP 或解析器"></label>
        <label>接入方式<select id="fleetOrigin"><option value="">全部来源</option><option value="server">服务器配置</option><option value="web">手工新增</option><option value="discovered">自动发现</option></select></label>
        <label>运行模式<select id="fleetMode"><option value="">全部模式</option><option value="active">正式启用</option><option value="observing">观察中</option><option value="vpn">VPN 审计</option><option value="error">异常</option></select></label>
        <button type="button" id="fleetReset" class="secondary">重置</button>
      </div>
      <div class="access-table" role="table" aria-label="采集设备">
        <div class="access-row access-head" role="row"><div role="columnheader">设备名称 / 来源 IP</div><div role="columnheader">接入方式 / 解析器</div><div role="columnheader">采集状态</div><div role="columnheader">运行模式</div><div role="columnheader">日志 / 事件</div><div role="columnheader">成功率 / 完整率</div><div role="columnheader">最近读取</div><div role="columnheader">操作</div></div>
        <div id="discoveryRows" role="rowgroup"></div>
      </div>
      <div class="access-foot"><span id="fleetHint" role="status"></span><div class="row-actions"><button id="fleetPrev" class="secondary">上一页</button><span id="fleetPage"></span><button id="fleetNext" class="secondary">下一页</button></div></div>
    </article>
    <details class="access-info"><summary>统计口径与运行模式</summary>
      <p>日志与事件按当前小时及前 23 个整点时段统计。日志是读取行数，事件是识别并入库的安全事件。最近读取为采集器记录的处理时间。VPN 使用专用会话解析。</p>
      <p>成功率为解析成功数占候选日志的比例，正常过滤的日志不计入分母。完整率统计来源 IP、目的 IP、分类、时间四个字段。解析测试不会入库或执行剧本。</p>
      <p>观察模式继续记录事件，暂停自动处置。正式启用后，满足规则的事件可以触发通知和封禁。接入方式只说明配置来源。</p>
    </details>
    <dialog class="soc-dialog" id="accessDialog"><div class="dialog-head"><h2 id="accessTitle">解析测试</h2><button type="button" data-close-dialog="accessDialog">关闭</button></div><div id="accessContent"></div></dialog>
  </section>
  <section id="playbooks" class="view">
    <div class="mode-banner">事件入库、生成告警或资产上下线时可按条件通知。通知使用「通知设置」中已启用的渠道。回放和预览只读。</div>
    <div id="playbookSummary" class="automation-summary"></div>
    <article class="panel playbook-list"><div class="panel-head"><h2>剧本列表</h2><div class="row-actions"><button id="newPlaybook">新建剧本</button></div></div>
      <div class="playbook-toolbar"><label>剧本模板<select id="notificationPlaybookTemplate"><option value="event">严重安全事件</option><option value="block">非成都高频攻击封禁（BLOCK）</option><option value="highRisk">高危攻击处置</option><option value="alert">安全告警</option><option value="asset">资产上线</option><option value="vm">虚拟机上线</option><option value="offline">设备离线</option><option value="recovery">VMware 恢复结果</option></select></label><button id="newNotificationPlaybook" class="secondary">使用模板</button></div>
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
      <div id="blockDescriptionBox" hidden>
        <label>封禁备注（同步至防火墙）<input id="blockDescription" maxlength="63" placeholder="SOC_AUTO_180s_500" autocomplete="off"></label>
        <small>限 1–63 位英文字母、数字、下划线或连字符。中文处置原因请填入 reason。</small>
      </div>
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

viewText.discovery = ['设备接入', '统一管理安全日志和 VPN 审计，核对解析质量与运行模式'];
viewText.playbooks = ['自动化剧本', '通过历史回放、安全校验和审计实现低风险自动化'];

const percent = value => `${Math.round(Number(value || 0) * 100)}%`;
const meter = value => `<span class="quality-meter ${Number(value)<.75?'low':''}" style="--quality:${percent(value)}"><i></i><b>${percent(value)}</b></span>`;
const statusLabel = value => ({pending:'待确认',observing:'观察中',active:'已启用',ignored:'已忽略',error:'异常'})[value] || value;

const sourceOrigins={web:'手工新增',server:'服务器配置',discovered:'自动发现'};
const sourceModes={observing:'观察中',active:'正式启用',vpn:'VPN 审计',error:'异常'};
const fleetState={items:[],page:1,admin:false,version:0};
function parserTitle(key){return fleetState.parserLabels?.[key]||key}
function qualityText(q){
  if(!q)return '正在抽样…';
  if(q.error)return esc(q.error);
  if(!q.sample_count)return '暂无可用样本';
  if(q.vpn_matches!==undefined)return '会话匹配 '+q.vpn_matches+' 行';
  if(!q.candidate_count)return q.audit_count?'识别审计 '+q.audit_count+' 行':'未识别攻击或审计';
  return percent(q.parse_success_rate)+' / '+percent(q.field_completeness);
}
function deviceLine(row,i){
  const label={ready:'就绪',running:'采集中',ok:'正常',waiting:'等待启动',stale:'心跳过期',error:'异常',degraded:'异常'}[row.status]||row.status;
  const cell=(title,html)=>`<div role="cell" data-field="${title}">${html}</div>`;
  const mode=row.mode==='active'?'退回观察':'正式启用';
  const button=(op,title,cls='secondary')=>`<button type="button" class="${cls}" data-source-op="${op}">${title}</button>`;
  const time=row.seen?fmt(row.seen):'暂无记录';
  return `<div role="row" class="access-row" data-source-index="${i}">
    ${cell('设备 / 来源 IP',`<b>${esc(row.name)}</b><small>${esc(row.source_ip||'未配置 IP')}</small>`)}
    ${cell('接入方式 / 解析器',`${sourceOrigins[row.origin]}<small>${esc(parserTitle(row.parser))}</small>`)}
    ${cell('采集状态',`<span class="access-health ${['ok','ready','running'].includes(row.status)?'healthy':''}">${esc(label)}</span>`)}
    ${cell('运行模式',`<span class="badge ${row.mode==='active'?'ok':''}">${esc(sourceModes[row.mode]||row.mode)}</span>`)}
    ${cell('日志 / 事件',`${row.lines.toLocaleString('zh-CN')}<small>${row.events===null?'会话审计':row.events.toLocaleString('zh-CN')+' 条事件'}</small>${row.events===null?'':button('audit','分类统计','secondary audit-link')}`)}
    ${cell('成功率 / 完整率',`<span data-quality>${qualityText(row.quality)}</span>`)}
    ${cell('最近读取',esc(time))}
    ${cell('操作',`<div class="access-actions">${button('test','解析测试')}${row.can_switch?button('switch',mode,row.mode==='active'?'secondary':''):''}${fleetState.admin?button('edit','编辑')+button('remove','移除','danger'):''}</div>`)}
  </div>`;
}
async function fleetSamples(rows){
  const query=new URLSearchParams();
  rows.forEach(r=>query.append('id',r.id));
  return api('/api/v1/log-inputs/quality?'+query);
}
function renderFleet(){
  const version=++fleetState.version;
  const term=$('#fleetSearch').value.trim().toLowerCase();
  const origin=$('#fleetOrigin').value,mode=$('#fleetMode').value;
  const rows=fleetState.items.filter(r=>(!origin||origin===r.origin)&&(!mode||mode===r.mode)&&
    [r.name,r.source_ip,r.parser,parserTitle(r.parser)].join(' ').toLowerCase().includes(term));
  const pages=Math.max(1,Math.ceil(rows.length/25));
  const page=fleetState.page=Math.max(1,Math.min(fleetState.page,pages));
  const visible=rows.slice((page-1)*25,page*25);
  $('#fleetTotal').textContent=rows.length+' 条配置';
  $('#fleetPrev').disabled=page===1;
  $('#fleetNext').disabled=page===pages;
  $('#fleetPage').textContent=page+' / '+pages;
  $('#fleetHint').textContent='近 24 个整点时段 · 已读日志与安全事件分开统计';
  $('#discoveryRows').innerHTML=visible.map(r=>deviceLine(r,fleetState.items.indexOf(r))).join('')||'<p class="empty">暂无匹配的采集配置</p>';
  const remaining=visible.filter(r=>!r.quality);
  if(!remaining.length)return;
  fleetSamples(remaining).then(result=>{
    if(version!==fleetState.version)return;
    for(const row of remaining){
      row.quality=result[row.id]||{error:'配置已变更'};
      const el=$('#discoveryRows [data-source-index="'+fleetState.items.indexOf(row)+'"] [data-quality]');
      if(el)el.innerHTML=qualityText(row.quality);
    }
  }).catch(()=>{
    if(version===fleetState.version)for(const el of document.querySelectorAll('#discoveryRows [data-quality]'))
      if(el.textContent==='正在抽样…')el.textContent='抽样失败';
  });
}
async function loadDiscovery(){
  const data=await api('/api/v1/log-inputs/fleet');
  fleetState.items=data.items;
  fleetState.auditLabels=data.audit_labels||{};
  fleetState.parserLabels=data.parser_labels||{};
  fleetState.admin=data.admin;
  $('#fleetNew').hidden=!data.admin;
  renderFleet();
}
for(const id of ['fleetSearch','fleetOrigin','fleetMode'])$('#'+id).addEventListener('input',()=>{fleetState.page=1;renderFleet()});
$('#fleetReset').onclick=()=>{for(const id of ['fleetSearch','fleetOrigin','fleetMode'])$('#'+id).value='';fleetState.page=1;renderFleet()};
$('#fleetPrev').onclick=()=>{fleetState.page--;renderFleet()};
$('#fleetNext').onclick=()=>{fleetState.page++;renderFleet()};
$('#fleetNew').onclick=async()=>{
  try{
    const data=await api('/api/v1/log-inputs');
    logRegistrationRoots=data.registration_roots;
    await editSourceDraft(null);
  }catch(e){show(e.message,true)}
};
$('#discoveryRows').addEventListener('click',async event=>{
  const button=event.target.closest('[data-source-op]');
  if(!button)return;
  const row=fleetState.items[Number(button.closest('[data-source-index]').dataset.sourceIndex)];
  const op=button.dataset.sourceOp;
  const path='/api/v1/log-inputs/devices/'+encodeURIComponent(row.id);
  const label=row.name+' · '+(row.source_ip||row.parser)+' · '+parserTitle(row.parser);
  button.disabled=true;
  try{
    if(op==='audit'){
      $('#accessTitle').textContent='近 24 小时分类统计';
      const lines=[label,'安全事件 '+row.events+' 条'];
      for(const part of row.audit||[])lines.push((fleetState.auditLabels[part.kind]||part.kind)+' · '+part.lines+' 行 · 最近读取 '+fmt(part.seen));
      if(!row.audit?.length)lines.push('暂无分类记录');
      lines.push('按采集小时统计，从升级后开始累计。普通审计日志不触发封禁。');
      $('#accessContent').innerHTML=lines.map(line=>'<p>'+esc(line)+'</p>').join('');
      $('#accessDialog').showModal();
    }else if(op==='switch'){
      const promote=row.mode==='observing';
      if(row.origin==='discovered')return await changeDeviceMode(row.id.slice('discovery:'.length),promote?'promote':'observe');
      const reason=prompt(label+'\n'+(promote?'正式启用后可触发通知和自动封禁。请输入验证结论':'暂停后续自动处置，继续采集。请输入退回原因'));
      if(!reason?.trim())return;
      await api(path+'/mode',{method:'POST',body:JSON.stringify({mode:promote?'active':'observing',reason})});
      show(promote?'已正式启用，后续事件按策略和剧本处理':'已退回观察模式');
      await loadDiscovery();
    }else if(op==='remove'){
      if(!confirm('确认移除 '+label+' 并停止后续采集？已有日志将保留。'))return;
      await api(path,{method:'DELETE'});
      show('已移除采集配置，历史日志已保留');
      await loadDiscovery();
    }else if(op==='edit'){
      const device=(await api('/api/v1/log-inputs')).devices.find(d=>d.id===row.id);
      if(!device)throw Error('采集配置已变更，请刷新');
      $('#accessTitle').textContent='编辑采集配置';
      $('#accessContent').innerHTML=renderLogDevice(device);
      $('#accessDialog').showModal();
    }else if(op==='test'){
      const q=(await fleetSamples([row]))[row.id];
      if(!q||q.error)throw Error(q?.error||'配置已变更，请刷新');
      row.quality=q;
      renderFleet();
      $('#accessTitle').textContent='解析测试';
      const lines=[label,'本次抽样 '+q.sample_count+' 行'];
      if(q.vpn_matches!==undefined)lines.push('匹配 VPN 登录、退出或账号活动 '+q.vpn_matches+' 行');
      else{
        lines.push('安全事件 '+q.parsed_count+' 行，分类审计 '+(q.audit_count||0)+' 行，解析失败 '+q.failed+' 行');
        for(const [k,n] of Object.entries(q.audit||{}))lines.push((fleetState.auditLabels[k]||k)+' · '+n+' 行');
        if(q.candidate_count)lines.push('成功率 '+percent(q.parse_success_rate)+'，字段完整率 '+percent(q.field_completeness));
        else if(q.audit_count)lines.push('样本中有审计记录，未发现攻击事件。');
        else lines.push(q.sample_count?'样本类型尚未识别，请核对日志类别和解析器。':'暂无可用样本，请核对采集路径和日志写入。');
      }
      lines.push('测试仅抽样，不写入事件或执行剧本。');
      $('#accessContent').innerHTML=lines.map(line=>'<p>'+esc(line)+'</p>').join('');
      $('#accessDialog').showModal();
    }
  }catch(e){show(e.message,true)}finally{button.disabled=false}
});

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
  const reason=prompt(operation==='promote'?'正式启用后可触发通知和自动封禁。请输入观察期验证结论：':'请输入退回观察模式的原因：'); if(!reason) return;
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
  recovery:['notify-vmware-recovery','VMware 自动恢复结果通知','vmware_recovery_finished',{result:['RESET_OK','HARD_RESET_OK','START_OK','FAILED']}],
};
const playbookTriggerLabels = {
  event_block:'事件自动封禁', event_received:'事件入库', alert_created:'生成告警', asset_online:'资产确认上线', asset_offline:'设备确认离线', vmware_recovery_finished:'VMware 恢复完成',
  risk_feed:'实时风险展示过滤', review_created:'生成研判单', whitelist_alert_created:'白名单命中并生成告警', internal_whitelist_alert:'内网／保留地址与有效白名单双向访问', block_proposed:'拟自动封禁',
  block_decided:'封禁判定后同步设备',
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
function syncBlockDescription() {
  let definition;
  try { definition=JSON.parse($('#playbookJson').value); } catch { definition=null; }
  const action=Array.isArray(definition?.actions) && definition.actions.find(x=>x?.type==='BLOCK');
  $('#blockDescriptionBox').hidden=!action;
  $('#blockDescription').value=action ? action.description ?? 'SOC_playbook' : '';
}
$('#playbookJson').addEventListener('input',syncBlockDescription);
$('#blockDescription').addEventListener('input',event=>{
  const json=$('#playbookJson');
  const definition=JSON.parse(json.value);
  definition.actions.find(x=>x.type==='BLOCK').description=event.target.value;
  json.value=JSON.stringify(definition,null,2);
});
function openPlaybook(definition) {
  $('#playbookJson').value = JSON.stringify(definition, null, 2);
  syncBlockDescription();
  const editor = $('#playbookEditor');
  editor.classList.remove('hidden');
  $('#replayResult').classList.add('hidden');
  $('#playbookFields').open = false;
  editor.scrollIntoView({block: 'center'});
  $('#playbookJson').focus({preventScroll: true});
}
async function savePlaybook(){if(!requireToken())return;let definition;try{definition=JSON.parse($('#playbookJson').value)}catch(e){show('剧本 JSON 格式错误',true);return}if(definition.enabled&&definition.actions?.some(a=>a.type==='BLOCK')&&!confirm('启用后，新事件命中规则将自动提交源 IP 封禁。已开启真实下发时会修改防火墙。确认保存？'))return;const reason=prompt('请输入本次剧本变更原因：');if(!reason)return;await api(`/api/v1/playbooks/${encodeURIComponent(definition.id)}`,{method:'PUT',body:JSON.stringify({definition,reason})});show('剧本已保存，采集器将自动热加载');loadPlaybooks()}
async function replayDefinition(definition) {
  if (!requireToken()) return;
  const result = await api('/api/v1/playbooks/replay',{method:'POST',body:JSON.stringify({definition,limit:10000})});
  const target = $('#replayResult');
  const asset = result.preview === 'asset_inventory';
  const title = asset ? '当前受监控资产匹配预览' : result.preview === 'vmware_results' ? 'VMware 恢复结果只读回放' : '历史事件只读回放';
  const samples = (result.samples || []).slice(0, 8).map(row => [
    fmt(row.time || row.updated_at || row.last_checked_at), row.device_id || row.name || row.source,
    row.src_ip ? `${row.src_ip} → ${row.dst_ip || '未知目标'}` : row.ip, row.category, definition.trigger==="event_block" ? "窗口命中 "+row.window_count+" 次" : "", row.decision || row.result,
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
$('#newPlaybook').insertAdjacentHTML('beforebegin','<button id="firewallSyncPlaybookTemplate" class="secondary">同步防火墙模板</button>');
$('#firewallSyncPlaybookTemplate').addEventListener('click', () => {
  const saved = playbookCache.find(row => row.id === 'sync-topsec-waf-firewall');
  openPlaybook(saved?.definition || {id:'sync-topsec-waf-firewall', name:'TOPSEC_WAF 判定封禁后同步防火墙',
    enabled:false, priority:100, trigger:'block_decided', match:{source:'TOPSEC_WAF'},
    actions:[{type:'sync_firewall',reason:'TOPSEC_WAF 达到封禁阈值，使用已配置的防火墙下发目标'}]});
});
$('#regionalReviewTemplate').addEventListener('click', () => {
  const saved = playbookCache.find(row => row.id === 'review-block-chengdu');
  openPlaybook(saved?.definition || {id:'review-block-chengdu', name:'成都源 IP 封禁转人工研判', enabled:false,
    priority:120, trigger:'block_proposed', match:{location_city:['成都','Chengdu']},
    actions:[{type:'require_review',reason:'成都源 IP 命中封禁条件，转人工研判'}]});
});
$('#newNotificationPlaybook').addEventListener('click', () => {
  const selected = $('#notificationPlaybookTemplate').value;
  if(selected==='block'){
    const id='block-frequent-outside-chengdu';
    openPlaybook(playbookCache.find(x=>x.id===id)?.definition || {
      id,name:'非成都高频攻击封禁',enabled:false,priority:120,trigger:'event_block',
      match:{window_seconds:180,count_gte:500,exclude_cities:['成都','Chengdu']},
      actions:[{type:'BLOCK',duration_minutes:1440,description:'SOC_AUTO_180s_500',reason:'非成都公网来源高频命中'}]
    });
    $('#replayResult').classList.remove('hidden');
    $('#replayResult').textContent='同一源 IP、同一数据源滚动计数。window_seconds 为秒数，省略时沿用数据源窗口，count_gte 为次数，duration_minutes 为封禁分钟数。排除城市时跳过城市不明的来源。仅管理员可保存，启用后仅处理新事件，实际下发受防火墙开关控制。';
    return;
  }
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

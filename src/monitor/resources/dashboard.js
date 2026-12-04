'use strict';
const $=s=>document.querySelector(s);
function setListTab(name){document.querySelectorAll('.list-tab').forEach(tab=>{const selected=tab.dataset.listTab===name;tab.classList.toggle('active',selected);tab.classList.toggle('secondary',!selected);tab.setAttribute('aria-pressed',String(selected))});$('#blackPanel').classList.toggle('hidden',name!=='black');$('#whitePanel').classList.toggle('hidden',name!=='white');$('#exportBlacklistConfig').classList.toggle('hidden',name!=='black');$('#addBlacklist').classList.toggle('hidden',name!=='black');$('#addWhitelist').classList.toggle('hidden',name!=='white')}
const state={token:sessionStorage.getItem('monitor3_token')||'',view:'overview',refreshId:0,overviewController:null};
const viewText={
  overview:['数智中心','统一感知、关联研判与闭环处置'],
  events:['事件中心','查询标准化后的多源安全事件'],
  reviews:['研判中心','对高风险事件进行人工确认与审计'],
  lists:['黑白名单','管理联动封禁与可信网络例外'],
  operations:['设备与运行','监控采集节点、Worker 与异常任务']
};
const metricLabels={
  events_24h:['24H 安全事件','EVENTS'],
  unique_sources_24h:['风险源 IP','UNIQUE SOURCES'],
  open_reviews:['待人工研判','OPEN REVIEWS'],
  active_blacklist:['联动封禁','ACTIVE BLOCKS'],
  services_healthy:['健康服务','HEALTHY'],
  services_total:['服务总数','SERVICES']
};
const esc=v=>String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const fmt=v=>v?new Date(v).toLocaleString('zh-CN',{hour12:false,timeZone:'Asia/Shanghai'}):'--';
const shortService=v=>String(v||'').replace('collector:','').replace('-192-168',' · 192.168').replace('-172-16',' · 172.16');
async function apiPayload(path,options={}){
  const headers={...(options.headers||{})};
  if(state.token)headers.Authorization=`Bearer ${state.token}`;
  if(options.body)headers['Content-Type']='application/json';
  const controller=new AbortController(),parentSignal=options.signal;
  let timedOut=false;
  const cancel=()=>controller.abort();
  if(parentSignal?.aborted)cancel();else parentSignal?.addEventListener('abort',cancel,{once:true});
  const {timeoutMs = 15000, ...fetchOptions} = options;
  const timeout=setTimeout(()=>{timedOut=true;controller.abort()},timeoutMs);
  let response;
  const attempts=String(options.method||'GET').toUpperCase()==='GET'?2:1;
  try{
    for(let attempt=0;attempt<attempts;attempt++){
      try{response=await fetch(path,{...fetchOptions,headers,signal:controller.signal,cache:'no-store'});break}
      catch(error){if(controller.signal.aborted||error.name==='AbortError')throw error;if(attempt+1>=attempts)throw new Error('连接服务失败，请稍后重试');await new Promise(resolve=>setTimeout(resolve,250))}
    }
    const payload=await response.json().catch(error=>{if(controller.signal.aborted)throw error;return {}});
    if(!response.ok){const e=new Error(payload.error?.message||`${response.status} request failed`);e.status=response.status;throw e}
    return payload;
  }catch(error){if(timedOut)throw new Error(attempts===1?'请求超时，请刷新确认操作结果':'请求超时，请稍后刷新');throw error}
  finally{clearTimeout(timeout);parentSignal?.removeEventListener('abort',cancel)}
}
async function api(path,options={}){return (await apiPayload(path,options)).data}
function badge(v){const value=String(v||'--');const ok=['ok','ready','running','online','blocked','succeeded'].includes(value);const bad=['dead','error','offline','degraded'].includes(value);return `<span class="badge ${ok?'ok':bad?'bad':''}">${esc(value)}</span>`}
const empty=(cols,msg='暂无数据')=>`<tr><td colspan="${cols}" class="empty">${msg}</td></tr>`;
function show(message,error=false){const n=$('#notice');n.textContent=message;n.classList.toggle('error',error);n.classList.remove('hidden');setTimeout(()=>n.classList.add('hidden'),5000)}
const listState={};
function listInfo(key){return listState[key]||(listState[key]={page:1,pageSize:25,filters:{}})}
const optionHtml=items=>items.map(([value,label])=>`<option value="${esc(value)}">${esc(label)}</option>`).join('');
function filterField(field){
  if(field.type==='select')return `<label>${esc(field.label)}<select name="${esc(field.name)}"><option value="">全部</option>${optionHtml(field.options||[])}</select></label>`;
  return `<label>${esc(field.label)}<input name="${esc(field.name)}" type="${field.type||'text'}" placeholder="${esc(field.placeholder||'')}"></label>`;
}
function ensureListControls(key, tbodySelector, filters=[]){
  if(document.querySelector(`[data-list-controls="${key}"]`))return;
  const tbody=$(tbodySelector), wrap=tbody?.closest('.table-wrap');
  if(!wrap)return;
  wrap.insertAdjacentHTML('beforebegin',`<form class="list-controls" data-list-controls="${key}"><div class="filter-grid">${filters.map(filterField).join('')}</div><div class="list-actions"><button type="submit">筛选</button><button type="button" class="secondary" data-list-reset="${key}">重置</button></div></form>`);
  wrap.insertAdjacentHTML('afterend',`<div class="pager" data-list-pager="${key}"><button type="button" class="secondary" data-list-page="${key}" data-dir="-1">上一页</button><span id="pager-${key}">第 1 页</span><select data-list-size="${key}"><option>10</option><option selected>25</option><option>50</option><option>100</option></select><button type="button" class="secondary" data-list-page="${key}" data-dir="1">下一页</button></div>`);
  const form=document.querySelector(`[data-list-controls="${key}"]`);
  form.addEventListener('submit',event=>{event.preventDefault();const info=listInfo(key);info.page=1;info.filters=Object.fromEntries(new FormData(form).entries());refresh().catch(error=>show(error.message,true))});
}
function queryForList(key, extra={}){
  const info=listInfo(key), params=new URLSearchParams({page:String(info.page),page_size:String(info.pageSize),...extra});
  for(const [name,value] of Object.entries(info.filters||{}))if(String(value||'').trim())params.set(name,String(value).trim());
  return params.toString();
}
async function listApi(key, endpoint, options={}, extra={}){
  const path=`${endpoint}${endpoint.includes('?')?'&':'?'}${queryForList(key,extra)}`;
  const payload=await apiPayload(path,options);
  const meta=payload.meta||{}, info=listInfo(key);
  const pager=$(`#pager-${key}`); if(pager)pager.textContent=`共 ${Number(meta.total??0).toLocaleString()} 条 · 第 ${meta.page||info.page} 页 · 每页 ${meta.page_size||info.pageSize} 条${meta.has_more?' · 还有下一页':' · 已到末页'}`;
  const next=document.querySelector(`[data-list-page="${key}"][data-dir="1"]`); if(next)next.disabled=!meta.has_more;
  const prev=document.querySelector(`[data-list-page="${key}"][data-dir="-1"]`); if(prev)prev.disabled=(meta.page||info.page)<=1;
  return payload.data||[];
}
document.addEventListener('click',event=>{
  const page=event.target.closest('[data-list-page]');
  if(page){const info=listInfo(page.dataset.listPage);info.page=Math.max(1,info.page+Number(page.dataset.dir));refresh().catch(error=>show(error.message,true))}
  const reset=event.target.closest('[data-list-reset]');
  if(reset){const key=reset.dataset.listReset,form=document.querySelector(`[data-list-controls="${key}"]`);if(form)form.reset();listState[key]={page:1,pageSize:listInfo(key).pageSize,filters:{}};refresh().catch(error=>show(error.message,true))}
});
document.addEventListener('change',event=>{
  const size=event.target.closest('[data-list-size]');
  if(size){const info=listInfo(size.dataset.listSize);info.page=1;info.pageSize=Number(size.value);refresh().catch(error=>show(error.message,true))}
});
const eventFilters=[{name:'q',label:'关键字',placeholder:'IP / 来源 / 类型 / 设备'},{name:'src_ip',label:'源 IP'},{name:'dst_ip',label:'目的 IP'},{name:'source',label:'数据源'},{name:'category',label:'威胁类型'},{name:'severity',label:'等级',type:'select',options:[['low','low'],['medium','medium'],['high','high'],['critical','critical']]},{name:'date_from',label:'开始日期',type:'date'},{name:'date_to',label:'结束日期',type:'date'}];
const reviewFilters=[{name:'q',label:'关键字',placeholder:'IP / 类型 / 原因'},{name:'src_ip',label:'攻击源 IP'},{name:'dst_ip',label:'攻击目标'},{name:'category',label:'类型'},{name:'status',label:'状态',type:'select',options:[['open','open'],['claimed','claimed'],['approved','approved'],['rejected','rejected']]},{name:'date_from',label:'开始日期',type:'date'},{name:'date_to',label:'结束日期',type:'date'}];
const listFilters=[{name:'q',label:'关键字',placeholder:'IP / 备注 / 来源'},{name:'ip',label:'IP / 网段'},{name:'direction',label:'方向',type:'select',options:[['src','源地址'],['dst','目的地址']]},{name:'source',label:'来源'},{name:'status',label:'状态'}];
const serviceFilters=[{name:'q',label:'服务名'},{name:'status',label:'状态'}];
const actionFilters=[{name:'q',label:'关键字',placeholder:'类型 / 错误 / 目标'},{name:'status',label:'状态',type:'select',options:[['dead','dead'],['pending','pending'],['retry','retry'],['running','running']]},{name:'action_type',label:'动作类型'},{name:'date_from',label:'开始日期',type:'date'},{name:'date_to',label:'结束日期',type:'date'}];
let overviewChartTotals = {};
async function loadOverview(){
  if(state.overviewController)state.overviewController.abort();
  const controller=new AbortController();state.overviewController=controller;
  const summary = await api('/api/v1/soc/brain?part=summary',{signal:controller.signal});
  renderOverviewSummary(summary);
  api('/api/v1/soc/brain?part=charts',{signal:controller.signal}).then(charts => {
    if (controller.signal.aborted) return;
    overviewChartTotals = charts.totals;
    renderOverviewCharts(charts);
    renderOverviewMetrics({...summary.totals,...overviewChartTotals});
  }).catch(error => {
    if (!controller.signal.aborted && state.view === 'overview') show('部分图表加载失败，请刷新态势重试。', true);
  });
}
function renderOverviewMetrics(totals) {
  $('#brainMetrics').innerHTML=Object.entries(metricLabels).map(([key,[label,sub]])=>`<div class="metric"><div class="metric-label">${label}</div><div class="metric-value">${esc(totals[key]??"—")}</div><div class="metric-sub">${sub}</div></div>`).join('');
  $('#brainCount').textContent=`${totals.events_24h??"—"} EVENTS / 24H`;
}
function renderOverviewCharts(brain) {
  $('#sourceList').innerHTML=brain.sources.length?brain.sources.map(x=>`<div class="source-item"><header><span>${esc(x.display_name||x.source)}</span><strong>${esc(x.processed_lines||0)}</strong></header><div class="source-meta"><span>24H 采集处理 ${esc(x.processed_lines||0)} · 安全告警 ${esc(x.events)}</span><span>${x.lifecycle?esc({active:'已启用',observing:'观察中'}[x.lifecycle]||x.lifecycle):''}</span></div><small>${x.last_ingested_at?'最近采集 '+fmt(x.last_ingested_at):'等待新日志采集计数'}${x.sample_events?' · 识别样本 '+esc(x.sample_events):''}</small></div>`).join(''):'<div class="empty">等待数据接入</div>';
  const maxCategory=Math.max(1,...brain.categories.map(x=>x.events));
  $('#categoryList').innerHTML=brain.categories.map(x=>`<div class="category-row"><span title="${esc(x.category)}">${esc(x.category)}</span><div class="category-meter"><i style="width:${x.events/maxCategory*100}%"></i></div><b>${esc(x.events)}</b></div>`).join('')||'<div class="empty">暂无威胁分布</div>';
  const trendRows=brain.hourly;
  const max=Math.max(1,...trendRows.map(x=>x.events));
  $('#trend').innerHTML=trendRows.length?trendRows.slice(-24).map(x=>`<div class="bar-wrap"><span class="bar-value">${esc(x.events)}</span><div class="bar h${Math.max(1,Math.ceil(x.events/max*10))}"></div><span class="bar-label">${esc(x.hour?new Date(x.hour+':00:00Z').toLocaleTimeString('zh-CN',{timeZone:'Asia/Shanghai',hour:'2-digit',hourCycle:'h23'}):(x.date||'').slice(-2))}</span></div>`).join(''):'<div class="empty">最近 24 小时暂无事件</div>';
  renderGeo(brain.geography);
}
function renderOverviewSummary(brain) {
  renderOverviewMetrics({...brain.totals,...overviewChartTotals});
  $('#riskFeed').innerHTML=brain.risks.length?brain.risks.map(x=>`<div class="risk-item ${x.severity==='critical'||x.severity==='high'?'high':''}"><div class="risk-top"><span class="risk-ip">${esc(x.src_ip)}</span><span class="risk-action">${esc(x.decision)}</span></div><p>${esc(x.source)} · ${esc(x.category)} · ${fmt(x.occurred_at)}</p></div>`).join(''):'<div class="empty">暂无实时风险</div>';
  $('#serviceCards').innerHTML=brain.services.map(x=>`<div class="service-card ${esc(x.health_state||'')}"><i class="service-dot ${x.health_state==='fresh'?'ok':['delayed','degraded'].includes(x.health_state)?'warn':''}"></i><span>${esc(shortService(x.service))}</span><small>${x.health_state==='delayed'?`在线 · 等待下个周期（${x.max_age_seconds}s）`:x.health_state==='degraded'?'在线 · 短暂拥塞':x.health_state==='stale'?`心跳超时（阈值 ${x.max_age_seconds}s）`:'实时在线'} · ${x.age_seconds}s</small></div>`).join('')||'<div class="empty">暂无服务心跳</div>';
  renderHosts(brain.hosts);
  renderVpn(brain.vpn_sessions);
  const traffic = brain.vpn_traffic || [];
  if (traffic.length) {
    $('#vpnSummary').textContent = brain.vpn_sessions.length + ' 已识别 · ' + traffic.length + ' 仅隧道活动';
    const monitor = $('#vpnMonitor');
    if (!brain.vpn_sessions.length) monitor.replaceChildren();
    monitor.insertAdjacentHTML('beforeend', traffic.slice(0, 100).map(item =>
      `<div class="monitor-item vpn-session"><i class="service-dot warn"></i><div><strong>VPN ${esc(item.virtual_ip)}</strong><small>检测到隧道流量 · 未收到关联登录审计</small></div><span class="session-time">${fmt(item.last_seen_at)}</span></div>`
    ).join(''));
  } else if(!brain.vpn_sessions.length){
    const stale=brain.vpn_status&&!brain.vpn_status.collector_healthy;
    const waitingAudit = brain.vpn_status?.audit_files_monitored > 0 && !brain.vpn_status.audit_files_found;
    $('#vpnSummary').textContent=stale?'采集状态异常 · 在线数待确认':'最近活动窗口内 0 会话';
    const detail = stale ? '采集心跳超时或未启动，不能据此认定所有用户离线'
      : waitingAudit ? '尚未匹配到独立登录审计文件，请核对华为设备的 SSLVPN 审计转发或采集设置。'
      : '采集正常，持续等待登录审计或会话活动。';
    $('#vpnMonitor').innerHTML=`<div class="empty-state"><b>${stale?'VPN 数据暂不可用':'暂未检测到近期 VPN 活动'}</b><span>${esc(detail)}</span></div>`;
  }
}
const geoPoints={'北京':[650,210],'上海':[720,330],'广东':[590,470],'四川':[430,350],'新疆':[180,190],'西藏':[230,390],'陕西':[470,300],'山东':[650,280],'江苏':[690,310],'浙江':[700,350],'湖北':[520,350],'湖南':[520,400],'河南':[560,300],'河北':[600,235],'香港':[620,475],'成都':[430,360],'青岛':[680,280],'广州':[585,455]};
function geoPoint(location,index){for(const [name,point] of Object.entries(geoPoints))if(String(location).includes(name))return point;return [100+(index%5)*145,110+Math.floor(index/5)*95]}
function renderGeo(rows){
  const known=rows.filter(x=>x.location&&x.location!=='UNKNOWN');
  const points=known.slice(0,10).map((x,i)=>{const [px,py]=geoPoint(x.location,i);const width=Math.max(1.5,Math.min(6,Math.log10(x.events+1)*1.8));return `<path class="attack-arc" style="stroke-width:${width}" d="M 470 365 Q ${(470+px)/2} ${Math.min(80,py-100)} ${px} ${py}"/><circle class="geo-pulse" cx="${px}" cy="${py}" r="${4+Math.min(8,Math.log10(x.events+1)*2)}"/><text x="${px+10}" y="${py-7}">${esc(x.location)} · ${esc(x.events)}</text>`}).join('');
  $('#geoMap').innerHTML=`<svg viewBox="0 0 820 540" role="img" aria-label="地理攻击感知图"><path class="china-shape" d="M115 155L185 115 270 130 330 90 430 110 505 80 590 125 690 135 735 210 700 265 750 330 675 365 645 445 560 475 500 430 430 485 345 450 285 405 205 390 160 325 100 275Z"/><circle class="soc-center" cx="470" cy="365" r="11"/><text class="soc-label" x="487" y="370">SOC 中心</text>${points}</svg>${known.length?'':`<div class="map-empty">地理缓存尚无可定位数据；事件仍正常入库</div>`}`;
}
function renderHosts(rows){const online=rows.filter(x=>x.status==='online').length;const sites=rows.filter(x=>x.kind==='site');const sitesOnline=sites.filter(x=>x.status==='online').length;const physical=rows.filter(x=>x.kind==='physical').length;const virtual=rows.filter(x=>x.kind==='virtual').length;const labels={physical:'物理机',virtual:'虚拟机',network:'网络设备',site:'机房出口',unknown:'待核实'};$('#hostSummary').textContent=`${online}/${rows.length} 在线 · 物理 ${physical} · 虚拟 ${virtual} · 机房 ${sitesOnline}/${sites.length}`;$('#hostMonitor').innerHTML=rows.length?rows.map(x=>`<div class="monitor-item ${x.kind==='site'?'site-item':''}"><i class="service-dot ${x.status==='online'?'ok':''}"></i><div><strong><em class="asset-kind ${esc(x.kind||'unknown')}">${labels[x.kind]||'其他资产'}</em>${esc(x.name||x.ip)}</strong><small>${esc(x.ip)}${x.site?` · ${esc(x.site)}`:''} · ${fmt(x.last_checked_at)}</small></div>${badge(x.status)}</div>`).join(''):'<div class="empty-state"><b>资产清单待接入</b><span>配置资产后自动展示真实类型、机房与在线状态</span></div>'}
function renderVpn(rows) {
  $('#vpnSummary').textContent = `${rows.length} 近期活跃会话`;
  $('#vpnMonitor').innerHTML = rows.map(row => {
    const login = ['login','audit+activity'].includes(row.session_origin)
      ? '登录 ' + fmt(row.login_at) : '登录时间未上报';
    const location = row.client_ip && row.location && !['UNKNOWN','INTERNAL'].includes(row.location)
      ? '归属地 ' + row.location : row.client_ip ? '归属地暂不可用' : '公网地址未上报';
    return `<div class="monitor-item vpn-session"><i class="service-dot ok"></i><div>
      <strong>${esc(row.username)}</strong>
      <div class="vpn-route">${row.client_ip ? `<span class="ip-chip public">客户端 ${esc(row.client_ip)}</span><b>→</b>` : ''}
      <span class="ip-chip virtual">VPN ${esc(row.virtual_ip || '地址未上报')}</span></div>
      <small>${esc(login)} · ${esc(location)}</small></div>
      <span class="session-time">最近活动 ${fmt(row.last_seen_at || row.login_at)}</span></div>`;
  }).join('');
}
async function loadEvents(){ensureListControls('events','#eventRows',eventFilters);const rows=await listApi('events','/api/v1/events');$('#eventRows').innerHTML=rows.length?rows.map(x=>`<tr><td>${fmt(x.occurred_at)}</td><td>${esc(x.src_ip)}</td><td>${esc(x.source_location||'未知')}</td><td>${esc(x.dst_ip||'--')}</td><td>${esc(x.source)}</td><td>${esc(x.category)}</td><td>${badge(x.severity)}</td><td>${esc(x.device_id)}</td></tr>`).join(''):empty(8)}
async function loadReviews(){ensureListControls('reviews','#reviewRows',reviewFilters);const rows=await listApi('reviews','/api/v1/reviews');$('#reviewRows').innerHTML=rows.length?rows.map(x=>`<tr><td>${esc(x.attack_source_ip||x.ip)}</td><td>${esc(x.location||'未知')}</td><td>${esc(x.target_ip||'--')}</td><td>${esc(x.category)}</td><td>${esc(x.count)}</td><td>${esc(x.reason).slice(0,50)}</td><td>${badge(x.status)}</td><td><div class="row-actions"><button data-review="${esc(x.id)}" data-op="approve">批准</button><button class="danger" data-review="${esc(x.id)}" data-op="reject">拒绝</button></div></td></tr>`).join(''):empty(9)}
function blacklistOperation(row) {
  if (row.origin === 'firewall') return '设备只读';
  if (row.can_delete_local) return `<button class="danger" data-delete-black="${esc(row.id)}" data-address="${esc(row.ip)}">删除本地</button>`;
  if (row.desired_state === 'blocked') return `<button class="danger" data-unblock="${esc(row.id)}">申请解封</button>`;
  return '待核对';
}
async function loadBlacklist() {
  ensureListControls('blacklist','#blacklistRows',listFilters);
  const rows = await listApi('blacklist','/api/v1/blacklist');
  $('#blacklistRows').innerHTML = rows.length ? rows.map(row => {
    const location = {INTERNAL:'内网 / 保留地址',UNKNOWN:'归属地未知'}[row.location] || row.location || '待查询';
    const status = row.can_delete_local && row.desired_state === 'pending_block' ? '本地待下发' :
      row.origin === 'firewall' ? '设备已记录' : row.actual_state;
    return `<tr><td>${esc(row.ip)}</td><td>${esc(location)}</td><td>${row.direction==='dst'?'目的地址':'源地址'}</td>
      <td>${esc(row.description||row.category||'--')}</td><td>${badge(status)}</td>
      <td>${esc(row.age_time||fmt(row.desired_expires_at))}</td><td>${fmt(row.inserted_at||row.first_seen_at)}</td>
      <td>${esc(row.hit_count||0)}</td><td>${row.origin==='firewall'?'防火墙同步':esc('本地 · '+row.source)}</td>
      <td>${blacklistOperation(row)}</td></tr>`;
  }).join('') : empty(10);
}
async function loadWhitelist() {
  ensureListControls('whitelist','#whitelistRows',listFilters);
  const rows = await listApi('whitelist','/api/v1/whitelist');
  $('#whitelistRows').innerHTML = rows.length ? rows.map(row => {
    const origin = {firewall:'防火墙同步','local+firewall':'本地 + 防火墙',local:'本地'}[row.origin] || '本地';
    const action = row.origin === 'firewall' ? '设备只读' :
      `<button class="danger" data-delete-white="${esc(row.id)}" data-address="${esc(row.network)}">删除本地</button>`;
    return `<tr><td>${esc(row.network)}</td><td>${row.direction==='dst'?'目的地址':'源地址'}</td>
      <td>${esc(row.description||row.reason||'--')}</td><td>${badge(row.enabled?'enabled':'disabled')}</td>
      <td>${esc(row.age_time||fmt(row.expires_at))}</td><td>${fmt(row.created_at)}</td>
      <td>${esc(row.hit_count||0)}</td><td>${esc(origin)}</td><td>${action}</td></tr>`;
  }).join('') : empty(9);
}
async function loadLists(){await Promise.all([loadBlacklist(),loadWhitelist(),loadFirewallSyncTarget().catch(()=>{})])}
async function loadOperations(){ensureListControls('services','#serviceRows',serviceFilters);const rows=await listApi('services','/api/v1/services');$('#serviceRows').innerHTML=rows.length?rows.map(x=>`<tr><td>${esc(x.service)}</td><td>${badge(x.status)}</td><td>${esc(x.instance_id)}</td><td>${fmt(x.updated_at)}</td></tr>`).join(''):empty(4);if(!state.token){$('#deadRows').innerHTML=empty(4,'设置访问令牌后查看');return}ensureListControls('actions','#deadRows',actionFilters);const dead=await listApi('actions','/api/v1/actions',{},listInfo('actions').filters.status?{}:{status:'dead'});$('#deadRows').innerHTML=dead.length?dead.map(x=>`<tr><td>${esc(x.action_type)}</td><td>${esc(x.last_error||'--').slice(0,40)}</td><td>${x.attempts}/${x.max_attempts}</td><td><button data-retry="${esc(x.id)}">重试</button></td></tr>`).join(''):empty(4)}
function requireToken(){if(state.token)return true;openAuth();return false}
async function review(id,op){if(!requireToken())return;const prompts={claim:'请输入认领说明：',approve:'请输入批准及处置原因：',reject:'请输入拒绝原因：'};const reason=prompt(prompts[op]||'请输入研判原因：');if(!reason)return;await api(`/api/v1/reviews/${encodeURIComponent(id)}/${op}`,{method:'POST',body:JSON.stringify({reason})});show('研判结果已提交');loadReviews()}
async function unblock(id){if(!requireToken())return;const reason=prompt('请输入解除封禁原因：');if(!reason)return;await api(`/api/v1/blacklist/${encodeURIComponent(id)}`,{method:'DELETE',body:JSON.stringify({reason})});show('解封任务已进入队列');loadBlacklist()}
async function deleteLocalListEntry(list, id, address) {
  if (!requireToken()) return;
  const label = list === 'blacklist' ? '黑名单' : '白名单';
  const reason = prompt(`删除 Monitor 本地${label} ${address}。请输入删除原因。`)?.trim();
  if (!reason) return;
  const result = await api(`/api/v1/${list}/${encodeURIComponent(id)}/local`, {
    method:'DELETE', body:JSON.stringify({reason}),
  });
  show(`本地${label}已删除${result.cancelled_actions ? `，已撤销 ${result.cancelled_actions} 个待下发任务` : ''}`);
  await (list === 'blacklist' ? loadBlacklist() : loadWhitelist());
}
async function retry(id){if(!requireToken())return;const reason=prompt('确认外部依赖已恢复，并填写重试原因：');if(!reason)return;await api(`/api/v1/actions/${encodeURIComponent(id)}/retry`,{method:'POST',body:JSON.stringify({reason})});show('任务已重新入队');loadOperations()}
const loaders={overview:loadOverview,events:loadEvents,reviews:loadReviews,lists:loadLists,operations:loadOperations};
async function updateHealth(){try{const ready=await api('/health/ready');$('#health').textContent=ready.status==='ready'?'系统就绪':'服务观察中';$('#health').className='health ok'}catch(e){$('#health').textContent='部分服务延迟';$('#health').className='health warn'}}
async function refresh(){const view=state.view,id=++state.refreshId,target=document.getElementById(view);target.classList.add('is-loading');$('#refreshButton').disabled=true;updateHealth();try{await loaders[view]();if(id===state.refreshId&&state.token)sessionStorage.setItem('monitor3_last_view',view)}catch(e){if(e.name==='AbortError')return;if(id===state.refreshId){$('#health').textContent=e.status===401?'等待认证':'数据加载失败';if(e.status===401&&!$('#authDialog').open)openAuth();else show(e.message,true)}}finally{if(id===state.refreshId){target.classList.remove('is-loading');$('#refreshButton').disabled=false}}}
function switchView(view) {
  const changed = state.view !== view;
  if (changed) document.getElementById(state.view).classList.remove('is-loading');
  state.view = view;
  document.querySelectorAll('.nav-item').forEach(item => item.classList.toggle('active', item.dataset.view === view));
  document.querySelectorAll('.view').forEach(section => section.classList.toggle('active', section.id === view));
  $('#pageTitle').textContent = viewText[view][0];
  $('#pageDescription').textContent = viewText[view][1];
  if (changed) {
    document.querySelector('.shell > main').scrollTo({top:0, left:0, behavior:'instant'});
    window.scrollTo({top:0, left:0, behavior:'instant'});
  }
  return refresh();
}
function openAuth(){$('#tokenInput').value=state.token;$('#authDialog').showModal();$('#tokenInput').focus()}
document.addEventListener('click',e=>{const b=e.target.closest('button');if(!b)return;if(b.dataset.view)switchView(b.dataset.view);if(b.dataset.review)review(b.dataset.review,b.dataset.op).catch(x=>show(x.message,true));if(b.dataset.unblock)unblock(b.dataset.unblock).catch(x=>show(x.message,true));if(b.dataset.deleteBlack)deleteLocalListEntry('blacklist',b.dataset.deleteBlack,b.dataset.address).catch(x=>show(x.message,true));if(b.dataset.deleteWhite)deleteLocalListEntry('whitelist',b.dataset.deleteWhite,b.dataset.address).catch(x=>show(x.message,true));if(b.dataset.retry)retry(b.dataset.retry).catch(x=>show(x.message,true));if(b.dataset.closeDialog)document.getElementById(b.dataset.closeDialog).close();if(b.dataset.listTab)setListTab(b.dataset.listTab)});
$('#refreshButton').addEventListener('click',refresh);$('#authButton').addEventListener('click',openAuth);$('#saveToken').addEventListener('click',()=>{state.token=$('#tokenInput').value.trim();if(state.token)sessionStorage.setItem('monitor3_token',state.token);else sessionStorage.removeItem('monitor3_token');refresh()});
$('#navToggle').addEventListener('click',()=>{const collapsed=!document.body.classList.contains('nav-collapsed');document.body.classList.toggle('nav-collapsed',collapsed);localStorage.setItem('monitor3_nav_collapsed',collapsed?'1':'0');$('#navToggle').textContent=collapsed?'›':'‹';$('#navToggle').title=collapsed?'展开侧栏':'收缩侧栏'});
if(localStorage.getItem('monitor3_nav_collapsed')==='1'){document.body.classList.add('nav-collapsed');$('#navToggle').textContent='›'}
$('#addBlacklist').addEventListener('click',()=>{if(requireToken())$('#blackDialog').showModal()});$('#addWhitelist').addEventListener('click',()=>{if(requireToken())$('#whiteDialog').showModal()});
$('#blackForm').addEventListener('submit',async e=>{e.preventDefault();try{await api('/api/v1/blacklist',{method:'POST',body:JSON.stringify({ip:$('#blackIp').value.trim(),minutes:Number($('#blackMinutes').value),reason:$('#blackReason').value.trim()})});$('#blackDialog').close();e.target.reset();$('#blackMinutes').value='1440';show('黑名单已保存，等待设备下发');await loadLists()}catch(x){show(x.message,true)}});
$('#whiteForm').addEventListener('submit',async e=>{e.preventDefault();try{const local=$('#whiteExpires').value;await api('/api/v1/whitelist',{method:'POST',body:JSON.stringify({network:$('#whiteNetwork').value.trim(),reason:$('#whiteReason').value.trim(),expires_at:local?new Date(local).toISOString():null})});$('#whiteDialog').close();e.target.reset();show('Monitor 本地白名单已生效');await loadLists()}catch(x){show(x.message,true)}});
$('#exportBlacklistConfig').addEventListener('click', async () => {
  if (!requireToken()) return;
  try {
    const result = await api('/api/v1/blacklist/sync-config');
    const link = document.createElement('a');
    const url = URL.createObjectURL(new Blob([result.configuration], {type:'application/yaml;charset=utf-8'}));
    link.href = url;
    link.download = 'monitor3-firewall-sync.yaml';
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    show('配置已下载。迁移时合并到新服务器配置，并配置防火墙密码和 SSH 主机公钥。');
  } catch (error) {
    show(error.message, true);
  }
});

$('#blackPanel').insertAdjacentHTML('afterbegin', `
  <section id="firewallSyncSummary" class="soc-note firewall-sync-summary" aria-label="黑名单同步设备">
    <div><strong>读取同步设备</strong><span id="firewallSyncDevice">正在读取</span></div>
    <div><strong>封禁下发配置</strong><span id="firewallEnforcementDevice">正在读取</span></div>
    <button id="configureFirewallSync" type="button" class="secondary">配置同步目标</button>
  </section>`);
document.body.insertAdjacentHTML('beforeend', `
  <dialog id="firewallSyncDialog" class="soc-dialog" aria-labelledby="firewallSyncTitle">
    <form id="firewallSyncForm">
      <div class="dialog-head"><h2 id="firewallSyncTitle">配置黑名单同步目标</h2>
        <button type="button" data-close-dialog="firewallSyncDialog" aria-label="关闭">×</button></div>
      <div class="soc-form-grid">
        <label>读取同步设备<select name="target_id"></select></label>
        <label>封禁与解封下发设备<select name="enforcement_target_id"></select></label>
      </div>
      <p id="firewallSyncDialogStatus" role="status"></p>
      <p class="soc-muted">保存目标不会开启下发，也不会把积压任务转移到其他设备。</p>
      <div class="dialog-actions"><button type="submit">保存同步目标</button>
        <button type="button" id="manageFirewallProfiles" class="secondary">管理候选设备</button>
        <button type="button" class="secondary" data-close-dialog="firewallSyncDialog">取消</button></div>
    </form>
  </dialog>
  <dialog id="firewallProfilesDialog" class="soc-dialog" aria-labelledby="firewallProfilesTitle">
    <form id="firewallProfileForm">
      <div class="dialog-head"><h2 id="firewallProfilesTitle">管理候选设备</h2>
        <button type="button" data-close-dialog="firewallProfilesDialog" aria-label="关闭">×</button></div>
      <div class="soc-form-grid">
        <label class="wide">编辑对象<select name="profile_id"></select></label>
        <label>设备名称<input name="name" maxlength="80" required></label>
        <label>华为防火墙管理地址<input name="host" maxlength="253" required></label>
        <label>SSH 端口<input name="port" type="number" value="22" min="1" max="65535" required></label>
        <label>SSH 账号<input name="username" maxlength="128" autocomplete="off" required></label>
        <label class="wide">SSH 密码<input name="password" type="password" autocomplete="new-password" maxlength="1024"></label>
        <label class="wide">SSH 主机公钥<textarea name="host_key" rows="3" maxlength="8192" required
          placeholder="从设备管理员取得，例如 ssh-ed25519 AAAA…"></textarea></label>
        <label class="check"><input name="allow_enforcement" type="checkbox">允许作为封禁下发候选设备</label>
      </div>
      <p class="soc-muted">保存后，回到「配置同步目标」选择设备。勾选下发候选不会开启真实下发。</p>
      <p id="firewallProfileStatus" role="status"></p>
      <div class="dialog-actions"><button type="submit">保存候选设备</button>
        <button id="removeFirewallProfile" class="danger hidden" type="button">移除设备</button>
        <button id="backToFirewallTargets" class="secondary" type="button">返回同步目标</button></div>
    </form>
  </dialog>`);
const firewallSyncForm = $('#firewallSyncForm');
const syncStatusText = {ok:'已同步', degraded:'读取失败', waiting:'等待同步'};
const enforcementModeText = {disabled:'下发关闭', dry_run:'模拟模式', live:'下发已启用'};
function firewallTargetLabel(target) {
  return target ? (target.host ? `${target.name} · ${target.host}:${target.port}` : target.name) : '未配置';
}
async function loadFirewallSyncTarget() {
  try {
    const result = await api('/api/v1/blacklist/sync-target');
    const {target,synchronization,enforcement} = result;
    $('#firewallSyncDevice').textContent = `${firewallTargetLabel(target)} · ${syncStatusText[synchronization.status] || synchronization.status}`
      + (synchronization.checked_at ? ` · ${fmt(synchronization.checked_at)}` : '');
    $('#firewallEnforcementDevice').textContent = `${enforcement.host || enforcement.provider || '未配置设备'} · ${enforcementModeText[enforcement.mode] || enforcement.mode}`;
    $('#blackWriteStatus').textContent = enforcement.mode === 'disabled' ? '设备下发已关闭，保存后仅在 Monitor 排队。' :
      enforcement.mode === 'dry_run' ? '当前为模拟模式，保存后将进行模拟处置。' : '保存后提交设备下发，结果可在黑名单列表核对。';
    return result;
  } catch (error) {
    $('#firewallSyncDevice').textContent = '无法读取同步配置';
    $('#firewallEnforcementDevice').textContent = '状态不可用';
    $('#blackWriteStatus').textContent = '设备下发状态暂不可用，保存后可在黑名单列表查看处置结果。';
    throw error;
  }
}
$('#configureFirewallSync').addEventListener('click', async () => {
  if (!requireToken()) return;
  try {
    const result = await loadFirewallSyncTarget();
    const {target_id:select, enforcement_target_id:output} = firewallSyncForm.elements;
    select.replaceChildren(...result.targets.map(target => new Option(firewallTargetLabel(target), target.id)));
    select.value = result.selected_id;
    if (!select.value && select.options.length) select.selectedIndex = 0;
    select.disabled = !select.options.length;
    output.replaceChildren(...result.enforcement_targets.map(target => new Option(firewallTargetLabel(target),target.id)));
    output.value = result.enforcement.id;
    output.disabled = !result.can_change_enforcement || !output.options.length;
    firewallSyncForm.querySelector('[type="submit"]').disabled = select.disabled && output.disabled;
    $('#firewallSyncDialogStatus').textContent = !result.can_change_enforcement
      ? '真实下发已开启，下发设备暂不可切换。'
      : (select.options.length <= 1 ? '可在「管理候选设备」中新增华为防火墙。' : '');
    $('#firewallSyncDialog').showModal();
  } catch (error) { show(error.message,true); }
});
const firewallProfileForm = $('#firewallProfileForm');
let firewallProfiles = [];
function populateFirewallProfile(id) {
  const fields = firewallProfileForm.elements;
  const item = firewallProfiles.find(profile => profile.id === id);
  for (const field of ['name','username','host','host_key']) fields[field].value = item?.[field] || '';
  fields.port.value = item?.port || 22;
  fields.host.readOnly = fields.port.readOnly = Boolean(item);
  fields.password.value = '';
  fields.password.required = !item;
  fields.password.placeholder = item ? '留空保留已保存的密码' : '';
  fields.allow_enforcement.checked = Boolean(item?.allow_enforcement);
  $('#removeFirewallProfile').classList.toggle('hidden', !item);
}
async function loadFirewallProfiles(id = '') {
  firewallProfiles = await api('/api/v1/blacklist/firewall-devices');
  const selector = firewallProfileForm.elements.profile_id;
  selector.replaceChildren(new Option('新增候选设备', ''), ...firewallProfiles.map(
    profile => new Option(firewallTargetLabel(profile), profile.id)));
  selector.value = id;
  populateFirewallProfile(selector.value);
}
$('#manageFirewallProfiles').addEventListener('click', async () => {
  try {
    await loadFirewallProfiles();
    $('#firewallSyncDialog').close();
    $('#firewallProfileStatus').textContent = '';
    $('#firewallProfilesDialog').showModal();
  } catch (error) { $('#firewallSyncDialogStatus').textContent = error.message; }
});
firewallProfileForm.elements.profile_id.addEventListener('change', event => {
  populateFirewallProfile(event.target.value);
  $('#firewallProfileStatus').textContent = '';
});
firewallProfileForm.addEventListener('submit', async event => {
  event.preventDefault();
  const submit = event.submitter;
  submit.disabled = true;
  const status = $('#firewallProfileStatus');
  try {
    const {profile_id, ...fields} = Object.fromEntries(new FormData(firewallProfileForm));
    const path = '/api/v1/blacklist/firewall-devices' + (profile_id ? '/' + encodeURIComponent(profile_id) : '');
    const saved = await api(path, {method:profile_id ? 'PUT' : 'POST', body:JSON.stringify({
      ...fields, port:Number(fields.port), allow_enforcement:Boolean(fields.allow_enforcement)})});
    await loadFirewallProfiles(saved.id);
    status.textContent = '设备已保存，可返回选择同步或下发目标。';
  } catch (error) { status.textContent = error.message; }
  finally { submit.disabled = false; }
});
$('#removeFirewallProfile').addEventListener('click', async event => {
  const id = firewallProfileForm.elements.profile_id.value;
  if (!id || !confirm('移除这个 Web 候选设备？')) return;
  const button = event.currentTarget;
  button.disabled = true;
  try {
    await api('/api/v1/blacklist/firewall-devices/' + encodeURIComponent(id), {method:'DELETE'});
    await loadFirewallProfiles();
    $('#firewallProfileStatus').textContent = '候选设备已移除。';
  } catch (error) { $('#firewallProfileStatus').textContent = error.message; }
  finally { button.disabled = false; }
});
$('#backToFirewallTargets').addEventListener('click', () => {
  $('#firewallProfilesDialog').close();
  $('#configureFirewallSync').click();
});
firewallSyncForm.addEventListener('submit', async event => {
  event.preventDefault();
  const button = event.submitter;
  button.disabled = true;
  try {
    const settings = Object.fromEntries([...new FormData(firewallSyncForm)].filter(([,value]) => value));
    const result = await api('/api/v1/blacklist/sync-target', {method:'PUT',body:JSON.stringify(settings)});
    $('#firewallSyncDialog').close();
    show(result.sync_changed ? '目标已保存，等待下一轮同步。' : (result.changed ? '下发目标配置已保存。' : '当前目标已确认。'));
    await loadLists();
  } catch (error) {
    if ($('#firewallSyncDialog').open) $('#firewallSyncDialogStatus').textContent = error.message;
    else show(error.message,true);
  } finally { button.disabled = false; }
});
setInterval(()=>$('#clock').textContent=new Date().toLocaleString('zh-CN',{hour12:false,timeZone:'Asia/Shanghai'}),1000);
setListTab('black');refresh();setInterval(() => {
  if (!['notifications', 'logInputs'].includes(state.view)) refresh();
},30000);

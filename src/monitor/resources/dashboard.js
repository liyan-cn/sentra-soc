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
    if(!response.ok){
      const message=response.status>=500&&!['DATABASE_BUSY','DATABASE_INTEGRITY','DEVICE_READ_FAILED','DEVICE_PRECHECK_FAILED','DEVICE_RESULT_UNKNOWN'].includes(payload.error?.code)
        ? '服务暂不可用（HTTP '+response.status+'）'+(payload.meta?.request_id?' · 请求编号 '+payload.meta.request_id:'')
        : payload.error?.message;
      const e=new Error(message||`${response.status} request failed`);e.status=response.status;throw e}
    return payload;
  }catch(error){if(timedOut)throw new Error(attempts===1?'请求超时，请刷新确认操作结果':'请求超时，请稍后刷新');throw error}
  finally{clearTimeout(timeout);parentSignal?.removeEventListener('abort',cancel)}
}
async function api(path,options={}){return (await apiPayload(path,options)).data}
function sourceLocationLabel(value){
  switch (value) {
    case 'INTERNAL': return '内网／保留地址';
    case 'NO_SOURCE_IP': return '日志缺少源 IP';
    case 'INVALID_SOURCE_IP': return '源 IP 格式无效';
    case 'UNKNOWN': return '归属地未知';
    default: return value || '归属地未知';
  }
}
function badge(v){const value=String(v||'--');const ok=['ok','ready','running','online','blocked','succeeded','已解封','已启用'].includes(value);const bad=['dead','error','offline','degraded','解封异常','封禁异常'].includes(value);return `<span class="badge ${ok?'ok':bad?'bad':''}">${esc(value)}</span>`}
const empty=(cols,msg='暂无数据')=>`<tr><td colspan="${cols}" class="empty">${msg}</td></tr>`;
function show(message,error=false){const n=$('#notice');n.textContent=message;n.classList.toggle('error',error);n.classList.remove('hidden');setTimeout(()=>n.classList.add('hidden'),5000)}
const listState={};
function listInfo(key){return listState[key]||(listState[key]={page:1,pageSize:25,filters:{}})}
const optionHtml=items=>items.map(([value,label])=>`<option value="${esc(value)}">${esc(label)}</option>`).join('');
function filterField(field){
  if(field.type==='select')return `<label>${esc(field.label)}<select name="${esc(field.name)}"><option value="">${esc(field.emptyLabel||"全部")}</option>${optionHtml(field.options||[])}</select></label>`;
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
  if(reset){
    const key=reset.dataset.listReset;
    document.querySelector(`[data-list-controls="${key}"]`)?.reset();
    listState[key]={page:1,pageSize:listInfo(key).pageSize,filters:{}};
    if(key==='blacklist'||key==='whitelist') resetFirewallLists(reset);
    else refresh().catch(error=>show(error.message,true));
  }
});
document.addEventListener('change',event=>{
  const size=event.target.closest('[data-list-size]');
  if(size){const info=listInfo(size.dataset.listSize);info.page=1;info.pageSize=Number(size.value);refresh().catch(error=>show(error.message,true))}
});
const eventFilters=[{name:'q',label:'关键字',placeholder:'IP / 来源 / 类型 / 设备'},{name:'src_ip',label:'源 IP'},{name:'dst_ip',label:'目的 IP'},{name:'source',label:'数据源'},{name:'category',label:'威胁类型'},{name:'severity',label:'等级',type:'select',options:[['low','low'],['medium','medium'],['high','high'],['critical','critical']]},{name:'date_from',label:'开始日期',type:'date'},{name:'date_to',label:'结束日期',type:'date'}];
const reviewFilters=[{name:'q',label:'关键字',placeholder:'IP / 类型 / 原因'},{name:'src_ip',label:'攻击源 IP'},{name:'dst_ip',label:'攻击目标'},{name:'category',label:'类型'},{name:'status',label:'状态',type:'select',emptyLabel:'待处理（含已认领）',options:[['open','待认领'],['claimed','已认领'],['missing','原事件缺失（历史待处理）'],['handled','已处理'],['approved','已批准'],['rejected','本次拒绝'],['escalated','观察升级待处理'],['ignored','暂时忽略中'],['watching','持续观察中'],['whitelisted','已加白名单'],['closed','已关闭'],['all','全部记录']]},{name:'date_from',label:'开始日期',type:'date'},{name:'date_to',label:'结束日期',type:'date'}];
const listFilters=[{name:'q',label:'关键字',placeholder:'IP / 备注 / 来源'},{name:'ip',label:'IP / 网段'},{name:'direction',label:'方向',type:'select',options:[['src','源地址'],['dst','目的地址']]},{name:'source',label:'来源'},{name:'status',label:'状态'}];
const serviceFilters=[{name:'q',label:'服务名'},{name:'status',label:'状态'}];
const actionFilters=[{name:'q',label:'关键字',placeholder:'类型 / 错误 / 目标'},{name:'status',label:'状态',type:'select',emptyLabel:'失败待核对',options:[['dead','失败待核对'],['pending','排队中'],['retry','等待重试'],['running','执行中'],['cancelled','已取消'],['succeeded','执行完成']]},{name:'action_type',label:'动作类型'},{name:'date_from',label:'开始日期',type:'date'},{name:'date_to',label:'结束日期',type:'date'}];
const overviewSections = [
  {key:'summary', label:'实时风险、服务与资产', render:renderOverviewSummary},
  {key:'charts', label:'事件统计、节点与图表', render:renderOverviewCharts},
];
function clearOverview(){
  state.overviewController?.abort();
  for (const section of overviewSections) {
    section.totals = null;
    section.updated = null;
  }
  for (const id of ['riskFeed','serviceCards','hostMonitor','hostSummary','vpnMonitor','vpnSummary',
                    'sourceList','categoryList','trend','geoMap']) $('#'+id).replaceChildren();
  $('#overviewWarning').classList.add('hidden');
  renderOverviewMetrics({});
}
async function loadOverview(){
  state.overviewController?.abort();
  const controller = new AbortController();
  state.overviewController = controller;
  const current = () => !controller.signal.aborted && state.view === 'overview';
  const warning = $('#overviewWarning');
  const updateMetrics = () => renderOverviewMetrics(Object.assign({}, ...overviewSections.map(s=>s.totals)));
  updateMetrics();
  const results = await Promise.allSettled(overviewSections.map(async section => {
    const data = await api('/api/v1/soc/brain?part='+section.key,{signal:controller.signal});
    if (!current()) return;
    section.render(data);
    section.totals = data.totals;
    section.updated = fmt(new Date().toISOString());
    updateMetrics();
  }));
  if (!current()) return;
  const failures = results.flatMap((result,i) => result.status === 'rejected'
    ? [{...overviewSections[i], error:result.reason}] : []);
  const denied = failures.find(s => [401,403].includes(s.error?.status));
  if (denied) {
    clearOverview();
    throw denied.error;
  }
  warning.classList.toggle('hidden', !failures.length);
  if (!failures.length) return;
  warning.textContent = failures.map(s => s.label + (s.updated ? '保留上次数据（'+s.updated+'）' : '暂不可用'))
    .join('。')+'。'+failures[0].error.message+'。将自动重试，也可点击「刷新态势」。';
  return failures.length === overviewSections.length ? '数据加载失败' : '部分数据未更新';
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
  $('#trend').innerHTML=trendRows.length?trendRows.slice(-24).map(x=>`<div class="bar-wrap"><span class="bar-value">${esc(x.events)}</span><div class="bar h${Math.max(1,Math.ceil(x.events/max*10))}"></div><span class="bar-label">${esc(x.hour?String((new Date(x.hour+':00:00Z').getUTCHours()+8)%24).padStart(2,'0'):(x.date||'').slice(-2))}<br>时</span></div>`).join(''):'<div class="empty">最近 24 小时暂无事件</div>';
  renderGeo(brain.geography);
}
function renderOverviewSummary(brain) {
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
      ? '登录 ' + fmt(row.login_at) : '登录时间未上报 · 首次活动 '+fmt(row.login_at);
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
async function loadEvents(){ensureListControls('events','#eventRows',eventFilters);const rows=await listApi('events','/api/v1/events');$('#eventRows').innerHTML=rows.length?rows.map(x=>`<tr><td>${fmt(x.occurred_at)}</td><td>${esc(x.src_ip)}</td><td>${esc(sourceLocationLabel(x.source_location))}</td><td>${esc(x.dst_ip||'--')}</td><td>${esc(x.source)}</td><td>${esc(x.category)}</td><td>${badge(x.severity)}</td><td>${esc(x.device_id)}</td></tr>`).join(''):empty(8)}
let reviewRowsById = new Map();
function reviewActions(row){
  if (row.control_active) return `<button class="secondary" data-resume-review="${esc(row.id)}">${row.status==='ignored'?'取消忽略':'结束观察'}</button>`;
  if (row.evidence_missing) return '仅供追溯';
  if (row.closed_at || !['open','claimed'].includes(row.status)) return '已处理';
  return `<div class="row-actions"><button data-review="${esc(row.id)}" data-op="decide">研判</button></div>`;
}
function reviewReason(row){
  if (row.control_active && row.status==='ignored') return '忽略至 '+fmt(row.ignore_until);
  if (row.control_active && row.status==='watching') return `满 ${row.watch_count} 次或等级升高时提醒`;
  if (row.closed_at && row.resolution) return row.resolution;
  return row.reason==='location unknown or warning threshold reached'?'归属地未知或达到预警阈值':row.reason||'--';
}
async function loadReviews(){
  ensureListControls('reviews','#reviewRows',reviewFilters);
  const rows=await listApi('reviews','/api/v1/reviews',{},{status:'pending'});
  if(!rows.length&&listInfo('reviews').page>1){listInfo('reviews').page--;return loadReviews()}
  reviewRowsById = new Map(rows.map(row=>[row.id,row]));
  const labels={open:'待认领',claimed:'已认领',approved:'已批准',rejected:'本次拒绝',closed:'已关闭',auto_closed:'自动关闭',whitelisted:'已加白名单'};
  $('#reviewRows').innerHTML=rows.length?rows.map(x=>{
    const status=x.status==='open'&&x.reason?.startsWith('观察升级 · ')?'观察升级':x.status==='ignored'?(x.control_active?'忽略中':'忽略结束'):
      x.status==='watching'?(x.control_active?'观察中':'观察结束'):labels[x.status]||x.status;
    return `<tr><td>${x.evidence_missing?'原事件缺失':fmt(x.event_time)}</td>
      <td>${esc(x.attack_source_ip||x.ip)}</td><td>${esc(x.location||'未知')}</td><td>${esc(x.target_ip||'--')}</td>
      <td>${esc(x.category)}</td><td>${esc(x.count)}</td>
      <td class="${x.reason?.startsWith('观察升级')?'review-escalated':''}">${esc(reviewReason(x))}</td>
      <td>${badge(status)}</td><td>${reviewActions(x)}</td></tr>`;
  }).join(''):empty(10);
}
let syncingLists = false;
async function resetFirewallLists(button) {
  if (syncingLists || !requireToken()) return;
  syncingLists = true;
  const buttons = document.querySelectorAll('[data-list-reset="blacklist"],[data-list-reset="whitelist"]');
  const feedback = $('#listSyncFeedback');
  buttons.forEach(item => item.disabled = true);
  button.textContent = '同步中…';
  feedback.textContent = '正在从防火墙读取黑白名单…';
  feedback.classList.remove('warn');
  try {
    let result, failure;
    try {
      result = await api('/api/v1/firewall-lists/refresh', {method:'POST',body:'{}',timeoutMs:35000});
    } catch (error) {
      failure = error.message;
    }
    try {
      // Reapply the cleared filters even when only the previous snapshot is available.
      await loadLists();
    } catch (error) {
      feedback.classList.add('warn');
      feedback.textContent = (failure || '设备同步成功') + ' · 列表加载失败，请刷新页面';
      return;
    }
    if (failure) {
      feedback.classList.add('warn');
      feedback.textContent = '同步未确认 · ' + failure + ' · 当前显示本地数据';
      return;
    }
    feedback.textContent = `设备回读 ${fmt(result.checked_at)} · 黑名单 ${result.blacklist} 条 · 白名单 ${result.whitelist} 条`
      + (result.reconciled ? ` · 已核实 ${result.reconciled} 条源地址解封` : '');
  } finally {
    syncingLists = false;
    buttons.forEach(item => item.disabled = false);
    button.textContent = '重置';
  }
}
function deviceRowAction(row, type) {
  const ip = (row.ip || row.network || '').replace(/\/32$/, '');
  const local = row.origin === 'local';
  const subnet = local && validDeviceNetwork(ip);
  if (local) {
    if (type !== 'whitelist' || !row.enabled || row.expires_at || (!validDeviceIp(ip) && !subnet)) {
      return '<span title="停用、限时或非 IPv4 规则仅在平台管理">仅本地</span>';
    }
  } else if (!row.device_editable) {
    return '<span title="仅支持手工添加且协议为 any 的规则">设备只读</span>';
  }
  const create = local && !subnet;
  const hint = subnet ? '查看网段内的设备白名单，按单个 IP 管理' : create ? '将单个 IP 添加到防火墙' : '核对并管理该方向的设备条目';
  return `<button class="secondary" title="${hint}" data-manage-device="${type}" data-device-ip="${esc(ip)}" data-direction="${row.direction==='dst'?'dst':'src'}" data-create="${create}">${create?'下发设备':'管理设备'}</button>`;
}
function blacklistOperation(row) {
  if (row.origin === 'firewall') return deviceRowAction(row, 'blacklist');
  if (row.actual_state === 'unblocked' && row.desired_state === 'unblocked') {
    return row.can_delete_local ? `<button class="danger" data-delete-black="${esc(row.id)}" data-history="1" data-address="${esc(row.ip)}">删除历史</button>` : '保留历史';
  }
  if (row.desired_state === 'pending_unblock') return row.actual_state === 'error' ? '请核对设备' : '—';
  if (row.can_delete_local) return `<button class="danger" data-delete-black="${esc(row.id)}" data-address="${esc(row.ip)}">删除本地</button>`;
  if (row.desired_state === 'blocked') return `<button class="danger" data-unblock="${esc(row.id)}">申请解封</button>`;
  return '待核对';
}
const cleanupButtons = [$('#clearExpiredBlack'), $('#clearHistoryBlack')].filter(Boolean);
async function cleanupBlacklist(event) {
  const button = event.currentTarget, feedback = $('#expiredFeedback');
  if (button.disabled || !requireToken()) return;
  const history = button.id === 'clearHistoryBlack';
  const endpoint = history ? '/api/v1/blacklist/history/' : '/api/v1/blacklist/expired/';
  const label = history ? '已解封历史' : '过期记录';
  cleanupButtons.forEach(item => item.disabled = true);
  feedback.textContent = '正在核对' + label + '…';
  try {
    const preview = await api(endpoint + 'preview', {cache:'no-store'});
    if (!preview.count) {
      feedback.textContent = '没有可清理的本地' + label;
      return;
    }
    const question = history
      ? `确认删除全部 ${preview.count} 条本地已解封历史？包括其他分页和筛选外记录。保留任务和审计日志，不修改防火墙名单。`
      : `确认删除全部 ${preview.count} 条已过期且未下发的本地黑名单，并撤销 ${preview.actions} 个关联待执行任务？包括其他分页和筛选外记录。不会解封或修改防火墙名单。`;
    if (!confirm(question)) {
      feedback.textContent = '已取消，名单未变更';
      return;
    }
    feedback.textContent = '正在清理…';
    const result = await api(endpoint+'cleanup', {method:'POST',body:JSON.stringify({snapshot:preview.snapshot})});
    const message = history ? `已删除 ${result.deleted} 条本地已解封历史` :
      `已删除 ${result.deleted} 条过期记录，撤销 ${result.cancelled_actions} 个待执行任务`;
    feedback.textContent = message;
    show(message);
    listInfo('blacklist').page = 1;
    const updates = await Promise.allSettled([loadBlacklist(),loadFirewallSyncTarget()]);
    if (updates.some(x=>x.status==='rejected')) feedback.textContent = message+'，请刷新查看最新名单';
  } catch (error) {
    feedback.textContent = error.message;
    show(error.message,true);
  } finally { cleanupButtons.forEach(item => item.disabled = false); }
}
cleanupButtons.forEach(button => button.addEventListener('click', cleanupBlacklist));
async function loadBlacklist() {
  ensureListControls('blacklist','#blacklistRows',listFilters);
  const rows = await listApi('blacklist','/api/v1/blacklist');
  if (!rows.length && listInfo('blacklist').page > 1) {
    listInfo('blacklist').page = 1;
    return loadBlacklist();
  }
  $('#blacklistRows').innerHTML = rows.length ? rows.map(row => {
    const location = {INTERNAL:'内网 / 保留地址',UNKNOWN:'归属地未知'}[row.location] || row.location || '待查询';
    const status = row.status_label || row.dispatch_hint || row.actual_state;
    return `<tr><td>${esc(row.ip)}</td><td>${esc(location)}</td><td><span class="list-direction">${row.direction==='dst'?'目的地址':'源地址'}</span></td>
      <td>${esc(row.description||(row.origin==='firewall'?'--':row.category==='MANUAL'?'人工封禁':row.category||'--'))}</td><td>${badge(status)}</td>
      <td>${esc(row.age_time==='Permanent'?'永久':row.age_time?row.age_time+' 分钟':fmt(row.desired_expires_at))}</td><td>${fmt(row.inserted_at||row.first_seen_at)}</td>
      <td>${esc(row.hit_count||0)}</td><td>${row.origin==='firewall'?'防火墙同步':esc('本地 · '+row.source)}</td>
      <td><div class="row-actions">${blacklistOperation(row)}</div></td></tr>`;
  }).join('') : empty(10);
}
async function loadWhitelist() {
  ensureListControls('whitelist','#whitelistRows',listFilters);
  const rows = await listApi('whitelist','/api/v1/whitelist');
  if (!rows.length && listInfo('whitelist').page > 1) {
    listInfo('whitelist').page = 1;
    return loadWhitelist();
  }
  $('#whitelistRows').innerHTML = rows.length ? rows.map(row => {
    const origin = {firewall:'防火墙同步','local+firewall':'本地 + 防火墙',local:'本地'}[row.origin] || '本地';
    const device = deviceRowAction(row, 'whitelist');
    const local = row.origin === 'firewall' ? '' :
      `<button class="danger" data-delete-white="${esc(row.id)}" data-address="${esc(row.network)}">删除本地</button>`;
    return `<tr><td>${esc(row.network)}</td><td><span class="list-direction">${row.direction==='dst'?'目的地址':'源地址'}</span></td>
      <td>${esc(row.description||row.reason||'--')}</td><td>${badge(row.status_label || (row.enabled?'已启用':'已停用'))}</td>
      <td>${esc(row.age_time==='Permanent'?'永久':row.age_time?row.age_time+' 分钟':fmt(row.expires_at))}</td><td>${fmt(row.created_at)}</td>
      <td>${esc(row.hit_count||0)}</td><td>${esc(origin)}</td><td><div class="row-actions">${device}${local}</div></td></tr>`;
  }).join('') : empty(9);
}
async function loadLists(){await Promise.all([loadBlacklist(),loadWhitelist(),loadFirewallSyncTarget().catch(()=>{})])}
function actionOperation(action) {
  if (action.release_obsolete) return '无需重试';
  if (action.action_type === 'VMWARE_RESTART') {
    if (action.asset_probe_status === 'online') return '<span class="badge ok">已在线</span>';
    if (action.asset_probe_status === 'offline') return '离线 · 请到 VMware 恢复核对';
    return '探测状态待核对';
  }
  if (action.status === 'dead') return `<button data-retry="${esc(action.id)}">重试</button>`;
  return '—';
}
const opsNoticeLabels={succeeded:'发送成功',suppressed:'重复抑制',no_channel:'无启用渠道',dead:'发送失败',pending:'等待发送',retry:'等待重试',running:'正在发送',cancelled:'已取消',unknown:'未查到发送记录'};
function renderOps(d){
 const a=d.asset_counts,n=d.notice_counts,b=d.blacklist,q=d.queue,m=d.maintenance;
 const amount=k=>q[k]?.total||0;
 const stamp=v=>v?fmt(v):'暂无记录';
 const task=amount('pending')+amount('retry')+amount('running');
 const other=Object.values(a).reduce((x,y)=>x+y,0)-(a.online||0);
 const bad=m.errors||m.stale||m.overdue||m.status==='degraded';
 const phase=m.status==='missing'?'尚无心跳':m.stale?'心跳超时':m.overdue?'维护超时':m.status==='running'?'正在维护':bad?'维护异常':m.last_success?'维护正常':'待首轮完成';
 const card=(title,value,desc,hint,warn)=>`<div class="ops-tile ${warn?'attention':''}"><span>${esc(title)}</span><strong>${esc(value)}</strong><span>${esc(desc)}</span><small>${esc(hint)}</small></div>`;
 const notificationIssue=(n.dead||0)+(n.retry||0)+(n.no_channel||0);
 const expand=$('#opsMore')?.open;
 $('#opsSummary').innerHTML=`<div class="ops-strip">
 ${card('资产探测', (a.online||0)+' 在线', (a.offline||0)+' 离线 · '+(a.degraded||0)+' 待确认','其他状态 '+(other-(a.offline||0)-(a.degraded||0))+' 台',other)}
 ${card('通知 · 近 24 小时',(n.succeeded||0)+' 发送成功',(n.suppressed||0)+' 抑制 · '+notificationIssue+' 异常','最近成功 '+stamp(d.last_notice),notificationIssue)}
 ${card('任务队列',task+' 进行中',amount('pending')+' 等待 · '+amount('running')+' 执行 · '+amount('retry')+' 重试',amount('dead')+' 历史失败',amount('retry'))}
 ${card('本地待下发',b.queued+' 已排队',b.expired+' 已过期 · '+b.missing+' 有效但无任务','仅统计封禁，按 IP 计数',b.missing)}
 ${card('数据维护',phase,'最近成功 '+stamp(m.last_success),'上轮保留 '+(m.protected||0)+' 条关联事件 · '+(m.errors||0)+' 项错误',bad)}
 </div><details id="opsMore" ${expand?'open':''}><summary>运行明细 · ${stamp(d.generated_at)}（北京时间）</summary>
 <p>通知按任务最近结果汇总，首次记录在近 24 小时内。${Object.entries(n).map(([k,v])=>esc(opsNoticeLabels[k]||k)+' '+Number(v)).join(' · ')||'暂无通知记录'}。发送成功表示渠道调用成功。</p>
 <p>任务创建最早时间　${['pending','retry','running'].filter(k=>amount(k)).map(k=>({pending:'等待',retry:'重试',running:'执行'})[k]+' '+stamp(q[k].oldest)).join(' · ')||'暂无进行中任务'}。已过期名单不会补发。</p>
 <p>维护心跳 ${stamp(m.heartbeat)} · 上轮完成 ${stamp(m.finished_at)} · 用时 ${m.duration??'--'} 秒 · 清理 ${m.removed??'--'} 条过期事件</p></details>
 ${d.problems.length?`<div class="ops-sources"><p>异常探测 · 最多展示 30 台，任一探测成功后按恢复条件确认</p>${d.problems.map(r=>`<div><b>${esc(r.name)}</b><span>${esc(r.ip)}</span><span>${esc(r.reason)}</span><span>${esc(r.detail||'暂无探测详情')}</span><span>${esc(opsNoticeLabels[r.notice]||(r.status==='degraded'?'未达到离线通知条件':'暂无通知记录'))}</span><span>最近探测 ${stamp(r.last_checked_at)}</span></div>`).join('')}</div>`:''}`;
}
async function loadOperations(){
 ensureListControls('services','#serviceRows',serviceFilters);
 ensureListControls('actions','#deadRows',actionFilters);
 const id=state.refreshId;
 const tasks=[
   api('/api/v1/operations/summary').then(d=>{if(id===state.refreshId)renderOps(d)}),
   listApi('services','/api/v1/services').then(rows=>{if(id===state.refreshId)$('#serviceRows').innerHTML=rows.length?rows.map(x=>`<tr><td>${esc(x.service)}</td><td>${badge(x.status)}</td><td>${esc(x.instance_id)}</td><td>${fmt(x.updated_at)}</td></tr>`).join(''):empty(4)}),
   listApi('actions','/api/v1/actions',{},{status:'dead'}).then(dead=>{if(id===state.refreshId)$('#deadRows').innerHTML=dead.length?dead.map(x=>`<tr><td title="创建时间 ${esc(fmt(x.created_at))}">${esc(fmt(x.updated_at||x.created_at))}</td><td>${esc(x.action_type)}${x.task_ip?'<br>'+esc(x.task_ip):''}</td><td>${esc(x.last_error||'--')}</td><td>${x.attempts}/${x.max_attempts}</td><td>${actionOperation(x)}</td></tr>`).join(''):empty(5)})
 ];
 const results=await Promise.allSettled(tasks);
 if(id!==state.refreshId)return;
 if(results[0].status==='rejected')$('#opsSummary').textContent='运行摘要暂不可用，请刷新重试';
 if(results[1].status==='rejected')$('#serviceRows').innerHTML=empty(4,'节点读取失败');
 if(results[2].status==='rejected')$('#deadRows').innerHTML=empty(5,'任务读取失败');
 const failed=results.find(r=>r.status==='rejected');
 if(failed)throw failed.reason;
}
function requireToken(){if(state.token)return true;openAuth();return false}
const reviewDialog=$('#reviewDialog'), reviewForm=$('#reviewForm');
let currentReview=null;
const reviewHints={
  approve:'申请封禁来源 IP 10000 分钟。提交后可到黑白名单查看实际下发结果。',
  reject:'仅关闭本次研判。后续事件仍按现有规则处理。',
  ignore:'在所选时段内跳过同一来源 IP、数据源及类型的重复研判，仍记录事件并执行自动封禁剧本。',
  watch:'同类事件再次达到人工研判条件时，若命中次数达到设定值或等级高于首次关联事件，将以“观察升级”重新进入待处理队列。自动封禁剧本照常运行。',
  whitelist:'仅限操作员。将这个来源 IP 加入本地永久白名单，适用于所有数据源和类型，后续匹配事件跳过自动封禁。不会修改防火墙名单。'
};
function updateReviewOptions(){
  const mode=reviewForm.elements.choice.value;
  $('#reviewHint').textContent=reviewHints[mode]||'请选择本次处置方式。';
  $('#ignoreOptions').hidden=mode!=='ignore';
  $('#watchOptions').hidden=mode!=='watch';
  reviewForm.elements.watchCount.disabled=mode!=='watch';
  $('#reviewSubmit').disabled=!mode;
  $('#reviewSubmit').textContent=mode?'确认'+reviewForm.querySelector('input[name="choice"]:checked').parentElement.textContent:'确认处理';
  $('#reviewError').textContent='';
}
reviewForm.addEventListener('change',e=>{if(e.target.name==='choice')updateReviewOptions()});
reviewForm.querySelectorAll('[data-dismiss-review]').forEach(b=>b.addEventListener('click',()=>reviewDialog.close()));
reviewDialog.addEventListener('cancel',e=>{if(reviewForm.getAttribute('aria-busy')==='true')e.preventDefault()});
async function submitReview(id,op,body){
  return api(`/api/v1/reviews/${encodeURIComponent(id)}/${op}`,{method:'POST',body:JSON.stringify(body)});
}
async function review(id,op){
  if(!requireToken())return;
  const row=reviewRowsById.get(id);
  if(!row)throw new Error('列表已更新，请重新选择');
  if(op==='claim'||op==='resume'){
    const reason=prompt((op==='claim'?'认领 '+row.ip:'恢复 '+row.ip+' 后续同类事件的正常研判')+'，请输入原因')?.trim();
    if(!reason)return;
    await submitReview(id,op,{reason});
    show(op==='claim'?'研判单已认领':'后续同类事件已恢复正常研判');
    await loadReviews();
    return;
  }
  currentReview=row;
  reviewForm.reset();
  $('#reviewContext').textContent=`来源 ${row.ip}  →  目标 ${row.target_ip||'未知'}\n${row.source} · ${row.category} · 首次等级 ${row.severity||'未知'} · 命中 ${row.count} 次`;
  reviewForm.elements.watchCount.min=Number(row.count)+1;
  reviewForm.elements.watchCount.value=Math.max(1,Number(row.count)*2);
  updateReviewOptions();
  reviewDialog.showModal();
}
document.addEventListener('click',e=>{
  const b=e.target.closest('[data-resume-review]');
  if(b)review(b.dataset.resumeReview,'resume').catch(error=>show(error.message,true));
});
reviewForm.addEventListener('submit',async e=>{
  e.preventDefault();
  if(reviewForm.getAttribute('aria-busy')==='true')return;
  const row=currentReview, op=reviewForm.elements.choice.value, body={reason:reviewForm.elements.reason.value.trim()};
  if(!op||!body.reason){$('#reviewError').textContent='请选择处置方式并填写研判原因';return}
  if(op==='ignore')body.hours=Number(reviewForm.elements.hours.value);
  if(op==='watch')body.watch_count=Number(reviewForm.elements.watchCount.value);
  if(op==='whitelist'){
    if(!confirm(`确认将 ${row.ip} 加入本地永久白名单？所有数据源的后续匹配事件都将跳过自动封禁。`))return;
    body.confirm_ip=row.ip;
  }
  const controls=[...reviewForm.querySelectorAll('button,input,select')].filter(x=>!x.disabled);
  reviewForm.setAttribute('aria-busy','true');
  controls.forEach(x=>x.disabled=true);
  try{
    const result=await submitReview(row.id,op,body);
    reviewDialog.close();
    const message={approve:'封禁任务已提交',reject:'已拒绝本次封禁',watch:'已加入持续观察',whitelist:'已加入本地白名单'};
    show(op==='ignore'?'已忽略至 '+fmt(result.control.until):message[op]);
    await loadReviews().catch(()=>show('研判已提交，请刷新列表查看结果',true));
  }catch(error){$('#reviewError').textContent=error.message}
  finally{controls.forEach(x=>x.disabled=false);reviewForm.removeAttribute('aria-busy')}
});
async function unblock(id){if(!requireToken())return;const reason=prompt('请输入解除封禁原因：');if(!reason)return;await api(`/api/v1/blacklist/${encodeURIComponent(id)}`,{method:'DELETE',body:JSON.stringify({reason})});show('解封任务已进入队列');loadBlacklist()}
async function deleteLocalListEntry(list, id, address, history=false) {
  if (!requireToken()) return;
  const label = list === 'blacklist' ? '黑名单' : '白名单';
  const reason = prompt(history ? `仅删除 ${address} 的本地已解封历史，不修改防火墙。请输入删除原因。` :
    `仅删除本地${label} ${address}，防火墙上的规则仍会保留。请输入删除原因。`)?.trim();
  if (!reason) return;
  const result = await api(`/api/v1/${list}/${encodeURIComponent(id)}/local`, {
    method:'DELETE', body:JSON.stringify({reason,history}),
  });
  show(`本地${label}已删除${result.cancelled_actions ? `，已撤销 ${result.cancelled_actions} 个待下发任务` : ''}`);
  await (list === 'blacklist' ? loadBlacklist() : loadWhitelist());
}
async function retry(id){if(!requireToken())return;const reason=prompt('确认外部依赖已恢复，并填写重试原因：');if(!reason)return;await api(`/api/v1/actions/${encodeURIComponent(id)}/retry`,{method:'POST',body:JSON.stringify({reason})});show('任务已重新入队');loadOperations()}
const loaders={overview:loadOverview,events:loadEvents,reviews:loadReviews,lists:loadLists,operations:loadOperations};
async function updateHealth(id){
  let ready = false;
  try { ready = (await api('/health/ready')).status === 'ready'; } catch {}
  if (id !== state.refreshId || state.loadFailure) return;
  $('#health').textContent = ready ? '系统就绪' : '部分服务延迟';
  $('#health').className = ready ? 'health ok' : 'health warn';
}
function warnRefresh(message){
  state.loadFailure = true;
  $('#health').textContent = message;
  $('#health').className = 'health warn';
}
async function refresh(){
  const view = state.view, id = ++state.refreshId, target = document.getElementById(view);
  if (view !== 'overview') state.overviewController?.abort();
  target.classList.add('is-loading');
  $('#refreshButton').disabled = true;
  state.loadFailure = false;
  updateHealth(id);
  try {
    const message = await loaders[view]();
    if (id !== state.refreshId) return;
    if (view === 'overview' && message) warnRefresh(message);
    if (state.token) sessionStorage.setItem('monitor3_last_view',view);
  } catch(e) {
    if (e.name === 'AbortError' || id !== state.refreshId) return;
    warnRefresh(e.status === 401 ? '等待认证' : '数据加载失败');
    if (e.status === 401 && !$('#authDialog').open) openAuth();
    else show(e.message,true);
  } finally {
    if (id === state.refreshId) {
      target.classList.remove('is-loading');
      $('#refreshButton').disabled = false;
    }
  }
}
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
document.addEventListener('click',e=>{const b=e.target.closest('button');if(!b)return;if(b.dataset.view)switchView(b.dataset.view);if(b.dataset.review)review(b.dataset.review,b.dataset.op).catch(x=>show(x.message,true));if(b.dataset.unblock)unblock(b.dataset.unblock).catch(x=>show(x.message,true));if(b.dataset.deleteBlack)deleteLocalListEntry('blacklist',b.dataset.deleteBlack,b.dataset.address,b.dataset.history==='1').catch(x=>show(x.message,true));if(b.dataset.deleteWhite)deleteLocalListEntry('whitelist',b.dataset.deleteWhite,b.dataset.address).catch(x=>show(x.message,true));if(b.dataset.retry)retry(b.dataset.retry).catch(x=>show(x.message,true));if(b.dataset.closeDialog)document.getElementById(b.dataset.closeDialog).close();if(b.dataset.listTab)setListTab(b.dataset.listTab)});
$('#refreshButton').addEventListener('click',refresh);$('#authButton').addEventListener('click',openAuth);$('#saveToken').addEventListener('click',()=>{clearOverview();state.token=$('#tokenInput').value.trim();if(state.token)sessionStorage.setItem('monitor3_token',state.token);else sessionStorage.removeItem('monitor3_token');refresh()});
$('#navToggle').addEventListener('click',()=>{const collapsed=!document.body.classList.contains('nav-collapsed');document.body.classList.toggle('nav-collapsed',collapsed);localStorage.setItem('monitor3_nav_collapsed',collapsed?'1':'0');$('#navToggle').textContent=collapsed?'›':'‹';$('#navToggle').title=collapsed?'展开侧栏':'收缩侧栏'});
if(localStorage.getItem('monitor3_nav_collapsed')==='1'){document.body.classList.add('nav-collapsed');$('#navToggle').textContent='›'}
$('#addBlacklist').addEventListener('click',()=>{if(requireToken()){$('#blackError').textContent='';$('#blackDialog').showModal()}});$('#addWhitelist').addEventListener('click',()=>{if(requireToken())$('#whiteDialog').showModal()});
$('#blackForm').addEventListener('submit',async e=>{
  e.preventDefault();
  const form=e.currentTarget, submit=form.querySelector('[type=submit]'), error=$('#blackError');
  if(submit.disabled)return;
  submit.disabled=true;
  error.textContent='';
  try{
    await api('/api/v1/blacklist',{method:'POST',body:JSON.stringify({
      ip:$('#blackIp').value.trim(),minutes:Number($('#blackMinutes').value),
      description:$('#blackDescription').value,reason:$('#blackReason').value.trim()
    })});
  }catch(x){error.textContent=x.message;return}
  finally{submit.disabled=false}
  $('#blackDialog').close();
  form.reset();
  show('人工封禁已提交，实际结果请在名单中核对');
  await loadLists();
});
$('#blackIp').addEventListener('input',()=>{$('#blackError').textContent=''});
$('#whiteForm').addEventListener('submit',async e=>{e.preventDefault();try{const local=$('#whiteExpires').value;await api('/api/v1/whitelist',{method:'POST',body:JSON.stringify({network:$('#whiteNetwork').value.trim(),reason:$('#whiteReason').value.trim(),expires_at:local?new Date(local).toISOString():null})});$('#whiteDialog').close();e.target.reset();show('云枢安全运营平台 本地白名单已生效');await loadLists()}catch(x){show(x.message,true)}});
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
    <div><strong>封禁任务与名单</strong><span id="firewallQueueSummary">正在读取</span><span id="blockReasonSummary"></span></div>
    <button id="toggleFirewallAutomatic" type="button" class="secondary" disabled>开启自动下发</button>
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
const enforcementModeText = {disabled:'下发关闭', dry_run:'模拟模式', live:'下发已启用', playbook:'仅剧本下发'};
const automaticToggle = $('#toggleFirewallAutomatic');
let automaticToggleBusy = false;
function firewallTargetLabel(target) {
  return target ? (target.host ? `${target.name} · ${target.host}:${target.port}` : target.name) : '未配置';
}
async function loadFirewallSyncTarget() {
  try {
    const result = await api('/api/v1/blacklist/sync-target');
    const {target,synchronization,enforcement,backlog} = result;
    const rules=result.automatic_rules||[], hits=result.block_results_24h||{};
    $('#blockReasonSummary').textContent=(rules.length?rules.map(r=>r.name).join('、'):'未启用 Web 自动封禁剧本')+
      ' · 近 24 小时入队 '+(hits.queued||0)+' 次，已有记录跳过 '+(hits.skipped||0)+' 次。已过期名单不补发。';
    $('#firewallSyncDevice').textContent = `${firewallTargetLabel(target)} · ${syncStatusText[synchronization.status] || synchronization.status}`
      + (synchronization.checked_at ? ` · ${fmt(synchronization.checked_at)}` : '');
    $('#firewallEnforcementDevice').textContent = `${enforcement.host || '未配置设备'} · ${enforcementModeText[enforcement.mode] || enforcement.mode}`
      + (enforcement.worker_ready ? '' : ' · 等待任务服务确认');
    $('#firewallQueueSummary').textContent = `封禁任务 ${backlog.block_jobs} · 解封任务 ${backlog.release_jobs} · 本地待处理 ${backlog.entries} 条（过期 ${backlog.entries-backlog.unexpired_entries}，未过期 ${backlog.unexpired_entries}，其中最近回读已存在 ${backlog.seen_on_device||0}）`
      + (enforcement.enabled_at && backlog.entries ? `。自动下发自 ${fmt(enforcement.enabled_at)} 起生效，之前的任务不自动补发。` : '');
    const active = ['live','playbook'].includes(enforcement.mode);
    automaticToggle.textContent = active ? '关闭自动下发' : '开启自动下发';
    automaticToggle.disabled = automaticToggleBusy || !result.can_manage_automatic_enforcement ||
      (!active && !enforcement.configured);
    $('#blackWriteStatus').textContent = enforcement.mode === 'disabled' ? '设备下发已关闭，保存后仅在 云枢安全运营平台 排队。' :
      enforcement.mode === 'dry_run' ? '当前为模拟模式，保存后将进行模拟处置。' : '保存后提交设备下发，结果可在黑名单列表核对。';
    return result;
  } catch (error) {
    $('#firewallSyncDevice').textContent = '无法读取同步配置';
    $('#firewallEnforcementDevice').textContent = '状态不可用';
    $('#blockReasonSummary').textContent='';
    $('#firewallQueueSummary').textContent = '队列状态不可用';
    automaticToggle.disabled = true;
    $('#blackWriteStatus').textContent = '设备下发状态暂不可用，保存后可在黑名单列表查看处置结果。';
    throw error;
  }
}
automaticToggle.addEventListener('click', async () => {
  if (automaticToggleBusy || !requireToken()) return;
  automaticToggleBusy = true;
  automaticToggle.disabled = true;
  try {
    const {enforcement} = await loadFirewallSyncTarget();
    const enabled = !['live','playbook'].includes(enforcement.mode);
    if (enabled && !confirm(`开启 ${enforcement.host} 的自动下发？只处理开启后产生的新任务，历史积压继续保留。`)) return;
    await api('/api/v1/blacklist/automatic-enforcement', {method:'PUT', body:JSON.stringify({
      enabled, target_id:enforcement.id, target_host:enforcement.host, target_port:enforcement.port,
    })});
    let result = await loadFirewallSyncTarget();
    for (let attempt = 0; !result.enforcement.worker_ready && attempt < 5; attempt += 1) {
      await new Promise(resolve => setTimeout(resolve, 600));
      result = await loadFirewallSyncTarget();
    }
    show(result.enforcement.worker_ready ? (enabled ? '自动下发已开启，仅处理新任务' : '自动下发已关闭') :
      '开关已保存，等待任务服务确认');
  } catch (error) {
    show(error.message, true);
  } finally {
    automaticToggleBusy = false;
    await loadFirewallSyncTarget().catch(() => {});
  }
});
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
document.addEventListener('DOMContentLoaded', () => {
  document.querySelectorAll('.table-wrap > table').forEach(table => {
    const header = table.tHead?.rows[0];
    if (!header) return;
    const labels = Array.from(header.cells, cell => cell.textContent.trim() || '选择');
    table.classList.add('responsive-table');
    table.setAttribute('role', 'table');
    table.tHead.setAttribute('role', 'rowgroup');
    header.setAttribute('role', 'row');
    for (const cell of header.cells) {
      cell.setAttribute('role', 'columnheader');
      cell.dataset.column = labels[cell.cellIndex];
      if (cell.querySelector('input[type=checkbox]')) cell.classList.add('responsive-select-all');
    }
    const labelRows = () => {
      for (const body of table.tBodies) {
        body.setAttribute('role', 'rowgroup');
        for (const row of body.rows) {
          row.setAttribute('role', 'row');
          let column = 0;
          for (const cell of row.cells) {
            cell.setAttribute('role', 'cell');
            if (cell.colSpan === 1) {
              cell.dataset.column = labels[column] || '';
              if (!cell.children.length && cell.textContent.trim()) {
                cell.classList.add('table-text');
                if (!cell.hasAttribute('title')) cell.title = cell.textContent.trim();
              }
            }
            column += cell.colSpan;
          }
        }
      }
    };
    labelRows();
    new MutationObserver(labelRows).observe(table, {childList:true, subtree:true});
  });
});

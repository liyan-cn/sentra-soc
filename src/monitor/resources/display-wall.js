'use strict';
const $=s=>document.querySelector(s),esc=v=>String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const fmt=v=>v?new Date(v).toLocaleString('zh-CN',{hour12:false,timeZone:'Asia/Shanghai'}):'--',num=v=>Number(v||0).toLocaleString('zh-CN');
let token=sessionStorage.getItem('monitor3_token')||'',busy=false;
const assetTypes=[
 ['physical','物理机','#31ded0'],['virtual','虚拟机','#529aff'],
 ['network','网络设备','#b598ff'],['site','网络出口','#ffaf4d'],
 ['server','未分类服务器','#78cf7c'],['other','其他','#a5bacc']
];
function renderAssets(groups){
 const rows=assetTypes.map(([key,label,color],i)=>{
   const source=groups.find(g=>g.category===key);
   return {label,color,online:source?.online||0,total:source?.total||0,show:i<4||source?.total};
 }).filter(r=>r.show);
 const online=rows.reduce((a,r)=>a+r.online,0), total=rows.reduce((a,r)=>a+r.total,0);
 $('#assetSummary').textContent='在线 '+num(online)+' / '+num(total)+' · 含出口';
 let start=0;
 const point=n=>[100+93*Math.sin(n*2*Math.PI),100-93*Math.cos(n*2*Math.PI)].join(' ');
 const pieces=rows.map(r=>{
   if(!r.online)return '';
   const end=start+r.online/online;
   const shape=r.online===online?'<circle cx="100" cy="100" r="93"':'<path d="M100 100 L'+point(start)+' A93 93 0 '+(end-start>.5?1:0)+' 1 '+point(end)+' Z"';
   start=end;
   return shape+' fill="'+r.color+'"><title>'+r.label+' · '+r.online+' 台在线 · '+(r.online/online*100).toFixed(1)+'%</title>'+(r.online===online?'</circle>':'</path>');
 }).join('');
 $('#assets').innerHTML=`<svg viewBox="0 0 200 200" role="img" aria-label="各类资产在线数量占比"><g stroke="#0a1e30" stroke-width="2">${pieces||'<circle cx="100" cy="100" r="93" fill="#18374a"/>'}</g>${online?'':'<text x="100" y="105" text-anchor="middle">暂无在线资产</text>'}</svg>
 <div class="legend"><small>资产类型 <span>在线 / 总数</span></small>${rows.map(r=>`<div><svg width="12" height="12"><rect width="12" height="12" rx="3" fill="${r.color}"/></svg>${r.label}<span><b>${num(r.online)}</b> / ${num(r.total)}</span></div>`).join('')}</div>`;
}
function centerLabel(c){
 return !c?'未定位':c.mode==='manual'?'手动定位':Date.now()-Date.parse(c.updated_at)>86400000?'公网出口估算 · 上次定位':'公网出口估算';
}
function renderGeo(rows,unknown,center){
 const longitude=lon=>lon < -70 ? lon+360 : lon;
 const located=Number.isFinite(center?.lat)&&Number.isFinite(center?.lon);
 const caption=located?`${Math.abs(center.lat).toFixed(6)}°${center.lat<0?'S':'N'} · ${Math.abs(center.lon).toFixed(6)}°${center.lon<0?'W':'E'}`:'等待管理员设置中心位置';
 const points=rows.filter(r=>Number.isFinite(r.lat)&&Number.isFinite(r.lon)&&
   !/internal|reserved|内网|保留地址/i.test(r.location)).slice(0,10)
   .map(r=>({...r,x:longitude(r.lon),y:-r.lat}));
 $('#geoSummary').textContent='24H · 公网来源';
 const xs=points.map(p=>p.x),ys=points.map(p=>p.y);
 if(located){xs.push(longitude(center.lon));ys.push(-center.lat)}
 const west=Math.min(103,...xs),east=Math.max(121,...xs);
 const north=Math.min(-40,...ys),south=Math.max(-22,...ys);
 const scale=Math.min(9.8,590/(east-west),285/(south-north));
 const dx=480-scale*(west+east)/2,dy=200-scale*(north+south)/2;
 const land=[-3600,0,3600].map(x=>`<use href="#coast" x="${x}"/>`).join('');
 const hx=located?dx+scale*longitude(center.lon):480,hy=located?dy-scale*center.lat:382;
 const arcs=[],labels=[];
 const sorted=points.map(r=>({...r,x:dx+scale*r.x,y:dy+scale*r.y})).sort((a,b)=>a.x-b.x);
 const mid=Math.ceil(sorted.length/2);
 for(const [side,items] of [[-1,sorted.slice(0,mid)],[1,sorted.slice(mid)]]){
   items.sort((a,b)=>a.y-b.y).forEach((r,i)=>{
     const x=r.x,y=r.y, tx=480+side*307,ty=200+(i-(items.length-1)/2)*76;
     const title=esc(r.location)+' · '+num(r.sources)+' 个公网 IP · '+num(r.events)+' 条';
     const near=Math.hypot(x-hx,y-hy)<18;
     const bend=near?`C${x-52} ${y-58} ${hx+52} ${hy-58}`:`Q${(hx+x)/2+side*42} ${(hy+y)/2-48}`;
     const route=`M${x} ${y} ${bend} ${hx} ${hy}`;
     arcs.push(`<path class="route" d="${route}"/><path class="attack-arc speed-${i%3}" d="${route}"/>`);
     labels.push(`<g><title>${title}</title><path class="leader" d="M${x} ${y}L${tx} ${ty}"/><circle class="wave" cx="${x}" cy="${y}" r="7"/><circle class="origin" cx="${x}" cy="${y}" r="6"/><text x="${tx+side*8}" y="${ty-4}" text-anchor="${side<0?'end':'start'}">${esc(r.location.length>8?r.location.slice(0,7)+'…':r.location)}</text><text class="hits" x="${tx+side*8}" y="${ty+19}" text-anchor="${side<0?'end':'start'}">${num(r.events)} 条</text></g>`);
   });
 }
 $('#regions').innerHTML=`<svg viewBox="0 0 960 460" role="img" aria-label="近24小时公网攻击来源分布，按城市聚合"><defs><path id="coast" d="${landPath}"/><linearGradient id="ocean"><stop stop-color="#071724"/><stop offset=".23" stop-color="#071724" stop-opacity="0"/><stop offset=".77" stop-color="#071724" stop-opacity="0"/><stop offset="1" stop-color="#071724"/></linearGradient></defs>
 <g class="land" transform="translate(${dx} ${dy}) scale(${scale/10})">${land}</g>
 <rect width="960" height="460" fill="url(#ocean)"/>${arcs.join('')}${labels.join('')}
 <path class="leader hub-line" d="M${hx} ${hy} L480 395"/>
 <circle cx="${hx}" cy="${hy}" r="9" class="hub"><title>SOC 中心 · ${caption}</title></circle>
 <text x="480" y="417" text-anchor="middle">SOC 中心</text>
 <text class="coordinate" x="480" y="443" text-anchor="middle">${caption}</text></svg>
 ${points.length?'':'<small>近 24 小时暂无可定位的公网攻击来源</small>'}`;
}
let latest;
function render(d){
 renderAssets(d.totals.asset_groups||[]);
 renderGeo(d.geography,d.totals.unlocated_events,d.soc_center);
 $('#centerSettings').hidden=!d.can_set_center;
 latest=d;
 renderTrend();
 $('#wallStatus').textContent='已更新 · '+fmt(d.generated_at);
}
function renderTrend(){
 if(!latest)return;
 const end=Math.floor(Date.parse(latest.generated_at)/3600000);
 const counts=new Map(latest.hourly.map(x=>[Date.parse(x.hour+':00:00Z')/3600000,+x.events]));
 const values=Array.from({length:24},(_,i)=>counts.get(end-23+i)||0);
 const max=Math.max(...values),hour=i=>String((end-23+i+8)%24).padStart(2,'0');
 $('#peak').textContent=max?'近24小时 · 峰值 '+hour(values.indexOf(max))+' 时 · '+num(max)+' 条':'近24小时暂无告警';
 const el=$('#trend'),w=el.clientWidth,h=el.clientHeight;
 if(!w||!h)return;
 const left=Math.max(40,num(max).length*9+10),bottom=h-23,step=(w-left-18)/23;
 const ticks=h>150?4:2, ceiling=Math.max(ticks,Math.ceil(max/ticks)*ticks);
 const points=values.map((v,i)=>[left+step*i,bottom-v/ceiling*(bottom-22)]);
 const grid=Array.from({length:ticks+1},(_,i)=>{
   const y=bottom-(bottom-22)*i/ticks;
   return `<line x1="${left}" x2="${w-18}" y1="${y}" y2="${y}"/><text x="${left-8}" y="${y+4}" text-anchor="end">${num(ceiling*i/ticks)}</text>`;
 });
 const marks=points.map(([x,y],i)=>`<circle cx="${x}" cy="${y}" r="4" fill="${values[i]===max&&max?'#ffb15c':'#30dfd1'}"><title>${hour(i)} 时 · ${num(values[i])} 条</title></circle>${i%Math.max(1,Math.ceil(28/step))===0?`<text x="${x}" y="${h-4}">${hour(i)}</text>`:''}${step>num(values[i]).length*9+10&&h>120?`<text x="${x}" y="${y-9}">${num(values[i])}</text>`:''}`);
 el.innerHTML=`<svg viewBox="0 0 ${w} ${h}" text-anchor="middle" role="img" aria-label="近24小时攻击趋势折线图"><defs><linearGradient id="wash" x2="0" y2="1"><stop stop-color="#29e8db" stop-opacity=".35"/><stop offset="1" stop-color="#29e8db" stop-opacity="0"/></linearGradient></defs>${grid.join('')}<polygon fill="url(#wash)" points="${left},${bottom} ${points.join(' ')} ${w-18},${bottom}"/><polyline class="trend-line" points="${points.join(' ')}" fill="none" stroke="#30dfd1" stroke-width="2.5"/>${marks.join('')}</svg>`;
}
window.addEventListener('resize',renderTrend);
const centerDialog=$('#centerDialog');
function showCenter(c){
 $('#centerInfo').textContent=c?centerLabel(c)+' · '+fmt(c.updated_at)+'（北京时间）':'尚未设置中心位置';
 $('#centerLat').value=c?.lat??'';
 $('#centerLon').value=c?.lon??'';
}
$('#centerSettings').onclick=()=>{
 showCenter(latest.soc_center);
 $('#centerResult').textContent='';
 centerDialog.showModal();
};
$('#centerClose').onclick=()=>centerDialog.close();
let saving=false, revision=0;
async function saveCenter(body){
 if(saving)return;
 saving=true;
 const buttons=centerDialog.querySelectorAll('button:not(#centerClose)');
 buttons.forEach(b=>b.disabled=true);
 const status=$('#centerResult');
 status.textContent=body.mode==='auto'?'正在通过服务器查询 IPIP…':'正在保存…';
 try{
   const res=await fetch('/api/v1/display/center',{method:'PUT',headers:{Authorization:'Bearer '+token,'Content-Type':'application/json'},body:JSON.stringify(body),signal:AbortSignal.timeout(15000)});
   const result=await res.json();
   if(!res.ok)throw Error(result.error?.message||'定位更新失败');
   revision++;
   latest.soc_center=result.data;
   showCenter(result.data);
   renderGeo(latest.geography,latest.totals.unlocated_events,result.data);
   status.textContent='已保存，大屏位置已更新。';
 }catch(e){status.textContent=e.message}
 finally{buttons.forEach(b=>b.disabled=false);saving=false}
}
$('#centerAuto').onclick=()=>saveCenter({mode:'auto'});
$('#centerManual').onsubmit=e=>{
 e.preventDefault();
 saveCenter({mode:'manual',lat:$('#centerLat').valueAsNumber,lon:$('#centerLon').valueAsNumber});
};
async function refresh(){
 if(busy)return;
 busy=true;
 const startRevision=revision;
 try{
   const r=await fetch('/api/v1/display/overview?view=wall',{headers:{Authorization:'Bearer '+token},cache:'no-store',signal:AbortSignal.timeout(15000)});
   if([401,403].includes(r.status)){
     $('#displayAuth').classList.remove('hidden');
     token='';sessionStorage.removeItem('monitor3_token');
     throw Error('请重新输入有效访问令牌');
   }
   if(!r.ok){
     const body=await r.json().catch(()=>({}));
     const code=body.error?.code;
     const message=['DATABASE_BUSY','DATABASE_INTEGRITY'].includes(code)?body.error.message:
       r.status===429?'请求频繁，请稍后重试':'大屏服务暂不可用（HTTP '+r.status+'）';
     throw Error(message);
   }
   const data=(await r.json()).data;
   if(startRevision===revision)render(data);
   $('#displayAuth').classList.add('hidden');
   $('#displayToken').value='';
   $('#loginStatus').textContent='';
 }catch(e){
   const msg=e.name==='TimeoutError'?'大屏请求超时':e.name==='TypeError'?'无法连接大屏服务':e.message;
   const retry=token?'，30 秒后自动重试':'';
   $('#loginStatus').textContent=$('#wallStatus').textContent='更新失败 · '+msg+retry;
 }
 finally{busy=false}
}
$('#displayAuthForm').addEventListener('submit',e=>{e.preventDefault();token=$('#displayToken').value.trim();sessionStorage.setItem('monitor3_token',token);refresh()});$('#fullScreen').addEventListener('click',()=>document.fullscreenElement?document.exitFullscreen():document.documentElement.requestFullscreen());setInterval(()=>$('#wallClock').textContent=fmt(Date.now()),1000);if(token)refresh();setInterval(()=>{if(token)refresh()},30000);

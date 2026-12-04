const fs=require('node:fs');
const vm=require('node:vm');
const assert=require('node:assert/strict');
const source=fs.readFileSync('src/monitor/resources/dashboard.js','utf8');
const start=source.indexOf('function renderVpn(');
const render=source.slice(start,source.indexOf('\n}',start)+2);
const summary={}, monitor={};
const context=vm.createContext({$:s=>s==='#vpnSummary'?summary:monitor,
  esc:v=>String(v).replaceAll('<','&lt;').replaceAll('>','&gt;'),fmt:v=>v});
vm.runInContext(render,context);
for(const client_ip of ['', '203.0.113.8']) {
  context.renderVpn([{username:'<alice>', virtual_ip:'10.40.90.8',client_ip,last_seen_at:'2026-09-11'}]);
  assert.equal(summary.textContent,'1 近期活跃会话');
  assert.ok(monitor.innerHTML.includes('VPN 10.40.90.8'));
  assert.ok(monitor.innerHTML.includes('&lt;alice&gt;'));
  assert.ok(!/审计/.test(monitor.innerHTML));
  assert.equal(monitor.innerHTML.includes('客户端 203.0.113.8'), Boolean(client_ip));
  assert.ok(monitor.innerHTML.includes(client_ip?'归属地暂不可用':'公网地址未上报'));
}
for(const session_origin of ['activity','login','audit+activity']) {
  context.renderVpn([{username:'alice',virtual_ip:'10.40.90.8',client_ip:'203.0.113.8',
    location:'中国/四川/成都',session_origin,login_at:'08:00',last_seen_at:'08:10'}]);
  assert.ok(monitor.innerHTML.includes('归属地 中国/四川/成都'));
  assert.ok(!monitor.innerHTML.includes('审计'));
  assert.ok(monitor.innerHTML.includes('最近活动 08:10'));
  assert.ok(monitor.innerHTML.includes(session_origin==='activity'?'登录时间未上报':'登录 08:00'));
}
context.renderVpn([{username:'alice',client_ip:'203.0.113.8',location:'<img src=x>'}]);
assert.ok(!monitor.innerHTML.includes('<img'));
context.renderVpn([{username:'bob',virtual_ip:'',login_at:'2026-09-11'}]);
assert.ok(monitor.innerHTML.includes('地址未上报'));
context.renderVpn([]);
assert.equal(monitor.innerHTML,'');
console.log('VPN display checks passed');

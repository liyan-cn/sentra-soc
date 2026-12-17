const vm=require('node:vm'),fs=require('node:fs'),assert=require('node:assert/strict');
const js=fs.readFileSync('src/monitor/resources/automation.js','utf8');
const nodes=new Map();
const $=id=>{
 if(!nodes.has(id))nodes.set(id,{value:'',innerHTML:'',dataset:{},addEventListener(type,cb){this[type]=cb}});
 return nodes.get(id);
};
const items=[
 {id:'a',name:'WAF',origin:'server',mode:'active',source_ip:'192.0.2.1',parser:'huawei_waf'},
 {id:'b',name:'VPN',origin:'server',mode:'vpn',source_ip:'192.0.2.1',parser:'huawei_vpn'},
 {id:'c',name:'branch',origin:'web',mode:'observing',source_ip:'192.0.2.2',parser:'huawei_waf'},
 {id:'discovery:d',name:'remote',origin:'discovered',mode:'active',source_ip:'192.0.2.3',parser:'h3c_security'}
].map(r=>({...r,status:'ready',can_switch:r.mode!=='vpn',events:r.mode==='vpn'?null:2,lines:15}));
let admin=true;
const ctx=vm.createContext({$,URLSearchParams,document:{querySelectorAll:()=>[]},esc:String,fmt:String,
 api:async p=>p.endsWith('/fleet')?{items,admin,parser_labels:{huawei_waf:'华为防火墙综合解析器'},audit_labels:{session:'网络会话'}}:Object.fromEntries(items.map(row=>[row.id,{sample_count:1,candidate_count:0,audit_count:1,audit:{session:1}}]))});
vm.runInContext(js.slice(js.indexOf('const percent ='),js.indexOf('let pendingDeviceConfirmId')),ctx);
(async()=>{
 await ctx.loadDiscovery();
 const rows=()=>$('#discoveryRows').innerHTML;
 assert.equal((rows().match(/data-source-index=/g)||[]).length,4);
 assert.equal((rows().match(/192.0.2.1/g)||[]).length,2);
 assert.equal((rows().match(/data-source-op="switch"/g)||[]).length,3);
 assert.match(rows(),/正式启用/);
 assert.match(rows(),/华为防火墙综合解析器/);
 assert.equal((rows().match(/data-source-op="audit"/g)||[]).length,3);
 assert.equal(ctx.qualityText({sample_count:8,audit_count:8,candidate_count:0}),'识别审计 8 行');
 items[0].audit=[{kind:'session',lines:13,seen:'12:00'}];
 $('#accessDialog').showModal=()=>{};
 const audit={dataset:{sourceOp:'audit'},closest:()=>({dataset:{sourceIndex:'0'}})};
 await $('#discoveryRows').click({target:{closest:()=>audit}});
 assert.match($('#accessContent').innerHTML,/网络会话 · 13 行/);
 $('#fleetOrigin').value='web';$('#fleetOrigin').input();
 assert.match(rows(),/branch/);assert.doesNotMatch(rows(),/h3c_security/);
 $('#fleetReset').onclick();$('#fleetSearch').value='192.0.2.3';$('#fleetSearch').input();
 assert.match(rows(),/remote/);assert.doesNotMatch(rows(),/branch/);
 $('#fleetReset').onclick();admin=false;await ctx.loadDiscovery();
 assert.doesNotMatch(rows(),/data-source-op="remove"/);
 assert.equal($('#fleetNew').hidden,true);
 console.log('Unified access, filters, admin actions and VPN separation passed');
})().catch(e=>{console.error(e);process.exitCode=1});

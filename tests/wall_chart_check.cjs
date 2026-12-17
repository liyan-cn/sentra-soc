const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict');
const nodes=new Map();const get=s=>{if(!nodes.has(s))nodes.set(s,{innerHTML:'',addEventListener(){}});return nodes.get(s)};
const ctx=vm.createContext({window:{addEventListener(){}},landPath:'',document:{querySelector:get},sessionStorage:{getItem:()=>''},setInterval(){}});
vm.runInContext(fs.readFileSync('src/monitor/resources/display-wall.js','utf8'),ctx);
Object.assign(get('#trend'),{clientWidth:610,clientHeight:255});
const d={generated_at:'2026-09-13T08:45:00Z',hourly:[{hour:'2026-09-13T08',events:12}],
 totals:{unlocated_events:336},geography:[{lat:33,lon:109,location:'test',events:4},{lat:1,lon:2,location:'INTERNAL'}],
 soc_center:{lat:30.658529,lon:104.075546,mode:'auto'}};
ctx.render(d);
assert.equal((get('#trend').innerHTML.match(/<circle /g)||[]).length,24);
assert.match(get('#trend').innerHTML,/class="trend-line"/);
assert.match(get('#peak').textContent,/12 条/);
assert.equal(get('#geoSummary').textContent,'24H · 公网来源');
const map=get('#regions').innerHTML;
assert.doesNotMatch(map,/公网出口估算|未定位 336|INTERNAL|NaN/);
assert.match(map,/>SOC 中心<\/text>/);
const [_,x,y]=map.match(/cx="([^"]+)" cy="([^"]+)" r="9" class="hub"/);
assert.ok(map.match(/class="attack-arc speed-\d" d="([^"]+)"/)[1].endsWith(' '+x+' '+y));
ctx.render({...d,hourly:[],geography:[]});
assert.match(get('#peak').textContent,/暂无告警/);
assert.doesNotMatch(get('#trend').innerHTML,/NaN/);
console.log('Wall chart and projected SOC marker passed');

async function checkWallRefresh(){
  let cleared=false,hidden=false;
  ctx.sessionStorage.removeItem=()=>{cleared=true};
  ctx.AbortSignal=AbortSignal;
  get('#displayAuth').classList={add(){hidden=true},remove(){hidden=false}};
  vm.runInContext("token='test-token'",ctx);
  ctx.fetch=async()=>({status:503,ok:false,json:async()=>({error:{code:'DATABASE_INTEGRITY',message:'数据库读取异常'}})});
  await ctx.refresh();
  assert.match(get('#loginStatus').textContent,/数据库读取异常.*30 秒/);
  assert.equal(cleared,false);
  ctx.fetch=async()=>{throw Object.assign(new Error(),{name:'TimeoutError'})};
  await ctx.refresh();
  assert.match(get('#wallStatus').textContent,/请求超时/);
  assert.equal(cleared,false);
  ctx.fetch=async(url,options)=>{
    assert.equal(url,'/api/v1/display/overview?view=wall');
    assert.equal(options.headers.Authorization,'Bearer test-token');
    return {status:200,ok:true,json:async()=>({data:d})};
  };
  await ctx.refresh();
  assert.equal(hidden,true);
  assert.equal(get('#loginStatus').textContent,'');
  ctx.fetch=async()=>({status:401,ok:false});
  await ctx.refresh();
  assert.equal(cleared,true);
  assert.equal(hidden,false);
  assert.match(get('#loginStatus').textContent,/有效访问令牌/);
  console.log('Wall refresh, error classification and token retention passed');
}
checkWallRefresh().catch(err=>{console.error(err);process.exitCode=1});

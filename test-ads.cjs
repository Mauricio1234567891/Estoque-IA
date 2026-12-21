const assert=require('node:assert/strict'),fs=require('node:fs'),vm=require('node:vm'),crypto=require('node:crypto');
const html=fs.readFileSync('app.html','utf8'),server=fs.readFileSync('server.js','utf8'),home=fs.readFileSync('index.html','utf8');
for(const file of [home,html]) for(const s of file.matchAll(/<script[^>]*>([\s\S]*?)<\/script>/g))new vm.Script(s[1]);
assert.equal(home.match(/<video /g).length,1);
for(const m of home.matchAll(/href="#([^"]+)"/g))assert(home.includes('id="'+m[1]+'"'));
assert(html.includes("products=p;$('startGuide')"));
const data=new Map(),events=[],fields={},ctx={crypto,location:{hostname:'estoque-ia.netlify.app'},localStorage:{getItem:k=>data.get(k),setItem:(k,v)=>data.set(k,v),removeItem:k=>data.delete(k)},window:{gtag:(...args)=>events.push(args)},isBillingAdmin:true,setTimeout:()=>1,clearTimeout:()=>{},$:k=>fields[k]??={value:'test',textContent:''},saveSession:()=>{},boot:async()=>{},mpTestMode:false,mpEnabled:true,mpBillingAllowed:t=>t!=='internal',secret:'fake',mpProvider:'MERCADO_PAGO',PUBLIC_PLANS:{PRO:{amount:99.90}},PLAN_LIMITS:{},app:{get:(path,auth,fn)=>ctx.lookup=fn},auth:()=>{}};
vm.createContext(ctx);
vm.runInContext(html.slice(html.indexOf('function adsEvent'),html.indexOf('function daysLeft')),ctx);
vm.runInContext(server.slice(server.indexOf('function commercialReceipt'),server.indexOf("app.post('/billing/checkout'")),ctx);
(async()=>{
const user={role:'ADMIN',tenant_id:'shop'};
assert.equal(ctx.commercialReceipt('abc',{...user,tenant_id:'internal'}),null);
ctx.mpTestMode=true;assert.equal(ctx.commercialReceipt('abc',user),null);ctx.mpTestMode=false;
let row={status:'ACTIVE',billing_provider:'MERCADO_PAGO',provider_subscription_id:'abc',plan:'PRO',current_period_end:new Date(Date.now()+86400000)},answer;
ctx.db={query:async()=>({rows:[row]})};
async function check(){await ctx.lookup({user},{json:s=>answer=s},e=>{throw e});ctx.checkPaid(answer)}
await check();assert.equal(answer.ads_paid_amount,null);ctx.rememberCheckout(answer.ads_receipt);await check();assert.equal(events.length,0);
row.billing_last_charge_at=new Date();row.status='PENDING';await check();assert.equal(events.length,0);
row.status='ACTIVE';await check();await check();assert.equal(events.length,1);assert.equal(events[0][2].value,99.90);assert.equal(events[0][2].currency,'BRL');assert.equal(events[0][2].send_to,'AW-18623912711/aJZ0CIWFnMgdEIe2ybBF');
row.provider_subscription_id='existing';await check();assert.equal(events.length,1);
ctx.$('regEmail').value='demo@example.invalid';ctx.$('regPass').value='test-123456';
ctx.call=async()=>{throw Error('invalid')};await ctx.register();assert.equal(events.length,1);
ctx.call=async()=>({tenant:{id:'abc',status:'TRIAL'},access_token:'test'});await ctx.register();assert.equal(events.length,2);assert.equal(events[1][2].send_to,'AW-18623912711/uD3oCKm-2skdEIe2ybBF');
ctx.window.gtag=()=>{throw Error('blocked')};await ctx.register();assert.equal(ctx.$('regMsg').className,'ok');
console.log('OK: JS, links, signup, blocked tag, rejected registration, test and existing accounts, pending and active subscriptions, amount, deduplication');
})()

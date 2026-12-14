import {strict as assert} from 'node:assert';
import pg from 'pg';
import crypto from 'node:crypto';
for(const key of Object.keys(process.env)) if(key.startsWith('MP_') || key.startsWith('SUPABASE_') || key==='LEGAL_PROVIDER_CPF') delete process.env[key];
process.env.JWT_SECRET=crypto.randomUUID();
process.env.DATABASE_URL='postgresql://test:test@db.invalid.supabase.co:5432/postgres';
let calls=0;
pg.Pool.prototype.query = async function(sql) {
  if(sql.startsWith('SELECT * FROM users WHERE lower(email)')) return {rows:[]};
  assert.equal(sql,'SELECT 1');
  calls++;
  return {rows:[{}]};
};
const {handler}=await import('./netlify/functions/api.mjs');
async function check(path,expected,body){
  const out=await handler({path,httpMethod:body?'POST':'GET',headers:{host:'localhost','content-type':'application/json'},body:body&&JSON.stringify(body),queryStringParameters:{}},{});
  assert.equal(out.statusCode,expected,path+' returned '+out.statusCode);
  console.log(path,out.statusCode);
  return out;
}
assert.match((await check('/',200)).body,/Estoque/i);
await check('/index.html',200);
assert.equal(JSON.parse((await check('/health',200)).body).ok,true);
await check('/me',401);
await check('/products',401);
await check('/webhooks/mercadopago',503,{type:'payment'});
process.env.MP_WEBHOOK_SECRET=crypto.randomUUID();
process.env.MP_ACCESS_TOKEN=crypto.randomUUID();
await check('/webhooks/mercadopago',401,{type:'payment'});
await check('/auth/login',401,{});
await check('/server.js',404);
await check('/.env',404);
assert.equal(calls,1);

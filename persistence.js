'use strict';
/* Permanent persistence (WESAL B2 pattern, adapted to JSON DB):
 * encrypted snapshot to Backblaze B2/S3, restored on boot. Render free
 * disk/memory resets on sleep/redeploy wiped accounts+links (2026-12-26/28).
 * Env: BACKUP_S3_ENDPOINT, BACKUP_S3_BUCKET, S3_ACCESS_KEY_ID,
 * S3_SECRET_ACCESS_KEY (optional BACKUP_S3_KEY/REGION). Inert when unset.
 * Fail-closed: restore failure => never overwrite remote snapshot;
 * empty local DB never overwrites existing remote snapshot. */
const crypto = require('crypto');
function deriveRegion(ep){try{const h=new URL(ep).host;const m=h.match(/^s3[.-]([a-z0-9-]+)\.(?:backblazeb2|amazonaws)\.com$/i);return m?m[1]:'auto';}catch{return'auto';}}
function config(env=process.env){
  let endpoint=(env.BACKUP_S3_ENDPOINT||'').trim().replace(/\/$/,'');
  const bucket=(env.BACKUP_S3_BUCKET||'').trim(),accessKey=(env.S3_ACCESS_KEY_ID||'').trim(),secretKey=(env.S3_SECRET_ACCESS_KEY||'').trim();
  if(!endpoint||!bucket||!accessKey||!secretKey)return null;
  const insecure=/^http:\/\//i.test(endpoint);
  if(!/^https?:\/\//i.test(endpoint))endpoint='https://'+endpoint;
  try{const u=new URL(endpoint);if(u.pathname==='/'+bucket){u.pathname='/';endpoint=u.origin;}}catch{}
  const r=(env.BACKUP_S3_REGION||'').trim();
  return{endpoint,bucket,accessKey,secretKey,insecure,region:(r&&r!=='auto')?r:deriveRegion(endpoint),key:env.BACKUP_S3_KEY||'prank-backup/prank-db.json'};
}
function sign(method,url,hash,cfg,now=new Date()){
  const d=now.toISOString().replace(/[:-]|\.\d{3}/g,''),ds=d.slice(0,8);
  const headers={host:url.host,'x-amz-content-sha256':hash,'x-amz-date':d};
  const sh=Object.keys(headers).sort().join(';');
  const ch=Object.keys(headers).sort().map(k=>`${k}:${headers[k]}\n`).join('');
  const canon=[method,url.pathname,'',ch,sh,hash].join('\n');
  const scope=`${ds}/${cfg.region}/s3/aws4_request`;
  const toSign=['AWS4-HMAC-SHA256',d,scope,crypto.createHash('sha256').update(canon).digest('hex')].join('\n');
  const k=(key,msg)=>crypto.createHmac('sha256',key).update(msg).digest();
  const sk=k(k(k(k('AWS4'+cfg.secretKey,ds),cfg.region),'s3'),'aws4_request');
  headers.Authorization=`AWS4-HMAC-SHA256 Credential=${cfg.accessKey}/${scope}, SignedHeaders=${sh}, Signature=${crypto.createHmac('sha256',sk).update(toSign).digest('hex')}`;
  return headers;
}
const objUrl=cfg=>new URL(`${cfg.endpoint}/${cfg.bucket}/${cfg.key.split('/').map(encodeURIComponent).join('/')}`);
const status={configured:false,lineage:'unknown',restoreFailed:false,lastUploadAt:null,lastUploadBytes:null,lastError:null,uploads:0,failures:0,lastRestoreResult:null};
const getStatus=()=>({...status});
function recordError(e){status.lastError=String(e&&e.message||e).slice(0,300);status.failures++;}
async function errCode(r){try{const t=await r.text();const m=t.match(/<Code>([^<]+)<\/Code>/);return m?m[1]:'';}catch{return'';}}
const MAGIC=Buffer.from('PRANKBK1','ascii');
function encKey(env=process.env){const s=(env.PRANK_BACKUP_KEY||'').trim()||(env.SERVER_SECRET||'').trim();return s?crypto.createHash('sha256').update('prank-backup-snapshot-v1:'+s).digest():null;}
function encrypt(plain,env=process.env){const key=encKey(env);if(!key)throw new Error('backup encryption key missing');const iv=crypto.randomBytes(12);const c=crypto.createCipheriv('aes-256-gcm',key,iv);const enc=Buffer.concat([c.update(plain),c.final()]);return Buffer.concat([MAGIC,iv,c.getAuthTag(),enc]);}
function decrypt(buf,env=process.env){
  if(buf.length>=8&&buf.subarray(0,8).equals(MAGIC)){const key=encKey(env);if(!key)throw new Error('backup encryption key missing');const d=crypto.createDecipheriv('aes-256-gcm',key,buf.subarray(8,20));d.setAuthTag(buf.subarray(20,36));try{return Buffer.concat([d.update(buf.subarray(36)),d.final()]);}catch{throw new Error('backup snapshot failed authentication');}}
  throw new Error('unrecognized backup snapshot');
}
async function head(cfg){const url=objUrl(cfg);const h=crypto.createHash('sha256').update('').digest('hex');const r=await fetch(url,{method:'HEAD',headers:sign('HEAD',url,h,cfg),signal:AbortSignal.timeout(10000)});if(r.status===404)return null;if(!r.ok)throw new Error(`backup head HTTP ${r.status} ${await errCode(r)}`.trim());return{bytes:parseInt(r.headers.get('content-length')||'0',10)||null};}
/** Returns parsed DB object or null (no snapshot / not configured). Never throws. */
async function restore(env=process.env){
  const cfg=config(env);status.configured=!!cfg;
  if(!cfg){status.lineage='not-configured';status.lastRestoreResult='not-configured';return null;}
  try{
    if(cfg.insecure)throw new Error('backup endpoint must use https');
    const url=objUrl(cfg);const h=crypto.createHash('sha256').update('').digest('hex');
    const r=await fetch(url,{method:'GET',headers:sign('GET',url,h,cfg),signal:AbortSignal.timeout(15000)});
    if(r.status===404){status.lineage='no-snapshot';status.lastRestoreResult='no-snapshot';return null;}
    if(!r.ok){const code=await errCode(r);if(code==='NoSuchKey'){status.lineage='no-snapshot';status.lastRestoreResult='no-snapshot';return null;}throw new Error(`backup download HTTP ${r.status} ${code}`.trim());}
    const db=JSON.parse(decrypt(Buffer.from(await r.arrayBuffer()),env).toString('utf8'));
    status.lineage='restored';status.lastRestoreResult='restored';status.restoreFailed=false;
    console.log('[persistence] DB restored from B2 snapshot');
    return db;
  }catch(e){status.lineage='failed';status.lastRestoreResult='failed';status.restoreFailed=true;recordError(e);console.error('[persistence] restore FAILED (fail-closed):',e.message);return null;}
}
/** getDb: () => db object; isEmpty: () => bool */
function start(getDb,isEmpty,env=process.env){
  const cfg=config(env);status.configured=!!cfg;
  if(!cfg)return null;
  let running=false,timer=null,shutting=false;
  async function snapshot(reason='mutation'){
    if(running){schedule(3000);return false;}
    if(status.restoreFailed){console.error('[persistence] skip snapshot: restore failed');return false;}
    if(cfg.insecure){recordError(new Error('backup endpoint must use https'));return false;}
    running=true;
    try{
      if(isEmpty()){const h=await head(cfg).catch(()=>null);if(h){console.error('[persistence] skip: empty DB would overwrite remote snapshot');return false;}}
      const body=encrypt(Buffer.from(JSON.stringify(getDb()),'utf8'),env);
      const hash=crypto.createHash('sha256').update(body).digest('hex');
      const url=objUrl(cfg);
      const put=async()=>{const r=await fetch(url,{method:'PUT',headers:{...sign('PUT',url,hash,cfg),'content-length':String(body.length),'content-type':'application/octet-stream'},body,signal:AbortSignal.timeout(30000)});if(!r.ok)throw new Error(`backup upload HTTP ${r.status} ${await errCode(r)}`.trim());};
      try{await put();}catch(e){await new Promise(r=>setTimeout(r,2000));await put();}
      const h=await head(cfg).catch(()=>null);
      if(h&&h.bytes&&h.bytes!==body.length)throw new Error(`backup verify size mismatch head=${h.bytes} uploaded=${body.length}`);
      status.lastUploadAt=new Date().toISOString();status.lastUploadBytes=body.length;status.lastError=null;status.uploads++;
      console.log(`[persistence] snapshot uploaded ${body.length}B (${reason})`);
      return true;
    }catch(e){recordError(e);console.error('[persistence] backup failed:',e.message);return false;}
    finally{running=false;}
  }
  function schedule(ms=2000){clearTimeout(timer);timer=setTimeout(()=>snapshot('mutation'),ms);timer.unref&&timer.unref();}
  const iv=setInterval(()=>snapshot('periodic'),5*60*1000);iv.unref&&iv.unref();
  const first=setTimeout(()=>snapshot('boot'),5000);first.unref&&first.unref();
  async function onSig(sig){if(shutting)return;shutting=true;console.log(`[persistence] ${sig}: final snapshot…`);await Promise.race([snapshot('shutdown'),new Promise(r=>setTimeout(r,20000))]);process.exit(0);}
  process.on('SIGTERM',()=>onSig('SIGTERM'));process.on('SIGINT',()=>onSig('SIGINT'));
  return{snapshot,schedule};
}
module.exports={config,restore,start,getStatus,encrypt,decrypt,sign,deriveRegion};

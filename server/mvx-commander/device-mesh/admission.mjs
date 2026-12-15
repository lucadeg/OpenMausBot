/** Owner-signed admission layer for the existing authenticated E2E transport.
 * Local trusted integration API. Context MUST be derived from the transport,
 * never from a request body/header. No listener, pairing, keys on disk, network
 * encryption, remote execution, or durable revocation ledger is supplied here.
 * Fresh transport session IDs MUST be generated on every connection/restart.
 */
import {createPublicKey,verify,createHash} from 'node:crypto';
const fail=code=>{throw Object.assign(new Error(code),{code})};
const uuid=x=>typeof x==='string'&&/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(x);
const deviceId=x=>typeof x==='string'&&/^[A-Za-z0-9_-]{1,128}$/.test(x);
const routes=new Set(['wifi','tailscale','relay']);
const allowedScopes=new Set(['health','capabilities','metrics']);
const object=x=>x!==null&&typeof x==='object'&&!Array.isArray(x);
const exact=(x,keys)=>object(x)&&Object.keys(x).length===keys.length&&keys.every(k=>Object.hasOwn(x,k));
const grantKeys=['version','grantId','deviceId','sessionId','route','deviceKey','scopes','issuedAt','expiresAt'];
const requestKeys=['version','grantId','grantSha256','sequence','operation'];
const safe=n=>Number.isSafeInteger(n)&&n>=0;
const digest=x=>createHash('sha256').update(x).digest('hex');
export const grantBytes=g=>Buffer.from(JSON.stringify(['MVX-COMMANDER:GRANT:1',...grantKeys.map(k=>g[k])]),'utf8');
export const requestBytes=r=>Buffer.from(JSON.stringify(['MVX-COMMANDER:REQUEST:1',...requestKeys.map(k=>r[k])]),'utf8');
function canonicalB64(x,length){
 if(typeof x!=='string'||x.length>256||!/^[A-Za-z0-9_-]+$/.test(x))return null;
 const b=Buffer.from(x,'base64url');
 return b.length===length&&b.toString('base64url')===x?b:null;
}
function validateGrant(g,ttl){
 if(!exact(g,grantKeys)||g.version!==1||!uuid(g.grantId)||!deviceId(g.deviceId)||!uuid(g.sessionId)||!routes.has(g.route)||!safe(g.issuedAt)||!safe(g.expiresAt)||g.expiresAt<=g.issuedAt||g.expiresAt-g.issuedAt>ttl||!Array.isArray(g.scopes)||g.scopes.length<1||g.scopes.length>allowedScopes.size||new Set(g.scopes).size!==g.scopes.length||g.scopes.some(s=>!allowedScopes.has(s)))fail('INVALID_GRANT');
 const der=canonicalB64(g.deviceKey,44);if(!der)fail('INVALID_GRANT');
 let key;
 try{key=createPublicKey({key:der,format:'der',type:'spki'})}catch{fail('INVALID_GRANT')}
 if(key.asymmetricKeyType!=='ed25519'||!key.export({format:'der',type:'spki'}).equals(der))fail('INVALID_GRANT');
 return key;
}
function validSig(key,bytes,sig){
 const b=canonicalB64(sig,64);
 return b!==null&&verify(null,bytes,key,b);
}
function binding(c,g){return c.deviceId===g.deviceId&&c.sessionId===g.sessionId&&c.route===g.route}
export function createAdmission({ownerKey,isSessionLive,clock=Date.now,maxGrants=128,maxTtlMs=300000}={}){
 if(!ownerKey||ownerKey.type!=='public'||ownerKey.asymmetricKeyType!=='ed25519'||typeof isSessionLive!=='function'||typeof clock!=='function'||!Number.isSafeInteger(maxGrants)||maxGrants<1||maxGrants>1024||!Number.isSafeInteger(maxTtlMs)||maxTtlMs<1000||maxTtlMs>300000)fail('INVALID_CONFIG');
 const grants=new Map();
 let previousTime=-1;
 function currentTime(){
  const n=clock();
  if(!safe(n)||n<previousTime)fail('CLOCK_UNTRUSTED');
  previousTime=n;return n;
 }
 function transport(c){
  if(!object(c)||c.encrypted!==true||!deviceId(c.deviceId)||!uuid(c.sessionId)||!routes.has(c.route)||isSessionLive(c)!==true)fail('TRANSPORT_DENIED');
 }
 function checkTime(g,n){
  if(n>=g.expiresAt)fail('GRANT_EXPIRED');
  if(n<g.issuedAt)fail('GRANT_NOT_YET_VALID');
 }
 function admit(c,signed){
  transport(c);const n=currentTime();
  if(!exact(signed,['grant','signature']))fail('INVALID_GRANT');
  const g=signed.grant,key=validateGrant(g,maxTtlMs);
  const bytes=grantBytes(g);
  if(!validSig(ownerKey,bytes,signed.signature))fail('BAD_OWNER_SIGNATURE');
  if(!binding(c,g))fail('GRANT_BINDING');
  checkTime(g,n);
  const hash=digest(bytes),old=grants.get(g.grantId);
  if(old){
   if(old.revoked)fail('GRANT_REVOKED');
   if(old.hash!==hash)fail('GRANT_ID_CONFLICT');
   return {grantId:g.grantId,expiresAt:g.expiresAt,scopes:[...old.grant.scopes]};
  }
  for(const [id,entry] of grants)if(entry.grant.expiresAt<=n)grants.delete(id);
  if(grants.size>=maxGrants)fail('GRANT_LIMIT');
  const record=Object.freeze({...g,scopes:Object.freeze([...g.scopes])});
  grants.set(g.grantId,{grant:record,key,hash,sequence:0,revoked:false});
  return {grantId:g.grantId,expiresAt:g.expiresAt,scopes:[...g.scopes]};
 }
 function authorize(c,signed){
  transport(c);const n=currentTime();
  if(!exact(signed,['request','signature']))fail('INVALID_REQUEST');
  const r=signed.request;
  if(!exact(r,requestKeys)||r.version!==1||!uuid(r.grantId)||typeof r.grantSha256!=='string'||!/^[a-f0-9]{64}$/.test(r.grantSha256)||!Number.isSafeInteger(r.sequence)||r.sequence<1||typeof r.operation!=='string'||r.operation.length>64)fail('INVALID_REQUEST');
  const entry=grants.get(r.grantId);
  if(!entry)fail('GRANT_UNKNOWN');
  if(entry.revoked)fail('GRANT_REVOKED');
  if(!binding(c,entry.grant))fail('GRANT_BINDING');
  checkTime(entry.grant,n);
  if(r.grantSha256!==entry.hash)fail('GRANT_DIGEST_MISMATCH');
  if(!validSig(entry.key,requestBytes(r),signed.signature))fail('BAD_DEVICE_SIGNATURE');
  if(!allowedScopes.has(r.operation)||!entry.grant.scopes.includes(r.operation))fail('SCOPE_DENIED');
  if(r.sequence!==entry.sequence+1)fail('SEQUENCE_DENIED');
  entry.sequence=r.sequence;
  return Object.freeze({deviceId:entry.grant.deviceId,sessionId:entry.grant.sessionId,route:entry.grant.route,grantId:r.grantId,operation:r.operation,sequence:r.sequence,expiresAt:entry.grant.expiresAt});
 }
 function revoke(id){
  if(!uuid(id))fail('INVALID_GRANT_ID');
  const entry=grants.get(id);
  if(!entry)fail('GRANT_UNKNOWN');
  entry.revoked=true;
  return {revoked:true};
 }
 return Object.freeze({admit,authorize,revoke});
}

import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign,randomUUID,createHash} from 'node:crypto';
import {createAdmission,grantBytes,requestBytes} from './admission.mjs';

function fixture(options={}){
 const owner=generateKeyPairSync('ed25519'),device=generateKeyPairSync('ed25519'),other=generateKeyPairSync('ed25519');
 let now=1000000,live=true;const ctx={deviceId:'mini-pc1',sessionId:randomUUID(),route:'tailscale',encrypted:true};
 const base={version:1,grantId:randomUUID(),deviceId:ctx.deviceId,sessionId:ctx.sessionId,route:ctx.route,deviceKey:device.publicKey.export({type:'spki',format:'der'}).toString('base64url'),scopes:['health','capabilities','metrics'],issuedAt:now,expiresAt:now+60000};
 const signed=(g=base,key=owner.privateKey)=>({grant:g,signature:sign(null,grantBytes(g),key).toString('base64url')});
 const req=(sequence=1,operation='health',g=base,key=device.privateKey)=>{const request={version:1,grantId:g.grantId,grantSha256:createHash('sha256').update(grantBytes(g)).digest('hex'),sequence,operation};return {request,signature:sign(null,requestBytes(request),key).toString('base64url')}};
 const a=createAdmission({ownerKey:owner.publicKey,clock:()=>now,isSessionLive:c=>live&&c.deviceId===ctx.deviceId&&c.sessionId===ctx.sessionId,...options});
 return {a,ctx,base,signed,req,other,advance:n=>now+=n,revokeLive:()=>live=false};
}
const denied=(fn,code)=>assert.throws(fn,e=>e.code===code);
test('valid signed owner grant and device proof',()=>{const f=fixture();f.a.admit(f.ctx,f.signed());assert.equal(f.a.authorize(f.ctx,f.req()).operation,'health')});
test('unsigned or altered grant denied',()=>{const f=fixture();const s=f.signed();denied(()=>f.a.admit(f.ctx,{...s,grant:{...s.grant,expiresAt:s.grant.expiresAt+1}}),'BAD_OWNER_SIGNATURE')});
test('wrong owner key denied',()=>{const f=fixture();denied(()=>f.a.admit(f.ctx,f.signed(f.base,f.other.privateKey)),'BAD_OWNER_SIGNATURE')});
test('encrypted live transport mandatory',()=>{const f=fixture();denied(()=>f.a.admit({...f.ctx,encrypted:false},f.signed()),'TRANSPORT_DENIED');f.revokeLive();denied(()=>f.a.admit(f.ctx,f.signed()),'TRANSPORT_DENIED')});
test('device session and route binding',()=>{const f=fixture();for(const c of [{...f.ctx,deviceId:'other'},{...f.ctx,sessionId:randomUUID()},{...f.ctx,route:'relay'}])denied(()=>f.a.admit(c,f.signed()),c.route==='relay'?'GRANT_BINDING':'TRANSPORT_DENIED')});
test('device signature required',()=>{const f=fixture();f.a.admit(f.ctx,f.signed());denied(()=>f.a.authorize(f.ctx,f.req(1,'health',f.base,f.other.privateKey)),'BAD_DEVICE_SIGNATURE');assert.equal(f.a.authorize(f.ctx,f.req()).operation,'health')});
test('replay and sequence gaps rejected',()=>{const f=fixture();f.a.admit(f.ctx,f.signed());f.a.authorize(f.ctx,f.req());denied(()=>f.a.authorize(f.ctx,f.req()),'SEQUENCE_DENIED');denied(()=>f.a.authorize(f.ctx,f.req(3)),'SEQUENCE_DENIED');f.a.authorize(f.ctx,f.req(2))});
test('scope is explicit and write operations unavailable',()=>{const f=fixture();const g={...f.base,scopes:['health']};f.a.admit(f.ctx,f.signed(g));denied(()=>f.a.authorize(f.ctx,f.req(1,'metrics',g)),'SCOPE_DENIED');denied(()=>f.a.authorize(f.ctx,f.req(1,'process.start',g)),'SCOPE_DENIED')});
test('expired grant cannot execute',()=>{const f=fixture();f.a.admit(f.ctx,f.signed());f.advance(60000);denied(()=>f.a.authorize(f.ctx,f.req()),'GRANT_EXPIRED')});
test('revoked transport cannot execute',()=>{const f=fixture();f.a.admit(f.ctx,f.signed());f.revokeLive();denied(()=>f.a.authorize(f.ctx,f.req()),'TRANSPORT_DENIED')});
test('local revoke prevents grant replay',()=>{const f=fixture();f.a.admit(f.ctx,f.signed());f.a.revoke(f.base.grantId);denied(()=>f.a.authorize(f.ctx,f.req()),'GRANT_REVOKED');denied(()=>f.a.admit(f.ctx,f.signed()),'GRANT_REVOKED')});
test('readmission does not reset sequence',()=>{const f=fixture();f.a.admit(f.ctx,f.signed());f.a.authorize(f.ctx,f.req());f.a.admit(f.ctx,f.signed());denied(()=>f.a.authorize(f.ctx,f.req()),'SEQUENCE_DENIED')});
test('grant capacity bounded and reclaimed after expiry',()=>{const f=fixture({maxGrants:1});f.a.admit(f.ctx,f.signed());const g={...f.base,grantId:randomUUID()};denied(()=>f.a.admit(f.ctx,f.signed(g)),'GRANT_LIMIT');f.advance(60000);const next={...g,issuedAt:1060000,expiresAt:1120000};f.a.admit(f.ctx,f.signed(next));f.a.authorize(f.ctx,f.req(1,'health',next))});
test('invalid request fields denied before verification',()=>{const f=fixture();f.a.admit(f.ctx,f.signed());const r=f.req();denied(()=>f.a.authorize(f.ctx,{...r,request:{...r.request,params:{command:'x'}}}),'INVALID_REQUEST')});
test('long lived grants and duplicate scopes denied',()=>{const f=fixture();for(const g of [{...f.base,expiresAt:2000000},{...f.base,scopes:['health','health']}])denied(()=>f.a.admit(f.ctx,f.signed(g)),'INVALID_GRANT')});

test('renewed grant cannot accept proof for previous grant bytes',()=>{
 const f=fixture();f.a.admit(f.ctx,f.signed());const prior=f.req();f.advance(60000);
 const other={...f.base,grantId:randomUUID(),issuedAt:1060000,expiresAt:1120000};
 f.a.admit(f.ctx,f.signed(other)); // reclaim expired grant
 const renewed={...f.base,issuedAt:1060000,expiresAt:1120000};
 f.a.admit(f.ctx,f.signed(renewed));
 denied(()=>f.a.authorize(f.ctx,prior),'GRANT_DIGEST_MISMATCH');
 f.a.authorize(f.ctx,f.req(1,'health',renewed));
});
test('clock rollback fails closed',()=>{const f=fixture();f.a.admit(f.ctx,f.signed());f.advance(-1);denied(()=>f.a.authorize(f.ctx,f.req()),'CLOCK_UNTRUSTED')});
test('same identifier with modified signed scopes is rejected',()=>{const f=fixture();f.a.admit(f.ctx,f.signed());denied(()=>f.a.admit(f.ctx,f.signed({...f.base,scopes:['health']})),'GRANT_ID_CONFLICT')});
test('mutating caller grant does not change admitted scopes',()=>{const f=fixture();const g={...f.base,scopes:['health']};f.a.admit(f.ctx,f.signed(g));const req=f.req(1,'metrics',g);g.scopes.push('metrics');denied(()=>f.a.authorize(f.ctx,req),'SCOPE_DENIED')});

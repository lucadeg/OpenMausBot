import test from 'node:test';
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {mkdtemp,writeFile,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join,dirname,resolve} from 'node:path';
import {fileURLToPath} from 'node:url';
import {createInterface} from 'node:readline';
const here=dirname(fileURLToPath(import.meta.url));
const launcher=process.env.MVC_TEST_LAUNCHER||resolve(here,'../windows-job/contained_host.py');

async function fixture(t){
 const workspace=await mkdtemp(join(tmpdir(),'mvc-contained-'));
 const config=join(workspace,'profiles.json');
 await writeFile(config,JSON.stringify({programs:{
  tty:{executable:process.execPath,args:['-e',"console.log('READY:'+!!process.stdin.isTTY);process.stdin.setRawMode(true);process.stdin.resume();process.stdin.on('data',b=>{if(b.toString().includes('Q'))process.exit(0);console.log('INPUT:'+b.toString())})"]},
  once:{executable:process.execPath,args:['-e',"console.log('ONCE');process.exit(7)"]}
 }}));
 const child=spawn(process.env.MVC_TEST_PYTHON||'python',[launcher,'--node',process.execPath,'--host',join(here,'contained-host.mjs'),'--workspace',workspace,'--config',config,'--timeout-seconds','90'],{stdio:['pipe','pipe','pipe'],windowsHide:true});
 let stderr='',seq=0;const pending=new Map();
 child.stderr.on('data',b=>stderr+=b.toString());
 const lines=createInterface({input:child.stdout});
 lines.on('line',line=>{try{const r=JSON.parse(line);const p=pending.get(r.id);if(p){clearTimeout(p.timer);pending.delete(r.id);p.resolve(r)}}catch{}});
 const exited=new Promise((res,rej)=>{child.once('error',rej);child.once('close',(code,signal)=>res({code,signal}))});
 exited.catch(()=>{});
 function request(op,params={}){
  const id=++seq;
  return new Promise((resolve,reject)=>{
   const timer=setTimeout(()=>{pending.delete(id);reject(Error('RPC_TIMEOUT '+op+' '+stderr.slice(-500)))},20000);
   pending.set(id,{resolve,reject,timer});
   child.stdin.write(JSON.stringify({id,op,params})+'\n',e=>{if(e){clearTimeout(timer);pending.delete(id);reject(e)}});
  });
 }
 async function call(op,params={}){const r=await request(op,params);assert.equal(r.ok,true,JSON.stringify(r));return r.result}
 async function drain(expected=0){
  child.stdin.end();const end=await exited;assert.equal(end.code,expected,stderr);assert.equal(end.signal,null);
  const marker=stderr.split(/\r?\n/).find(x=>x.startsWith('MVC_JOB_FINAL '));
  assert.ok(marker,stderr);return JSON.parse(marker.slice('MVC_JOB_FINAL '.length));
 }
 async function close(){await call('close');return drain()}
 async function invalidFrame(){child.stdin.write('not-json\n');return drain(1)}
 t.after(async()=>{if(child.exitCode===null&&child.signalCode===null){child.stdin.end();let timer;try{await Promise.race([exited,new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error('SUPERVISOR_NOT_EXITED')),15000)})])}finally{clearTimeout(timer)}}lines.close();await rm(workspace,{recursive:true,force:true,maxRetries:5,retryDelay:100})});
 return {call,request,close,drain,invalidFrame};
}
async function until(call,id,needle){
 let cursor=0,out='';
 for(let i=0;i<15;i++){const r=await call('waitOutput',{sessionId:id,cursor,timeoutMs:1000});cursor=r.nextCursor;out+=r.text;if(out.includes(needle))return;if(r.state==='exited'||r.state==='failed')break}
 assert.fail('missing '+needle+' '+JSON.stringify(out.slice(-250)));
}
test('real contained native terminal interactive lifecycle and kernel drain',{timeout:90000},async t=>{
 const {call,close}=await fixture(t);const s=await call('start',{program:'tty'});await until(call,s.id,'READY:true');
 await call('write',{sessionId:s.id,text:'Z'});await until(call,s.id,'INPUT:Z');await call('resize',{sessionId:s.id,cols:100,rows:30});
 const state=await call('status',{sessionId:s.id});assert.equal(state.cols,100);
 await call('write',{sessionId:s.id,text:'Q'});const end=await call('waitExit',{sessionId:s.id,timeoutMs:15000});assert.equal(end.exitCode,0);assert.equal(end.state,'exited');
 const stats=await close();assert.equal(stats.active_processes,0);assert.ok(stats.total_processes>=2);assert.equal(stats.memory_limit_bytes,536870912);
});
test('fixed profiles and owner labels cannot be overridden through local protocol',{timeout:90000},async t=>{
 const {call,request,close}=await fixture(t);
 assert.equal((await request('start',{program:'unknown'})).error,'PROGRAM_DENIED');
 assert.equal((await request('start',{program:'once',args:['-e','0']})).error,'INVALID_PARAMS');
 assert.equal((await request('start',{program:'once',owner:'other'})).error,'INVALID_PARAMS');
 assert.equal((await request('unknown')).error,'UNKNOWN_OPERATION');
 const s=await call('start',{program:'once'});const r=await call('waitExit',{sessionId:s.id,timeoutMs:15000});assert.equal(r.exitCode,7);
 const out=await call('read',{sessionId:s.id});assert.ok(out.text.includes('ONCE'));const stats=await close();assert.equal(stats.active_processes,0);assert.ok(stats.total_processes>=2);
});
test('closing host cancels live native session before supervisor exits',{timeout:90000},async t=>{
 const {call,close}=await fixture(t);const s=await call('start',{program:'tty'});await until(call,s.id,'READY:true');
 const stats=await close();assert.equal(stats.active_processes,0);assert.ok(stats.total_processes>=2);
});

test('EOF closes active native session and drains job without explicit close',{timeout:90000},async t=>{
 const {call,drain}=await fixture(t);const s=await call('start',{program:'tty'});await until(call,s.id,'READY:true');
 const stats=await drain();assert.equal(stats.active_processes,0);assert.ok(stats.total_processes>=2);
});
test('malformed frame fails closed and leaves the contained job empty',{timeout:90000},async t=>{
 const {call,invalidFrame}=await fixture(t);const s=await call('start',{program:'tty'});await until(call,s.id,'READY:true');
 const stats=await invalidFrame();assert.equal(stats.active_processes,0);assert.ok(stats.total_processes>=2);
});

import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp, mkdir, rm, symlink} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {setTimeout as delay} from 'node:timers/promises';
import {createProcessManager} from './process-manager.mjs';

async function fixture(t,opts={}){
 const parent=await mkdtemp(join(tmpdir(),'mvc-proc-'));
 const root=join(parent,'workspace');await mkdir(root);
 const manager=await createProcessManager({workspace:root,programs:{node:{executable:process.execPath,validateArgs:a=>a.length===2&&a[0]==='-e'}},...opts});
 t.after(async()=>{await manager.close();await rm(parent,{recursive:true,force:true})});
 return {manager,root,parent};
}
const launch=(m,script,opts={})=>m.start('agent-a',{program:'node',args:['-e',script],...opts});
const rejects=(p,code)=>assert.rejects(p,e=>e.code===code);
async function wait(m,id,owner='agent-a'){
 for(let i=0;i<200;i++){const s=await m.status(owner,id);if(s.state==='exited'||s.state==='failed')return s;await delay(25)}
 throw Error('wait timeout');
}
const output=async(m,id,stream='stdout',cursor=0,maxBytes=65536)=>m.read('agent-a',id,{stream,cursor,maxBytes});
test('launch real process, stdout and exit code',async t=>{
 const {manager:m}=await fixture(t);const s=await launch(m,"console.log('hello')");const end=await wait(m,s.id);assert.equal(end.exitCode,0);assert.equal((await output(m,s.id)).data.toString(),'hello\n');
});
test('stderr separate and nonzero exit preserved',async t=>{
 const {manager:m}=await fixture(t);const s=await launch(m,"console.error('failure');process.exit(7)");assert.equal((await wait(m,s.id)).exitCode,7);assert.equal((await output(m,s.id,'stderr')).data.toString(),'failure\n');
});
test('interactive stdin and EOF',async t=>{
 const {manager:m}=await fixture(t);const s=await launch(m,"process.stdin.on('data',b=>process.stdout.write(b));process.stdin.resume()");
 await m.write('agent-a',s.id,'first\n');await m.write('agent-a',s.id,'second\n');await m.endInput('agent-a',s.id);assert.equal((await wait(m,s.id)).exitCode,0);assert.equal((await output(m,s.id)).data.toString(),'first\nsecond\n');
});
test('incremental byte cursors and independent reads',async t=>{
 const {manager:m}=await fixture(t);const s=await launch(m,"process.stdout.write('abcdef')");await wait(m,s.id);
 const a=await output(m,s.id,'stdout',0,2);const b=await output(m,s.id,'stdout',a.nextCursor,4);assert.equal(a.data.toString(),'ab');assert.equal(b.data.toString(),'cdef');assert.equal(b.nextCursor,6);assert.equal((await output(m,s.id)).data.toString(),'abcdef');
});
test('bounded retained output exposes loss',async t=>{
 const {manager:m}=await fixture(t,{maxOutputBytes:32});const s=await launch(m,"process.stdout.write('x'.repeat(100)+'tail')");await wait(m,s.id);const r=await output(m,s.id);assert.equal(r.data.length,32);assert.equal(r.droppedBytes,72);assert.equal(r.nextCursor,104);assert.equal(r.data.subarray(-4).toString(),'tail');
});
test('binary output preserved across cursor reads',async t=>{
 const {manager:m}=await fixture(t);const s=await launch(m,"process.stdout.write(Buffer.from([0,255,1,128]))");await wait(m,s.id);assert.deepEqual((await output(m,s.id)).data,Buffer.from([0,255,1,128]));
});
test('foreign owner denied for read write status cancellation and disposal',async t=>{
 const {manager:m}=await fixture(t);const s=await launch(m,"setInterval(()=>{},1000)");
 for(const action of [()=>m.read('agent-b',s.id),()=>m.write('agent-b',s.id,'x'),()=>m.status('agent-b',s.id),()=>m.cancel('agent-b',s.id),()=>m.dispose('agent-b',s.id)])await rejects(action(),'SESSION_NOT_FOUND');
 assert.deepEqual(await m.list('agent-b'),[]);await m.cancel('agent-a',s.id);await wait(m,s.id);
});
test('timeout stops direct child',async t=>{
 const {manager:m}=await fixture(t);const s=await launch(m,"setInterval(()=>{},1000)",{timeoutMs:1000});const end=await wait(m,s.id);assert.equal(end.reason,'TIMEOUT');assert.equal(end.state,'exited');
});
test('cancel is idempotent and only affects owned session',async t=>{
 const {manager:m}=await fixture(t);const a=await launch(m,"setInterval(()=>{},1000)");const b=await launch(m,"setInterval(()=>{},1000)");
 await m.cancel('agent-a',a.id);await m.cancel('agent-a',a.id);assert.equal((await wait(m,a.id)).reason,'CANCELLED');assert.equal((await m.status('agent-a',b.id)).state,'running');await m.cancel('agent-a',b.id);await wait(m,b.id);
});
test('active and retained session limits',async t=>{
 const {manager:m}=await fixture(t,{maxActive:1,maxSessions:2});const a=await launch(m,"setInterval(()=>{},1000)");await rejects(launch(m,"0"),'ACTIVE_LIMIT');await m.cancel('agent-a',a.id);await wait(m,a.id);
 const b=await launch(m,"0");await wait(m,b.id);await rejects(launch(m,"0"),'SESSION_LIMIT');await m.dispose('agent-a',a.id);const c=await launch(m,"0");await wait(m,c.id);
});
test('disposal requires terminated process',async t=>{
 const {manager:m}=await fixture(t);const s=await launch(m,"setInterval(()=>{},1000)");await rejects(m.dispose('agent-a',s.id),'SESSION_ACTIVE');await m.cancel('agent-a',s.id);await wait(m,s.id);await m.dispose('agent-a',s.id);await rejects(m.status('agent-a',s.id),'SESSION_NOT_FOUND');
});
test('reject unregistered program, argument policy, shell option and invalid owner',async t=>{
 const {manager:m}=await fixture(t);await rejects(m.start('agent-a',{program:'cmd',args:[]}),'PROGRAM_DENIED');await rejects(m.start('agent-a',{program:'node',args:['--version']}),'ARGUMENTS_DENIED');await rejects(launch(m,'0',{shell:true}),'INVALID_REQUEST');await rejects(m.start('',{program:'node',args:['-e','0']}),'INVALID_OWNER');
});
test('workspace cwd is scoped and symlink denied',async t=>{
 const {manager:m,root,parent}=await fixture(t);await mkdir(join(root,'nested'));await symlink(parent,join(root,'escape'),process.platform==='win32'?'junction':'dir');const s=await launch(m,"console.log(process.cwd())",{cwd:'nested'});await wait(m,s.id);assert.equal((await output(m,s.id)).data.toString().trim().toLowerCase(),join(root,'nested').toLowerCase());
 await rejects(launch(m,'0',{cwd:'../'}),'INVALID_CWD');await rejects(launch(m,'0',{cwd:'escape'}),'INVALID_CWD');
});
test('default environment does not inherit arbitrary parent secrets',async t=>{
 const {manager:m}=await fixture(t);process.env.MVC_TEST_SECRET='never-propagate';t.after(()=>delete process.env.MVC_TEST_SECRET);
 const s=await launch(m,"console.log(process.env.MVC_TEST_SECRET===undefined)");await wait(m,s.id);assert.equal((await output(m,s.id)).data.toString().trim(),'true');
});
test('input and cursor validation',async t=>{
 const {manager:m}=await fixture(t,{maxInputBytes:8});const s=await launch(m,"process.stdin.resume()");await rejects(m.write('agent-a',s.id,'123456789'),'INPUT_LIMIT');await rejects(m.read('agent-a',s.id,{cursor:-1}),'INVALID_READ');await rejects(m.read('agent-a',s.id,{stream:'other'}),'INVALID_READ');await m.endInput('agent-a',s.id);await wait(m,s.id);await rejects(m.write('agent-a',s.id,'x'),'INPUT_CLOSED');
});
test('close stops active direct children and prevents new starts',async t=>{
 const {manager:m}=await fixture(t);const s=await launch(m,"setInterval(()=>{},1000)");await m.close();assert.equal((await m.status('agent-a',s.id)).reason,'MANAGER_CLOSED');await rejects(launch(m,'0'),'MANAGER_CLOSED');
});
test('list exposes metadata without executable arguments or environment',async t=>{
 const {manager:m}=await fixture(t);const s=await launch(m,"console.log('private-argument')");await wait(m,s.id);const list=await m.list('agent-a');assert.equal(list.length,1);assert.equal(list[0].id,s.id);assert.equal(JSON.stringify(list).includes('private-argument'),false);
});

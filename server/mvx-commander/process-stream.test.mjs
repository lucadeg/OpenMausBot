import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createProcessManager} from './process-manager.mjs';

async function fixture(t,opts={}){
 const root=await mkdtemp(join(tmpdir(),'mvc-stream-'));
 const m=await createProcessManager({workspace:root,programs:{node:{executable:process.execPath,validateArgs:a=>a.length===2&&a[0]==='-e'}},...opts});
 t.after(async()=>{await m.close();await rm(root,{recursive:true,force:true})});return m;
}
const launch=(m,script,owner='a')=>m.start(owner,{program:'node',args:['-e',script]});
const rejects=(p,code)=>assert.rejects(p,e=>e.code===code);

test('waitExit returns actual terminal state',async t=>{
 const m=await fixture(t);const s=await launch(m,"setTimeout(()=>process.exit(3),100)");
 const r=await m.waitExit('a',s.id,{timeoutMs:5000});assert.equal(r.timedOut,false);assert.equal(r.session.state,'exited');assert.equal(r.session.exitCode,3);
});
test('waitExit timeout does not terminate process',async t=>{
 const m=await fixture(t);const s=await launch(m,"setInterval(()=>{},1000)");
 const r=await m.waitExit('a',s.id,{timeoutMs:30});assert.equal(r.timedOut,true);assert.equal(r.session.state,'running');await m.cancel('a',s.id);
});
test('waitOutput wakes on delayed stdout and preserves cursor',async t=>{
 const m=await fixture(t);const s=await launch(m,"process.stdin.once('data',()=>{process.stdout.write('hello');process.exit(0)});process.stdin.resume()");
 const waiting=m.waitOutput('a',s.id,{stream:'stdout',cursor:0,timeoutMs:5000});
 await m.write('a',s.id,'go');const r=await waiting;assert.equal(r.timedOut,false);assert.equal(r.data.toString(),'hello');assert.equal(r.nextCursor,5);
});
test('waitOutput ignores unrelated stderr and returns requested stream',async t=>{
 const m=await fixture(t);const s=await launch(m,"process.stderr.write('noise');setTimeout(()=>process.stdout.write('target'),100)");
 const r=await m.waitOutput('a',s.id,{stream:'stdout',timeoutMs:5000});assert.equal(r.data.toString(),'target');assert.equal(r.timedOut,false);
});
test('waitOutput wakes at terminal state with no data',async t=>{
 const m=await fixture(t);const s=await launch(m,"setTimeout(()=>process.exit(0),100)");
 const r=await m.waitOutput('a',s.id,{timeoutMs:5000});assert.equal(r.timedOut,false);assert.equal(r.data.length,0);assert.equal(r.state,'exited');
});
test('waitOutput timeout without data leaves session alive',async t=>{
 const m=await fixture(t);const s=await launch(m,"setInterval(()=>{},1000)");
 const r=await m.waitOutput('a',s.id,{timeoutMs:30});assert.equal(r.timedOut,true);assert.equal(r.data.length,0);assert.equal(r.state,'running');await m.cancel('a',s.id);
});
test('waitOutput reports dropped bytes and bounded cursor on existing output',async t=>{
 const m=await fixture(t,{maxOutputBytes:8});const s=await launch(m,"process.stdout.write('0123456789abcdef')");
 await m.waitExit('a',s.id,{timeoutMs:5000});const r=await m.waitOutput('a',s.id,{cursor:0,maxBytes:4,timeoutMs:5000});
 assert.equal(r.data.toString(),'89ab');assert.equal(r.droppedBytes,8);assert.equal(r.nextCursor,12);
});
test('wait abort detaches waiter without killing child',async t=>{
 const m=await fixture(t,{maxWaitersPerSession:1});const s=await launch(m,"setInterval(()=>{},1000)");const ac=new AbortController();
 const a=m.waitExit('a',s.id,{timeoutMs:5000,signal:ac.signal});ac.abort();await rejects(a,'WAIT_ABORTED');
 const b=await m.waitExit('a',s.id,{timeoutMs:20});assert.equal(b.timedOut,true);await m.cancel('a',s.id);
});
test('pre-aborted request rejected and foreign wait denied',async t=>{
 const m=await fixture(t);const s=await launch(m,"setInterval(()=>{},1000)");const ac=new AbortController();ac.abort();
 await rejects(m.waitOutput('a',s.id,{signal:ac.signal}),'WAIT_ABORTED');await rejects(m.waitExit('b',s.id),'SESSION_NOT_FOUND');await rejects(m.waitOutput('b',s.id),'SESSION_NOT_FOUND');await m.cancel('a',s.id);
});
test('waiter admission bounded and reclaimed after timeout',async t=>{
 const m=await fixture(t,{maxWaitersPerSession:1});const s=await launch(m,"setInterval(()=>{},1000)");
 const p=m.waitExit('a',s.id,{timeoutMs:60});await rejects(m.waitOutput('a',s.id,{timeoutMs:100}),'WAITER_LIMIT');assert.equal((await p).timedOut,true);
 assert.equal((await m.waitOutput('a',s.id,{timeoutMs:20})).timedOut,true);await m.cancel('a',s.id);
});
test('two waiters can read same output independently',async t=>{
 const m=await fixture(t);const s=await launch(m,"process.stdin.once('data',()=>process.stdout.write('shared'));process.stdin.resume()");
 const a=m.waitOutput('a',s.id,{timeoutMs:5000}),b=m.waitOutput('a',s.id,{timeoutMs:5000});await m.write('a',s.id,'go');
 const out=await Promise.all([a,b]);assert.deepEqual(out.map(r=>r.data.toString()),['shared','shared']);await m.cancel('a',s.id);
});
test('owner concurrency cap does not block different owner',async t=>{
 const m=await fixture(t,{maxActive:3,maxActivePerOwner:1});const a=await launch(m,"setInterval(()=>{},1000)");
 await rejects(launch(m,'0'),'OWNER_ACTIVE_LIMIT');const b=await launch(m,'0','b');assert.equal((await m.waitExit('b',b.id,{timeoutMs:5000})).session.exitCode,0);await m.cancel('a',a.id);
});
test('owner retained-session cap released on disposal',async t=>{
 const m=await fixture(t,{maxSessions:4,maxSessionsPerOwner:1,maxActivePerOwner:1});const a=await launch(m,'0');await m.waitExit('a',a.id,{timeoutMs:5000});await rejects(launch(m,'0'),'OWNER_SESSION_LIMIT');await m.dispose('a',a.id);const b=await launch(m,'0');await m.waitExit('a',b.id,{timeoutMs:5000});
});
test('cumulative input budget preserves prior accepted bytes',async t=>{
 const m=await fixture(t,{maxInputBytes:8,maxTotalInputBytes:10});const s=await launch(m,"process.stdin.on('data',b=>process.stdout.write(b));process.stdin.resume()");
 await m.write('a',s.id,'12345678');await rejects(m.write('a',s.id,'abc'),'TOTAL_INPUT_LIMIT');await m.write('a',s.id,'90');await m.endInput('a',s.id);await m.waitExit('a',s.id,{timeoutMs:5000});
 assert.equal((await m.read('a',s.id)).data.toString(),'1234567890');assert.equal((await m.status('a',s.id)).inputAcceptedBytes,10);
});
test('close resolves pending waits and reports termination state',async t=>{
 const m=await fixture(t);const s=await launch(m,"setInterval(()=>{},1000)");const p=m.waitExit('a',s.id,{timeoutMs:5000});await m.close();const r=await p;
 assert.equal(r.session.reason,'MANAGER_CLOSED');assert.equal(r.session.terminationUnconfirmed,false);
});
test('invalid wait options rejected',async t=>{
 const m=await fixture(t);const s=await launch(m,"setInterval(()=>{},1000)");
 for(const opts of [{timeoutMs:0},{timeoutMs:60001},{signal:{}},{extra:true}])await rejects(m.waitExit('a',s.id,opts),'INVALID_WAIT');
 await rejects(m.waitOutput('a',s.id,{cursor:-1}),'INVALID_READ');await m.cancel('a',s.id);
});

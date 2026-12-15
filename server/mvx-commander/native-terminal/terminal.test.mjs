import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createNativeTerminal} from './terminal.mjs';

async function fixture(t,opts={}){
 const root=await mkdtemp(join(tmpdir(),'mvc-pty-'));
 const programs={tty:{executable:process.execPath,args:['-e',"console.log('TTY:'+!!process.stdin.isTTY+':'+!!process.stdout.isTTY);process.stdin.setRawMode(true);process.stdin.resume();process.stdin.on('data',b=>{if(b.toString().includes('Q')){console.log('DONE');process.exit(0)}else console.log('INPUT:'+b.toString())});process.stdout.on('resize',()=>console.log('SIZE:'+process.stdout.columns+':'+process.stdout.rows));"]},
 once:{executable:process.execPath,args:['-e',"console.log('ONCE');process.exit(7)"]},
 flood:{executable:process.execPath,args:['-e',"console.log('x'.repeat(2000));console.log('ENDMARK')"]}};
 if(process.platform==='win32'){
  const win=process.env.SystemRoot;
  programs.powershell={executable:join(win,'System32','WindowsPowerShell','v1.0','powershell.exe'),args:['-NoLogo','-NoProfile','-NonInteractive','-Command',"Write-Output 'MVC_PS_OK'"]};
  programs.cmd={executable:join(win,'System32','cmd.exe'),args:['/d','/c','echo MVC_CMD_OK']};
 }else programs.bash={executable:'/bin/bash',args:['--noprofile','--norc','-c','printf MVC_BASH_OK']};
 const m=await createNativeTerminal({workspace:root,programs,...opts});
 t.after(async()=>{await m.close();await rm(root,{recursive:true,force:true})});return m;
}
const rejects=(p,code)=>assert.rejects(p,e=>e.code===code);
async function until(m,id,needle,owner='a'){
 const end=Date.now()+10000;let cursor=0,all='';
 while(Date.now()<end){
  const r=await m.waitOutput(owner,id,{cursor,timeoutMs:1000});cursor=r.nextCursor;all+=r.text;
  if(all.includes(needle))return all;
  if(r.state==='exited')break;
 }
 assert.fail('missing marker '+needle+' output '+JSON.stringify(all.slice(-300)));
}
test('real TTY and initial size',async t=>{
 const m=await fixture(t);const s=await m.start('a',{program:'tty',cols:80,rows:24});
 await until(m,s.id,'TTY:true:true');assert.equal(s.cols,80);assert.equal(s.rows,24);await m.write('a',s.id,'Q');assert.equal((await m.waitExit('a',s.id)).exitCode,0);
});
test('native interactive input and resize',async t=>{
 const m=await fixture(t);const s=await m.start('a',{program:'tty'});await until(m,s.id,'TTY:true:true');
 await m.write('a',s.id,'Z');await until(m,s.id,'INPUT:Z');await m.resize('a',s.id,100,35);const status=await m.status('a',s.id);assert.equal(status.cols,100);assert.equal(status.rows,35);await until(m,s.id,'SIZE:100:35');
 await m.write('a',s.id,'Q');await m.waitExit('a',s.id);
});
test('exit code and retained output',async t=>{
 const m=await fixture(t);const s=await m.start('a',{program:'once'});const r=await m.waitExit('a',s.id);assert.equal(r.exitCode,7);assert.ok((await m.read('a',s.id)).text.includes('ONCE'));
});
test('independent reconnect cursors',async t=>{
 const m=await fixture(t);const s=await m.start('a',{program:'once'});await m.waitExit('a',s.id);
 const a=await m.read('a',s.id,{maxChars:3});const b=await m.read('a',s.id,{cursor:a.nextCursor});const all=await m.read('a',s.id);assert.equal(a.text+b.text,all.text);
});
test('bounded output reports lost characters',async t=>{
 const m=await fixture(t,{maxOutputChars:512});const s=await m.start('a',{program:'flood'});await m.waitExit('a',s.id);const r=await m.read('a',s.id);assert.ok(r.text.length<=512);assert.ok(r.droppedChars>0);assert.ok(r.text.includes('ENDMARK'));
});
test('owner authorization labels isolate operations',async t=>{
 const m=await fixture(t);const s=await m.start('a',{program:'tty'});await until(m,s.id,'TTY:true:true');
 for(const f of [()=>m.read('b',s.id),()=>m.write('b',s.id,'Q'),()=>m.resize('b',s.id,90,25),()=>m.cancel('b',s.id),()=>m.waitExit('b',s.id)])await rejects(f(),'SESSION_NOT_FOUND');assert.deepEqual(await m.list('b'),[]);await m.cancel('a',s.id);await m.waitExit('a',s.id);
});
test('fixed profiles and input validation',async t=>{
 const m=await fixture(t);await rejects(m.start('a',{program:'unknown'}),'PROGRAM_DENIED');await rejects(m.start('a',{program:'tty',args:['-e','0']}),'INVALID_REQUEST');await rejects(m.start('a',{program:'tty',cols:0}),'INVALID_SIZE');
 const s=await m.start('a',{program:'tty'});await rejects(m.resize('a',s.id,0,20),'INVALID_SIZE');await rejects(m.read('a',s.id,{cursor:-1}),'INVALID_READ');await m.cancel('a',s.id);await m.waitExit('a',s.id);
});
test('input and session bounds',async t=>{
 const m=await fixture(t,{maxActive:1,maxSessions:2,maxInputChars:4,maxTotalInputChars:5});const s=await m.start('a',{program:'tty'});await until(m,s.id,'TTY:true:true');
 await rejects(m.start('a',{program:'once'}),'ACTIVE_LIMIT');await rejects(m.write('a',s.id,'12345'),'INPUT_LIMIT');await m.write('a',s.id,'abcd');await rejects(m.write('a',s.id,'xx'),'TOTAL_INPUT_LIMIT');await m.write('a',s.id,'Q');await m.waitExit('a',s.id);
});
test('timeout stops terminal and close prevents launches',async t=>{
 const m=await fixture(t);const s=await m.start('a',{program:'tty',timeoutMs:1000});const r=await m.waitExit('a',s.id);assert.equal(r.reason,'TIMEOUT');await m.close();await rejects(m.start('a',{program:'once'}),'MANAGER_CLOSED');
});
test('abortable output wait does not cancel terminal',async t=>{
 const m=await fixture(t);const s=await m.start('a',{program:'tty'});await until(m,s.id,'TTY:true:true');const cursor=(await m.read('a',s.id)).nextCursor;const ac=new AbortController();const p=m.waitOutput('a',s.id,{cursor,signal:ac.signal});ac.abort();await rejects(p,'WAIT_ABORTED');assert.equal((await m.status('a',s.id)).state,'running');await m.cancel('a',s.id);await m.waitExit('a',s.id);
});
test('close terminates active session and retains terminal state',async t=>{
 const m=await fixture(t);const s=await m.start('a',{program:'tty'});await until(m,s.id,'TTY:true:true');await m.close();assert.equal((await m.status('a',s.id)).reason,'MANAGER_CLOSED');
});
test('native platform shell profiles execute fixed smoke commands',async t=>{
 const m=await fixture(t);for(const [program,marker] of process.platform==='win32'?[['powershell','MVC_PS_OK'],['cmd','MVC_CMD_OK']]:[['bash','MVC_BASH_OK']]){const s=await m.start('a',{program});const r=await m.waitExit('a',s.id);assert.equal(r.exitCode,0);assert.ok((await m.read('a',s.id)).text.includes(marker));}
});

test('manager close bypasses saturated public waiter capacity',async t=>{
 const m=await fixture(t,{maxWaiters:1});const s=await m.start('a',{program:'tty'});await until(m,s.id,'TTY:true:true');
 const waiting=m.waitExit('a',s.id,{timeoutMs:10000});await rejects(m.waitExit('a',s.id),'WAITER_LIMIT');await m.close();
 const end=await waiting;assert.equal(end.timedOut,false);assert.equal(end.state,'exited');assert.equal(end.reason,'MANAGER_CLOSED');assert.equal(end.terminationUnconfirmed,false);assert.equal(end.cleanupError,null);
});

/** Native terminal candidate, only for trusted local callers and fixed profiles.
 * Not authentication, OS containment, shell policy, remote transport or durable recovery.
 * PTY text includes untrusted VT sequences; render using a safe terminal emulator.
 */
import {createRequire} from 'node:module';
import {lstat,realpath} from 'node:fs/promises';
import {isAbsolute} from 'node:path';
import {randomUUID} from 'node:crypto';
const require=createRequire(import.meta.url);
const fail=code=>{throw Object.assign(new Error(code),{code})};
const valid=(n,min,max)=>Number.isSafeInteger(n)&&n>=min&&n<=max;
const ownerOK=o=>typeof o==='string'&&/^[A-Za-z0-9_-]{1,128}$/.test(o);
const terminal=s=>s.state==='exited'||s.state==='failed';
// Version-specific workaround, not a generic node-pty API. The output close event
// has fired before this runs; do not kill an already exited shell or discard live data.
async function releaseWindowsResources(child){
 if(process.platform!=='win32')return;
 const agent=child._agent,connection=agent?._conoutSocketWorker,worker=connection?._worker;
 if(!agent?._inSocket||!agent?._outSocket||!connection||typeof connection.dispose!=='function'||!worker||typeof worker.threadId!=='number'||typeof worker.once!=='function')fail('NATIVE_TEARDOWN_UNSUPPORTED');
 agent._inSocket.destroy();agent._outSocket.destroy();
 if(worker.threadId===-1)return;
 await new Promise((resolve,reject)=>{
  let timer;
  const cleanup=()=>{clearTimeout(timer);worker.removeListener('exit',onExit);worker.removeListener('error',onError)};
  const onExit=()=>{cleanup();resolve()};
  const onError=()=>{cleanup();reject(Object.assign(new Error('NATIVE_WORKER_ERROR'),{code:'NATIVE_WORKER_ERROR'}))};
  worker.once('exit',onExit);worker.once('error',onError);
  timer=setTimeout(()=>{cleanup();reject(Object.assign(new Error('NATIVE_TEARDOWN_TIMEOUT'),{code:'NATIVE_TEARDOWN_TIMEOUT'}))},5000);
  try{if(worker.threadId===-1)onExit();else if(!connection._isDisposed)connection.dispose()}catch(e){cleanup();reject(e)}
 });
}
async function boundedDone(s){
 let timer;
 try{await Promise.race([s.done,new Promise((_,reject)=>{timer=setTimeout(()=>reject(Object.assign(new Error('TERMINATION_UNCONFIRMED'),{code:'TERMINATION_UNCONFIRMED'})),12000)})])}
 finally{clearTimeout(timer)}
 if(s.state==='failed')fail('NATIVE_TEARDOWN_FAILED');
}
function dimensions(cols,rows){if(!valid(cols,2,500)||!valid(rows,2,200))fail('INVALID_SIZE')}
export async function createNativeTerminal({workspace,programs,maxActive=4,maxSessions=32,maxOutputChars=131072,maxInputChars=16384,maxTotalInputChars=1048576,maxWaiters=8}={}){
 if(typeof workspace!=='string'||!isAbsolute(workspace))fail('INVALID_ROOT');
 if(!valid(maxActive,1,16)||!valid(maxSessions,maxActive,128)||!valid(maxOutputChars,256,1048576)||!valid(maxInputChars,1,65536)||!valid(maxTotalInputChars,maxInputChars,16777216)||!valid(maxWaiters,1,32))fail('INVALID_LIMIT');
 const initial=await lstat(workspace);
 if(!initial.isDirectory()||initial.isSymbolicLink())fail('INVALID_ROOT');
 const root=await realpath(workspace),rootStat=await lstat(root);
 if(!programs||typeof programs!=='object'||Array.isArray(programs))fail('INVALID_PROGRAMS');
 const registry=new Map();
 for(const [name,p] of Object.entries(programs)){
  if(!/^[A-Za-z0-9_-]{1,64}$/.test(name)||!p||typeof p.executable!=='string'||!isAbsolute(p.executable)||!Array.isArray(p.args)||p.args.length>128||p.args.some(a=>typeof a!=='string'||a.includes('\0')||a.length>32768))fail('INVALID_PROGRAMS');
  const executable=await realpath(p.executable);if(!(await lstat(executable)).isFile())fail('INVALID_PROGRAMS');
  registry.set(name,{executable,args:[...p.args]});
 }
 if(!registry.size)fail('INVALID_PROGRAMS');
 // No arbitrary parent environment, executable, arguments, or cwd accepted from a session caller.
 const env={TERM:'xterm-256color'};
 for(const k of ['SystemRoot','SYSTEMROOT','WINDIR','LANG','LC_ALL'])if(typeof process.env[k]==='string')env[k]=process.env[k];
 if(require('node-pty/package.json').version!=='1.1.0')fail('UNSUPPORTED_PTY_VERSION');
 const pty=require('node-pty'),sessions=new Map();
 let closed=false,closePromise;
 const get=(owner,id)=>{const s=sessions.get(id);if(!s||s.owner!==owner)fail('SESSION_NOT_FOUND');return s};
 const view=s=>({id:s.id,program:s.program,pid:s.child.pid,state:s.state,cols:s.cols,rows:s.rows,exitCode:s.exitCode,signal:s.signal,reason:s.reason,terminationUnconfirmed:s.terminationUnconfirmed,cleanupError:s.cleanupError,inputChars:s.inputChars,createdAt:s.createdAt});
 function snapshot(s,{cursor=0,maxChars=65536}={}){
  if(!valid(cursor,0,s.total)||!valid(maxChars,1,1048576))fail('INVALID_READ');
  const first=s.total-s.text.length,start=Math.max(first,cursor),end=Math.min(s.total,start+maxChars);
  return {text:s.text.slice(start-first,end-first),nextCursor:end,droppedChars:start-cursor,totalChars:s.total,state:s.state,hasMore:end<s.total};
 }
 function notify(s){for(const check of [...s.waiters])check()}
 function wait(s,options,read,ready){
  const {timeoutMs=10000,signal}=options;
  if(!valid(timeoutMs,1,60000)||(signal!==undefined&&!(signal instanceof AbortSignal)))fail('INVALID_WAIT');
  if(signal?.aborted)fail('WAIT_ABORTED');
  const first=read();if(ready(first))return Promise.resolve({...first,timedOut:false});
  if(s.waiters.size>=maxWaiters)fail('WAITER_LIMIT');
  return new Promise((resolve,reject)=>{
   let timer,finished=false;
   const cleanup=()=>{if(finished)return false;finished=true;clearTimeout(timer);s.waiters.delete(check);signal?.removeEventListener('abort',abort);return true};
   const abort=()=>{if(cleanup())reject(Object.assign(new Error('WAIT_ABORTED'),{code:'WAIT_ABORTED'}))};
   const settle=timeout=>{if(finished)return;try{const result=read();const ok=ready(result);if((timeout||ok)&&cleanup())resolve({...result,timedOut:!ok})}catch(e){if(cleanup())reject(e)}};
   const check=()=>settle(false);
   s.waiters.add(check);signal?.addEventListener('abort',abort,{once:true});timer=setTimeout(()=>settle(true),timeoutMs);
   if(signal?.aborted)abort();else check();
  });
 }
 function stop(s,reason){
  if(s.state!=='running'||s.reason!==null)return;
  s.reason=reason;s.terminationUnconfirmed=true;
  try{s.child.kill()}catch{/* exit event remains the only confirmation */}
 }
 async function start(owner,request){
  if(closed)fail('MANAGER_CLOSED');
  if(!ownerOK(owner))fail('INVALID_OWNER');
  if(!request||typeof request!=='object'||Array.isArray(request)||Object.keys(request).some(k=>!['program','cols','rows','timeoutMs'].includes(k)))fail('INVALID_REQUEST');
  const {program,cols=80,rows=24,timeoutMs=30000}=request;
  dimensions(cols,rows);if(!valid(timeoutMs,100,300000))fail('INVALID_TIMEOUT');
  const p=registry.get(program);if(!p)fail('PROGRAM_DENIED');
  const current=await lstat(root);if(!current.isDirectory()||current.isSymbolicLink()||current.dev!==rootStat.dev||current.ino!==rootStat.ino)fail('ROOT_CHANGED');
  if(closed)fail('MANAGER_CLOSED');
  if(sessions.size>=maxSessions)fail('SESSION_LIMIT');
  if([...sessions.values()].filter(s=>!terminal(s)).length>=maxActive)fail('ACTIVE_LIMIT');
  const child=pty.spawn(p.executable,[...p.args],{name:'xterm-256color',cwd:root,env:{...env},cols,rows,...(process.platform==='win32'?{useConpty:true,useConptyDll:true}:{})});
  let resolveDone;const done=new Promise(resolve=>{resolveDone=resolve});
  const s={id:randomUUID(),owner,program,child,cols,rows,state:'running',createdAt:new Date().toISOString(),exitCode:null,signal:null,reason:null,terminationUnconfirmed:false,cleanupError:null,text:'',total:0,inputChars:0,waiters:new Set(),done};
  sessions.set(s.id,s);
  const data=child.onData(chunk=>{s.total+=chunk.length;s.text=(s.text+chunk).slice(-maxOutputChars);notify(s)});
  const exit=child.onExit(event=>{
   if(s.state!=='running')return;
   clearTimeout(s.timer);s.state='closing';s.exitCode=event.exitCode;s.signal=event.signal??null;s.reason??='EXITED';s.terminationUnconfirmed=true;
   notify(s);data.dispose();exit.dispose();
   void (async()=>{
    try{await releaseWindowsResources(child);s.state='exited';s.terminationUnconfirmed=false}
    catch(e){s.state='failed';s.cleanupError=typeof e?.code==='string'?e.code:'NATIVE_TEARDOWN_FAILED';closed=true}
    finally{resolveDone();notify(s)}
   })();
  });
  s.timer=setTimeout(()=>stop(s,'TIMEOUT'),timeoutMs);
  return view(s);
 }
 function close(){
  if(closePromise)return closePromise;closed=true;
  const active=[...sessions.values()].filter(s=>!terminal(s));for(const s of active)stop(s,'MANAGER_CLOSED');
  closePromise=Promise.all([...sessions.values()].map(boundedDone)).then(()=>undefined);
  return closePromise;
 }
 return Object.freeze({
  start,close,
  status:async(owner,id)=>view(get(owner,id)),
  list:async owner=>{if(!ownerOK(owner))fail('INVALID_OWNER');return [...sessions.values()].filter(s=>s.owner===owner).map(view)},
  read:async(owner,id,opts={})=>snapshot(get(owner,id),opts),
  waitOutput:async(owner,id,opts={})=>{const s=get(owner,id);return wait(s,opts,()=>snapshot(s,opts),r=>r.text.length>0||r.droppedChars>0||terminal(r))},
  waitExit:async(owner,id,opts={})=>{const s=get(owner,id);return wait(s,opts,()=>view(s),terminal)},
  write:async(owner,id,text)=>{
   const s=get(owner,id);if(s.state!=='running'||s.reason!==null)fail('INPUT_CLOSED');
   if(typeof text!=='string')fail('INVALID_INPUT');if(text.length>maxInputChars)fail('INPUT_LIMIT');if(text.length>maxTotalInputChars-s.inputChars)fail('TOTAL_INPUT_LIMIT');
   s.inputChars+=text.length;s.child.write(text);return {submittedChars:text.length};
  },
  resize:async(owner,id,cols,rows)=>{const s=get(owner,id);dimensions(cols,rows);if(s.state!=='running'||s.reason!==null)fail('SESSION_CLOSED');s.child.resize(cols,rows);s.cols=cols;s.rows=rows;return view(s)},
  cancel:async(owner,id)=>{const s=get(owner,id);stop(s,'CANCELLED');return view(s)},
  dispose:async(owner,id)=>{const s=get(owner,id);if(!terminal(s))fail('SESSION_ACTIVE');if(s.state==='failed')fail('NATIVE_TEARDOWN_FAILED');sessions.delete(id);return {disposed:true}}
 });
}

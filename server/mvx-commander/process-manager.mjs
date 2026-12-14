/**
 * Local process-session candidate for trusted programs and trusted workspaces.
 * Owner labels are supplied by a trusted caller, not authenticated here.
 * No shell interpretation, remote endpoint, PTY, OS sandbox or tree termination.
 * A program can itself access the host or spawn descendants: production requires
 * OS containment (Windows Job Objects / Linux cgroups), authenticated leases and
 * external program/argument authorization. Never expose this directly to a model.
 */
import {spawn} from 'node:child_process';
import {lstat,realpath} from 'node:fs/promises';
import {isAbsolute,join,relative,sep} from 'node:path';
import {randomUUID} from 'node:crypto';

const err=code=>Object.assign(new Error(code),{code});
const fail=code=>{throw err(code)};
const valid=(n,min,max)=>Number.isSafeInteger(n)&&n>=min&&n<=max;
const terminal=s=>s.state==='exited'||s.state==='failed';
const ownerId=o=>typeof o==='string'&&/^[A-Za-z0-9_-]{1,128}$/.test(o);
function ring(limit){
 let data=Buffer.alloc(0),total=0;
 return {
  push(chunk){
   const b=Buffer.from(chunk);total+=b.length;
   if(b.length>=limit)data=Buffer.from(b.subarray(b.length-limit));
   else data=Buffer.concat([data.subarray(Math.max(0,data.length+b.length-limit)),b]);
  },
  read(cursor,maxBytes){
   const first=total-data.length;
   if(cursor>total)fail('INVALID_READ');
   const start=Math.max(first,cursor),end=Math.min(total,start+maxBytes);
   return {data:Buffer.from(data.subarray(start-first,end-first)),nextCursor:end,droppedBytes:start-cursor,totalBytes:total,hasMore:end<total};
  }
 };
}
export async function createProcessManager({
 workspace,programs,maxActive=4,maxSessions=32,maxOutputBytes=65536,maxInputBytes=16384,
 defaultTimeoutMs=30000,maxTimeoutMs=300000
}={}){
 if(typeof workspace!=='string'||!isAbsolute(workspace))fail('INVALID_ROOT');
 if(!valid(maxActive,1,16)||!valid(maxSessions,maxActive,128)||!valid(maxOutputBytes,1,1048576)||!valid(maxInputBytes,1,65536)||!valid(maxTimeoutMs,100,3600000)||!valid(defaultTimeoutMs,100,maxTimeoutMs))fail('INVALID_LIMIT');
 const initial=await lstat(workspace);
 if(!initial.isDirectory()||initial.isSymbolicLink())fail('INVALID_ROOT');
 const root=await realpath(workspace),rootStat=await lstat(root);
 if(!programs||typeof programs!=='object'||Array.isArray(programs))fail('INVALID_PROGRAMS');
 const registry=new Map();
 for(const [name,p] of Object.entries(programs)){
  if(!/^[A-Za-z0-9_-]{1,64}$/.test(name)||!p||typeof p.executable!=='string'||!isAbsolute(p.executable)||typeof p.validateArgs!=='function')fail('INVALID_PROGRAMS');
  const executable=await realpath(p.executable);
  if(!(await lstat(executable)).isFile())fail('INVALID_PROGRAMS');
  registry.set(name,{executable,validateArgs:p.validateArgs});
 }
 if(!registry.size)fail('INVALID_PROGRAMS');
 const sessions=new Map();
 let closed=false;
 const environment={};
 for(const k of ['SystemRoot','SYSTEMROOT','WINDIR','LANG','LC_ALL'])if(typeof process.env[k]==='string')environment[k]=process.env[k];
 function view(s){
  return {id:s.id,program:s.program,state:s.state,pid:s.child.pid??null,createdAt:s.createdAt,exitCode:s.exitCode,signal:s.signal,reason:s.reason,outputIncomplete:s.outputIncomplete,inputOpen:!s.inputClosed&&!terminal(s)};
 }
 function get(owner,id){
  const s=sessions.get(id);
  if(!s||s.owner!==owner)fail('SESSION_NOT_FOUND');
  return s;
 }
 async function cwdFor(cwd){
  if(typeof cwd!=='string'||!cwd||cwd.length>4096)fail('INVALID_CWD');
  const parts=cwd==='.'?[]:cwd.split('/');
  if(parts.some(p=>!p||p==='.'||p==='..'||p.length>255||/[\\<>:"|?*\x00-\x1f]/.test(p)||/[. ]$/.test(p)||/^(?:con|prn|aux|nul|com[1-9¹²³]|lpt[1-9¹²³])(?:\.|$)/i.test(p)))fail('INVALID_CWD');
  try{
   const current=await lstat(root);
   if(!current.isDirectory()||current.isSymbolicLink()||current.dev!==rootStat.dev||current.ino!==rootStat.ino)fail('INVALID_CWD');
   let p=root;
   for(const segment of parts){p=join(p,segment);const s=await lstat(p);if(!s.isDirectory()||s.isSymbolicLink())fail('INVALID_CWD')}
   const resolved=await realpath(p),rel=relative(root,resolved);
   if(isAbsolute(rel)||rel==='..'||rel.startsWith('..'+sep))fail('INVALID_CWD');
   return resolved;
  }catch{fail('INVALID_CWD')}
 }
 function finish(s,code,signal,failed=false){
  if(terminal(s))return;
  clearTimeout(s.timer);clearTimeout(s.drainTimer);
  s.state=failed?'failed':'exited';s.exitCode=code??null;s.signal=signal??null;
  s.reason??=failed?'START_FAILED':'EXITED';s.inputClosed=true;
  s.resolveDone();
 }
 function stop(s,reason){
  if(terminal(s)||s.reason!==null)return;
  s.reason=reason;s.inputClosed=true;s.child.stdin.destroy();
  // Only the child object owned by this manager, never an externally supplied PID.
  if(s.child.exitCode===null&&s.child.signalCode===null){
   if(!s.child.kill('SIGKILL'))s.terminationUnconfirmed=true;
  }
 }
 async function start(owner,request){
  if(closed)fail('MANAGER_CLOSED');
  if(!ownerId(owner))fail('INVALID_OWNER');
  if(!request||typeof request!=='object'||Array.isArray(request)||Object.keys(request).some(k=>!['program','args','cwd','timeoutMs'].includes(k)))fail('INVALID_REQUEST');
  const {program,args=[],cwd='.',timeoutMs=defaultTimeoutMs}=request;
  const entry=registry.get(program);if(!entry)fail('PROGRAM_DENIED');
  if(!Array.isArray(args)||args.length>128||args.some(a=>typeof a!=='string'||a.includes('\0')||a.length>32768)||args.reduce((n,a)=>n+Buffer.byteLength(a),0)>65536)fail('ARGUMENTS_DENIED');
  const argv=[...args];
  if(entry.validateArgs(Object.freeze([...argv]))!==true)fail('ARGUMENTS_DENIED');
  if(!valid(timeoutMs,100,maxTimeoutMs))fail('INVALID_TIMEOUT');
  const working=await cwdFor(cwd);
  if(closed)fail('MANAGER_CLOSED');
  if(sessions.size>=maxSessions)fail('SESSION_LIMIT');
  if([...sessions.values()].filter(s=>!terminal(s)).length>=maxActive)fail('ACTIVE_LIMIT');
  const child=spawn(entry.executable,argv,{cwd:working,env:{...environment},shell:false,windowsHide:true,stdio:['pipe','pipe','pipe']});
  let resolveDone;
  const done=new Promise(resolve=>{resolveDone=resolve});
  const s={id:randomUUID(),owner,program,child,done,resolveDone,state:'running',createdAt:new Date().toISOString(),exitCode:null,signal:null,reason:null,inputClosed:false,inputBusy:false,outputIncomplete:false,terminationUnconfirmed:false,stdout:ring(maxOutputBytes),stderr:ring(maxOutputBytes)};
  sessions.set(s.id,s);
  child.stdout.on('data',b=>s.stdout.push(b));child.stderr.on('data',b=>s.stderr.push(b));
  child.stdout.on('error',()=>{s.outputIncomplete=true});child.stderr.on('error',()=>{s.outputIncomplete=true});
  child.stdin.on('error',()=>{s.inputClosed=true});
  child.once('error',()=>{s.reason??='START_FAILED';if(!child.pid)finish(s,null,null,true);else s.outputIncomplete=true});
  child.once('exit',(code,signal)=>{
   // A descendant may hold a pipe open after the direct child exits.
   clearTimeout(s.timer);
   s.drainTimer=setTimeout(()=>{s.outputIncomplete=true;child.stdout.destroy();child.stderr.destroy();finish(s,code,signal)},500);
  });
  child.once('close',(code,signal)=>finish(s,code,signal,s.reason==='START_FAILED'));
  s.timer=setTimeout(()=>stop(s,'TIMEOUT'),timeoutMs);
  return view(s);
 }
 async function write(owner,id,value){
  const s=get(owner,id);
  if(s.inputClosed||terminal(s)||s.child.stdin.destroyed)fail('INPUT_CLOSED');
  if(s.inputBusy)fail('INPUT_BUSY');
  if(typeof value!=='string'&&!Buffer.isBuffer(value)&&!(value instanceof Uint8Array))fail('INVALID_INPUT');
  const size=typeof value==='string'?Buffer.byteLength(value):value.byteLength;
  if(size>maxInputBytes)fail('INPUT_LIMIT');
  s.inputBusy=true;
  try{await new Promise((resolve,reject)=>s.child.stdin.write(Buffer.from(value),e=>e?reject(err('INPUT_CLOSED')):resolve()));return {acceptedBytes:size}}
  finally{s.inputBusy=false}
 }
 let closePromise;
 function close(){
  if(closePromise)return closePromise;
  closed=true;
  const active=[...sessions.values()].filter(s=>!terminal(s));
  for(const s of active)stop(s,'MANAGER_CLOSED');
  closePromise=Promise.all(active.map(async s=>{
   let timer;
   try{await Promise.race([s.done,new Promise((_,reject)=>{timer=setTimeout(()=>reject(err('TERMINATION_UNCONFIRMED')),3000)})])}
   finally{clearTimeout(timer)}
  })).then(()=>undefined);
  return closePromise;
 }
 return Object.freeze({
  start,write,close,
  status:async(owner,id)=>view(get(owner,id)),
  list:async owner=>{if(!ownerId(owner))fail('INVALID_OWNER');return [...sessions.values()].filter(s=>s.owner===owner).map(view)},
  read:async(owner,id,options={})=>{
   const s=get(owner,id);
   if(!options||typeof options!=='object'||Array.isArray(options))fail('INVALID_READ');
   const {stream='stdout',cursor=0,maxBytes=65536}=options;
   if(!['stdout','stderr'].includes(stream)||!valid(cursor,0,Number.MAX_SAFE_INTEGER)||!valid(maxBytes,1,1048576))fail('INVALID_READ');
   return {...s[stream].read(cursor,maxBytes),state:s.state,outputIncomplete:s.outputIncomplete};
  },
  endInput:async(owner,id)=>{
   const s=get(owner,id);if(s.inputBusy)fail('INPUT_BUSY');
   if(!s.inputClosed&&!terminal(s)){s.inputClosed=true;s.child.stdin.end()}
   return {inputOpen:false};
  },
  cancel:async(owner,id)=>{const s=get(owner,id);stop(s,'CANCELLED');return view(s)},
  dispose:async(owner,id)=>{const s=get(owner,id);if(!terminal(s))fail('SESSION_ACTIVE');sessions.delete(id);return {disposed:true}}
 });
}

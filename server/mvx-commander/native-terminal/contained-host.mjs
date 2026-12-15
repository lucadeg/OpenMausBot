/** Local stdio adapter for a single trusted supervisor. Not a network protocol,
 * user authentication, sandbox, or policy approval mechanism. Profiles are
 * administrator-supplied local config; never accept arbitrary remote profiles.
 */
import {readFile,lstat} from 'node:fs/promises';
import {isAbsolute} from 'node:path';
import {createNativeTerminal} from './terminal.mjs';

const fail=code=>{throw Object.assign(new Error(code),{code})};
const object=v=>v!==null&&typeof v==='object'&&!Array.isArray(v);
const owner='local-supervisor';
const configPath=process.argv[2];
if(!configPath||!isAbsolute(configPath))fail('INVALID_CONFIG');
const configStat=await lstat(configPath);
if(!configStat.isFile()||configStat.isSymbolicLink()||configStat.size>65536)fail('INVALID_CONFIG');
const config=JSON.parse(await readFile(configPath,'utf8'));
if(!object(config)||Object.keys(config).some(k=>k!=='programs'))fail('INVALID_CONFIG');
const manager=await createNativeTerminal({workspace:process.cwd(),programs:config.programs});
function params(p,keys){
 if(!object(p)||Object.keys(p).some(k=>!keys.includes(k)))fail('INVALID_PARAMS');
 return p;
}
async function dispatch(op,p){
 switch(op){
  case 'start':return manager.start(owner,params(p,['program','cols','rows','timeoutMs']));
  case 'list':params(p,[]);return manager.list(owner);
  case 'status':params(p,['sessionId']);return manager.status(owner,p.sessionId);
  case 'read':{const {sessionId,...opts}=params(p,['sessionId','cursor','maxChars']);return manager.read(owner,sessionId,opts)}
  case 'waitOutput':{const {sessionId,...opts}=params(p,['sessionId','cursor','maxChars','timeoutMs']);return manager.waitOutput(owner,sessionId,opts)}
  case 'waitExit':{const {sessionId,...opts}=params(p,['sessionId','timeoutMs']);return manager.waitExit(owner,sessionId,opts)}
  case 'write':params(p,['sessionId','text']);return manager.write(owner,p.sessionId,p.text);
  case 'resize':params(p,['sessionId','cols','rows']);return manager.resize(owner,p.sessionId,p.cols,p.rows);
  case 'cancel':params(p,['sessionId']);return manager.cancel(owner,p.sessionId);
  case 'dispose':params(p,['sessionId']);return manager.dispose(owner,p.sessionId);
  case 'close':params(p,[]);await manager.close();return {closed:true};
  default:fail('UNKNOWN_OPERATION');
 }
}
async function reply(response){
 const line=JSON.stringify(response)+'\n';
 await new Promise((resolve,reject)=>process.stdout.write(line,e=>e?reject(e):resolve()));
}
let pending='',closing=false;
try{
 process.stdin.setEncoding('utf8');
 outer:for await(const chunk of process.stdin){
  pending+=chunk;
  let end;
  while((end=pending.indexOf('\n'))>=0){
   if(end>65536)fail('FRAME_LIMIT');
   const line=pending.slice(0,end);pending=pending.slice(end+1);
   let req;
   try{req=JSON.parse(line)}catch{fail('INVALID_FRAME')}
   if(!object(req)||!Number.isSafeInteger(req.id)||req.id<1||typeof req.op!=='string'||Object.keys(req).some(k=>!['id','op','params'].includes(k)))fail('INVALID_FRAME');
   try{
    const result=await dispatch(req.op,req.params??{});
    await reply({id:req.id,ok:true,result});
    if(req.op==='close'){closing=true;break outer}
   }catch(e){await reply({id:req.id,ok:false,error:typeof e?.code==='string'?e.code:'OPERATION_FAILED'})}
  }
  if(pending.length>65536)fail('FRAME_LIMIT');
 }
 if(!closing&&pending.trim())fail('TRUNCATED_FRAME');
}finally{
 await manager.close();
}

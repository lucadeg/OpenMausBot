/**
 * Isolated MVX Commander filesystem candidate. Not a security sandbox.
 * Requires an exclusively controlled, trusted workspace and an authenticated
 * policy-enforcing host adapter. No remote listener, shell or production binding.
 * Serialized within one instance; hostile external filesystem races are NOT
 * prevented by path checks alone. OS sandbox/handle-based confinement is a release gate.
 */
import {constants} from 'node:fs';
import {lstat, realpath, open, mkdir, readdir, rename, link, unlink} from 'node:fs/promises';
import {resolve, join, relative, isAbsolute, sep, dirname} from 'node:path';
import {createHash, randomUUID} from 'node:crypto';

const error=(code)=>Object.assign(new Error(code),{code});
const fail=(code)=>{throw error(code)};
const digest=(bytes)=>createHash('sha256').update(bytes).digest('hex');
const hashPattern=/^[a-f0-9]{64}$/;
function segments(input, allowRoot=false){
  if(allowRoot&&input==='.')return [];
  if(typeof input!=='string'||input.length===0||input.length>4096)fail('INVALID_PATH');
  const parts=input.split('/');
  for(const p of parts){
    if(!p||p==='.'||p==='..'||p.length>255||/[\\<>:"|?*\x00-\x1f]/.test(p)||/[. ]$/.test(p)||/^(?:con|prn|aux|nul|com[1-9¹²³]|lpt[1-9¹²³])(?:\.|$)/i.test(p)||p.toLowerCase().startsWith('.mvx-commander-tmp-'))fail('INVALID_PATH');
  }
  return parts;
}
const isLink=(s)=>s.isSymbolicLink()||(s.isFile()&&s.nlink!==1);
const sameFile=(a,b)=>a.dev===b.dev&&a.ino===b.ino;
async function statOrMissing(p){try{return await lstat(p)}catch(e){if(e.code==='ENOENT')return null;throw e}}
export async function createScopedFilesystem(workspace,{maxBytes=8*1024*1024,maxEntries=1000}={}){
  if(typeof workspace!=='string'||!isAbsolute(workspace))fail('INVALID_ROOT');
  if(!Number.isSafeInteger(maxBytes)||maxBytes<1||maxBytes>64*1024*1024||!Number.isSafeInteger(maxEntries)||maxEntries<1||maxEntries>10000)fail('INVALID_LIMIT');
  const root=await realpath(resolve(workspace));
  const initial=await lstat(resolve(workspace));
  if(!initial.isDirectory()||initial.isSymbolicLink())fail('INVALID_ROOT');
  const rootStat=await lstat(root);
  const inside=(p)=>{const r=relative(root,p);return r===''||(!isAbsolute(r)&&r!=='..'&&!r.startsWith('..'+sep))};
  let tail=Promise.resolve();
  function serial(fn){const next=tail.then(fn,fn);tail=next.catch(()=>{});return next}
  async function checkRoot(){
    const s=await lstat(root);
    if(!s.isDirectory()||s.isSymbolicLink()||!sameFile(rootStat,s))fail('ROOT_CHANGED');
  }
  async function locate(name,{allowRoot=false,missing=false}={}){
    const parts=segments(name,allowRoot);await checkRoot();
    let p=root,s=rootStat;
    for(let i=0;i<parts.length;i++){
      p=join(p,parts[i]);s=await statOrMissing(p);
      if(!s){if(missing&&i===parts.length-1)return {p,s:null};fail('NOT_FOUND')}
      if(isLink(s))fail('LINK_DENIED');
      if(i<parts.length-1&&!s.isDirectory())fail('NOT_DIRECTORY');
      if(!inside(await realpath(p)))fail('PATH_ESCAPE');
    }
    return {p,s};
  }
  async function readAt(name){
    const {p,s}=await locate(name);
    if(!s.isFile())fail('NOT_FILE');
    if(s.size>maxBytes)fail('SIZE_LIMIT');
    const f=await open(p,constants.O_RDONLY|(process.platform==='win32'?0:(constants.O_NOFOLLOW||0)));
    try{
      const current=await f.stat();
      if(!current.isFile()||isLink(current)||!sameFile(current,s))fail('FILE_CHANGED');
      const buf=Buffer.alloc(Math.min(maxBytes+1,current.size+1));
      if(current.size>maxBytes)fail('SIZE_LIMIT');
      let n=0;
      while(n<buf.length){const r=await f.read(buf,n,buf.length-n,n);if(!r.bytesRead)break;n+=r.bytesRead}
      const after=await f.stat();
      if(n>maxBytes)fail('SIZE_LIMIT');
      if(n!==current.size||after.size!==current.size||after.mtimeMs!==current.mtimeMs||after.ctimeMs!==current.ctimeMs||isLink(after))fail('FILE_CHANGED');
      const data=buf.subarray(0,n);return {data,size:n,sha256:digest(data)};
    }finally{await f.close()}
  }
  async function writeAt(name,value,expected){
    if(expected!==null&&(typeof expected!=='string'||!hashPattern.test(expected)))fail('INVALID_EXPECTED_HASH');
    if(typeof value!=='string'&&!Buffer.isBuffer(value)&&!(value instanceof Uint8Array))fail('INVALID_CONTENT');
    const bytes=Buffer.from(value);if(bytes.length>maxBytes)fail('SIZE_LIMIT');
    const {p,s}=await locate(name,{missing:true});
    if(s&&!s.isFile())fail('NOT_FILE');
    if(expected===null?s!==null:s===null)fail('CONFLICT');
    if(s&&(await readAt(name)).sha256!==expected)fail('CONFLICT');
    const temp=join(dirname(p),'.mvx-commander-tmp-'+randomUUID());
    let file,owned=false;
    try{
      file=await open(temp,'wx',s?s.mode&0o777:0o600);owned=true;
      await file.writeFile(bytes);await file.sync();await file.close();file=null;
      const again=await locate(name,{missing:true});
      if(again.p!==p||(s?!again.s||!sameFile(s,again.s):!!again.s))fail('CONFLICT');
      if(s&&(await readAt(name)).sha256!==expected)fail('CONFLICT');
      if(s){await rename(temp,p);owned=false}
      else{
        try{await link(temp,p)}catch(e){if(e.code==='EEXIST')fail('CONFLICT');throw e}
        await unlink(temp);owned=false;
      }
      const result=await readAt(name);
      if(result.sha256!==digest(bytes))fail('READBACK_MISMATCH');
      return {size:result.size,sha256:result.sha256};
    }finally{
      if(file)await file.close();
      if(owned)await unlink(temp).catch(e=>{if(e.code!=='ENOENT')throw e});
    }
  }
  return Object.freeze({
    read:name=>serial(()=>readAt(name)),
    list:name=>serial(async()=>{
      const {p,s}=await locate(name,{allowRoot:true});
      if(!s.isDirectory())fail('NOT_DIRECTORY');
      const entries=await readdir(p,{withFileTypes:true});
      if(entries.length>maxEntries)fail('ENTRY_LIMIT');
      return entries.filter(e=>!e.name.toLowerCase().startsWith('.mvx-commander-tmp-')).map(e=>({name:e.name,kind:e.isSymbolicLink()?'link':e.isDirectory()?'directory':e.isFile()?'file':'other'})).sort((a,b)=>a.name<b.name?-1:a.name>b.name?1:0);
    }),
    mkdir:name=>serial(async()=>{
      const {p,s}=await locate(name,{missing:true});if(s)fail('CONFLICT');
      await mkdir(p,{mode:0o700});return {created:true};
    }),
    write:(name,value,expected)=>serial(()=>writeAt(name,value,expected)),
    edit:(name,find,replacement,expected)=>serial(async()=>{
      if(typeof expected!=='string'||!hashPattern.test(expected))fail('INVALID_EXPECTED_HASH');
      if(typeof find!=='string'||!find||typeof replacement!=='string')fail('INVALID_CONTENT');
      const before=await readAt(name);if(before.sha256!==expected)fail('CONFLICT');
      let source;try{source=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(before.data)}catch{fail('INVALID_UTF8')}
      const first=source.indexOf(find);
      if(first===-1||source.indexOf(find,first+1)!==-1)fail('MATCH_NOT_UNIQUE');
      return writeAt(name,source.slice(0,first)+replacement+source.slice(first+find.length),expected);
    }),
  });
}

/**
 * Isolated MVX Commander filesystem candidate. Not a security sandbox.
 * Requires an exclusively controlled, trusted workspace and an authenticated
 * policy-enforcing host adapter. No remote listener, shell or production binding.
 * Serialized within one instance; hostile external filesystem races are NOT
 * prevented by path checks alone. OS sandbox/handle-based confinement is a release gate.
 */
import {constants} from 'node:fs';
import {lstat, realpath, open, mkdir, opendir, rename, link, unlink} from 'node:fs/promises';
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
    return s;
  }
  async function locate(name,{allowRoot=false,missing=false}={}){
    const parts=segments(name,allowRoot);const currentRoot=await checkRoot();
    let p=root,s=currentRoot;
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
  async function boundedEntries(p){
    const entries=[];
    const handle=await opendir(p);
    for await(const entry of handle){
      if(entries.length>=maxEntries)fail('ENTRY_LIMIT');
      entries.push(entry);
    }
    return entries.filter(e=>!e.name.toLowerCase().startsWith('.mvx-commander-tmp-')).sort((a,b)=>a.name<b.name?-1:a.name>b.name?1:0);
  }
  function expectedHash(expected){
    if(typeof expected!=='string'||!hashPattern.test(expected))fail('INVALID_EXPECTED_HASH');
  }
  async function searchAt(options){
    if(!options||typeof options!=='object'||Array.isArray(options))fail('INVALID_SEARCH');
    const {query,mode='name',root:base='.',caseSensitive=false,maxResults=100,maxVisited=1000,maxScanBytes=16*1024*1024,maxDepth=8}=options;
    const validLimit=(n,max)=>Number.isSafeInteger(n)&&n>=1&&n<=max;
    if(typeof query!=='string'||!query||query.length>256||/[\r\n\x00]/.test(query)||!['name','content'].includes(mode)||typeof caseSensitive!=='boolean'||!validLimit(maxResults,1000)||!validLimit(maxVisited,10000)||!validLimit(maxScanBytes,64*1024*1024)||!validLimit(maxDepth,32))fail('INVALID_SEARCH');
    const start=await locate(base,{allowRoot:true});
    if(!start.s.isDirectory())fail('NOT_DIRECTORY');
    // Escape the user's literal; Unicode case-insensitive matching preserves source offsets.
    const literal=query.replace(/[.*+?^\x24{}()|[\]\\]/g,'\\  return Object.freeze({');
    const matcher=new RegExp(literal,caseSensitive?'gu':'giu');
    const matches=[],reasons=new Set(),skipped={};
    let visited=0,scannedBytes=0,stopped=false;
    const skip=code=>{reasons.add(code);skipped[code]=(skipped[code]||0)+1};
    const known=new Set(['LINK_DENIED','PATH_ESCAPE','NOT_FOUND','NOT_DIRECTORY','FILE_CHANGED','NOT_FILE','SIZE_LIMIT','ENTRY_LIMIT','INVALID_PATH','EACCES','EPERM','ENOENT','ENOTDIR']);
    function add(match){
      if(matches.length>=maxResults){reasons.add('RESULT_LIMIT');stopped=true;return false}
      matches.push(match);return true;
    }
    async function walk(dir,depth){
      let entries;
      try{entries=await boundedEntries((await locate(dir,{allowRoot:true})).p)}
      catch(e){if(!known.has(e.code))throw e;skip(e.code);return}
      for(const entry of entries){
        if(stopped)return;
        if(visited>=maxVisited){reasons.add('VISIT_LIMIT');stopped=true;return}
        visited++;
        const name=dir==='.'?entry.name:dir+'/'+entry.name;
        try{
          const {s}=await locate(name);
          if(s.isDirectory()){
            if(depth>=maxDepth){reasons.add('DEPTH_LIMIT');continue}
            await walk(name,depth+1);
          }else if(s.isFile()){
            if(mode==='name'){
              matcher.lastIndex=0;
              if(matcher.test(entry.name))add({path:name});
              continue;
            }
            if(s.size>maxBytes){skip('SIZE_LIMIT');continue}
            if(s.size>maxScanBytes-scannedBytes){reasons.add('SCAN_LIMIT');stopped=true;return}
            const r=await readAt(name);
            scannedBytes+=r.size;
            if(scannedBytes>maxScanBytes)fail('FILE_CHANGED');
            if(r.data.includes(0)){skip('BINARY');continue}
            let content;
            try{content=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(r.data)}catch{skip('INVALID_UTF8');continue}
            const lines=content.split(/\r\n|\r|\n/);
            for(let i=0;i<lines.length&&!stopped;i++){
              matcher.lastIndex=0;
              let m;
              while((m=matcher.exec(lines[i]))!==null){if(!add({path:name,line:i+1,column:m.index+1}))break}
            }
          }else skip('NOT_FILE');
        }catch(e){if(!known.has(e.code))throw e;skip(e.code)}
      }
    }
    await walk(base,1);
    return {matches,complete:reasons.size===0,reasons:[...reasons].sort(),skipped,visited,scannedBytes};
  }
  return Object.freeze({
    read:name=>serial(()=>readAt(name)),
    list:name=>serial(async()=>{
      const {p,s}=await locate(name,{allowRoot:true});
      if(!s.isDirectory())fail('NOT_DIRECTORY');
      const entries=await boundedEntries(p);
      return entries.map(e=>({name:e.name,kind:e.isSymbolicLink()?'link':e.isDirectory()?'directory':e.isFile()?'file':'other'})).sort((a,b)=>a.name<b.name?-1:a.name>b.name?1:0);
    }),
    info:(name,options={})=>serial(async()=>{
      if(!options||typeof options!=='object'||Array.isArray(options)||(options.hash!==undefined&&typeof options.hash!=='boolean'))fail('INVALID_OPTIONS');
      const {s}=await locate(name,{allowRoot:true});
      const kind=s.isDirectory()?'directory':s.isFile()?'file':'other';
      const out={path:name,kind,size:s.size,modifiedAt:s.mtime.toISOString()};
      if(options.hash){if(kind!=='file')fail('NOT_FILE');const r=await readAt(name);out.sha256=r.sha256;out.size=r.size}
      return out;
    }),
    copy:(from,to,expected)=>serial(async()=>{
      expectedHash(expected);
      const before=await readAt(from);if(before.sha256!==expected)fail('CONFLICT');
      return writeAt(to,before.data,null);
    }),
    append:(name,value,expected)=>serial(async()=>{
      expectedHash(expected);
      if(typeof value!=='string'&&!Buffer.isBuffer(value)&&!(value instanceof Uint8Array))fail('INVALID_CONTENT');
      const before=await readAt(name);if(before.sha256!==expected)fail('CONFLICT');
      const extraSize=typeof value==='string'?Buffer.byteLength(value):value.byteLength;
      if(extraSize>maxBytes-before.size)fail('SIZE_LIMIT');
      return writeAt(name,Buffer.concat([before.data,Buffer.from(value)]),expected);
    }),
    search:options=>serial(()=>searchAt(options)),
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

import test from 'node:test';
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {mkdtemp,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';

test('native terminal host exits naturally after repeated normal exit and cancellation',{timeout:45000},async t=>{
 const root=await mkdtemp(join(tmpdir(),'mvc-native-teardown-'));
 t.after(()=>rm(root,{recursive:true,force:true}));
 const modulePath=new URL('./terminal.mjs',import.meta.url).href;
 const source="const {createNativeTerminal}=await import("+JSON.stringify(modulePath)+");"+
 "const root="+JSON.stringify(root)+";"+
 "const m=await createNativeTerminal({workspace:root,programs:{once:{executable:process.execPath,args:['-e','console.log(123)']},hold:{executable:process.execPath,args:['-e','console.log(456);setInterval(()=>{},1000)']}}});"+
 "for(let i=0;i<2;i++){const s=await m.start('a',{program:'once'});const r=await m.waitExit('a',s.id);if(r.timedOut||r.exitCode!==0)throw Error('BAD_EXIT');await m.dispose('a',s.id)}"+
 "const s=await m.start('a',{program:'hold'});let cursor=0;let seen='';for(let i=0;i<10&&!seen.includes('456');i++){const r=await m.waitOutput('a',s.id,{cursor,timeoutMs:1000});cursor=r.nextCursor;seen+=r.text}if(!seen.includes('456'))throw Error('NO_READY');await m.cancel('a',s.id);const r=await m.waitExit('a',s.id);if(r.timedOut||r.reason!=='CANCELLED')throw Error('BAD_CANCEL');await m.close();console.log('NATURAL_TEARDOWN_READY');";
 const child=spawn(process.execPath,['--input-type=module','-e',source],{stdio:['ignore','pipe','pipe'],windowsHide:true});
 let out='',err='';
 child.stdout.on('data',b=>{out+=b.toString()});child.stderr.on('data',b=>{err+=b.toString()});
 const result=await new Promise((resolve,reject)=>{
  const timer=setTimeout(()=>{child.kill('SIGKILL');reject(Error('HOST_DID_NOT_EXIT: '+out.slice(-500)+' '+err.slice(-500)))},35000);
  child.once('error',e=>{clearTimeout(timer);reject(e)});
  child.once('close',(code,signal)=>{clearTimeout(timer);resolve({code,signal})});
 });
 assert.equal(result.code,0,err);assert.equal(result.signal,null);assert.ok(out.includes('NATURAL_TEARDOWN_READY'),out);assert.equal(err.includes('AttachConsole failed'),false);
});

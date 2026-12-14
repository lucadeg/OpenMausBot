import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp, mkdir, writeFile, readFile, readdir, rm, symlink, link} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createScopedFilesystem} from './filesystem.mjs';

async function fixture(t, options={}) {
  const parent=await mkdtemp(join(tmpdir(),'mvc-fs-test-'));
  t.after(()=>rm(parent,{recursive:true,force:true}));
  const root=join(parent,'workspace');
  await mkdir(root);
  await writeFile(join(root,'a.txt'),'alpha\nbeta\n');
  await writeFile(join(parent,'outside.txt'),'outside');
  return {parent,root,fs:await createScopedFilesystem(root,options)};
}
const rejected=(p,code)=>assert.rejects(p,e=>e.code===code);

test('read actual file with digest and bounded data',async t=>{
  const {fs}=await fixture(t);const r=await fs.read('a.txt');
  assert.equal(r.data.toString(),'alpha\nbeta\n');
  assert.match(r.sha256,/^[a-f0-9]{64}$/);assert.equal(r.size,11);
});
test('list and create directory',async t=>{
  const {fs}=await fixture(t);await fs.mkdir('nested');
  assert.deepEqual((await fs.list('.')).map(x=>[x.name,x.kind]),[['a.txt','file'],['nested','directory']]);
});
test('binary create and exact readback',async t=>{
  const {fs}=await fixture(t);const bytes=Buffer.from([0,255,1,128]);
  const r=await fs.write('new.bin',bytes,null);assert.deepEqual((await fs.read('new.bin')).data,bytes);assert.equal(r.sha256,(await fs.read('new.bin')).sha256);
});
test('compare-and-swap replacement',async t=>{
  const {fs}=await fixture(t);const before=await fs.read('a.txt');
  await fs.write('a.txt','replacement',before.sha256);assert.equal((await fs.read('a.txt')).data.toString(),'replacement');
});
test('stale hash rejects and preserves content',async t=>{
  const {fs}=await fixture(t);await rejected(fs.write('a.txt','bad','0'.repeat(64)),'CONFLICT');assert.equal((await fs.read('a.txt')).data.toString(),'alpha\nbeta\n');
});
test('creation cannot clobber an existing file',async t=>{
  const {fs}=await fixture(t);await rejected(fs.write('a.txt','bad',null),'CONFLICT');
});
test('blind write forbidden',async t=>{
  const {fs}=await fixture(t);await rejected(fs.write('a.txt','bad'),'INVALID_EXPECTED_HASH');
});
test('traversal, absolute paths and Windows aliases denied',async t=>{
  const {fs}=await fixture(t);for(const p of ['../outside.txt','/etc/passwd','C:/Windows/win.ini','..\\outside.txt','a.txt:stream','NUL','x.','x ','nested//a'])await rejected(fs.read(p),'INVALID_PATH');
});
test('directory junction or symlink cannot escape workspace',async t=>{
  const {fs,root,parent}=await fixture(t);await symlink(parent,join(root,'escape'),process.platform==='win32'?'junction':'dir');await rejected(fs.read('escape/outside.txt'),'LINK_DENIED');await rejected(fs.write('escape/new.txt','bad',null),'LINK_DENIED');
});
test('hard-linked file denied',async t=>{
  const {fs,root,parent}=await fixture(t);await link(join(parent,'outside.txt'),join(root,'alias.txt'));await rejected(fs.read('alias.txt'),'LINK_DENIED');
});
test('read and write size limit',async t=>{
  const {fs}=await fixture(t,{maxBytes:8});await rejected(fs.read('a.txt'),'SIZE_LIMIT');await rejected(fs.write('big.txt','123456789',null),'SIZE_LIMIT');
});
test('parallel writes with same hash: exactly one succeeds',async t=>{
  const {fs}=await fixture(t);const before=await fs.read('a.txt');const r=await Promise.allSettled([fs.write('a.txt','one',before.sha256),fs.write('a.txt','two',before.sha256)]);assert.equal(r.filter(x=>x.status==='fulfilled').length,1);assert.equal(r.find(x=>x.status==='rejected').reason.code,'CONFLICT');
});
test('exact edit rejects ambiguous match and stale digest',async t=>{
  const {fs}=await fixture(t);const before=await fs.read('a.txt');await rejected(fs.edit('a.txt','a','x',before.sha256),'MATCH_NOT_UNIQUE');await rejected(fs.edit('a.txt','beta','x','0'.repeat(64)),'CONFLICT');
});
test('exact edit preserves other bytes and verifies digest',async t=>{
  const {fs}=await fixture(t);const before=await fs.read('a.txt');const r=await fs.edit('a.txt','beta','gamma',before.sha256);assert.equal((await fs.read('a.txt')).data.toString(),'alpha\ngamma\n');assert.equal(r.sha256,(await fs.read('a.txt')).sha256);
});
test('failed operation leaves no temporary files',async t=>{
  const {fs,root}=await fixture(t);await rejected(fs.write('a.txt','bad','0'.repeat(64)),'CONFLICT');assert.deepEqual(await readdir(root),['a.txt']);
});
test('invalid UTF-8 cannot be silently rewritten as text',async t=>{
  const {fs}=await fixture(t);const r=await fs.write('binary',Buffer.from([0xff,0xfe]),null);await rejected(fs.edit('binary','x','y',r.sha256),'INVALID_UTF8');assert.deepEqual((await fs.read('binary')).data,Buffer.from([0xff,0xfe]));
});

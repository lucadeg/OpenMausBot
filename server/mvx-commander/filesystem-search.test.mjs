import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,mkdir,writeFile,rm,symlink,link,readFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createScopedFilesystem} from './filesystem.mjs';

async function fixture(t, options={}){
  const parent=await mkdtemp(join(tmpdir(),'mvc-search-'));
  t.after(()=>rm(parent,{recursive:true,force:true}));
  const root=join(parent,'workspace');
  await mkdir(join(root,'nested'),{recursive:true});
  await writeFile(join(root,'a.txt'),'Alpha\r\nbeta Alpha\n');
  await writeFile(join(root,'nested','b.txt'),'alpha alpha\n');
  await writeFile(join(parent,'outside.txt'),'outside-secret Alpha');
  return {parent,root,fs:await createScopedFilesystem(root,options)};
}
const rejects=(p,code)=>assert.rejects(p,e=>e.code===code);
test('metadata uses relative path and returns digest only when requested',async t=>{
  const {fs}=await fixture(t);const plain=await fs.info('a.txt');
  assert.equal(plain.path,'a.txt');assert.equal(plain.kind,'file');assert.equal(plain.size,18);assert.equal('sha256' in plain,false);
  const hashed=await fs.info('a.txt',{hash:true});assert.equal(hashed.sha256,(await fs.read('a.txt')).sha256);assert.ok(Number.isFinite(Date.parse(plain.modifiedAt)));
});
test('directory metadata and root scope',async t=>{
  const {fs}=await fixture(t);assert.equal((await fs.info('.')).kind,'directory');await rejects(fs.info('.',{hash:true}),'NOT_FILE');await rejects(fs.info('../outside.txt'),'INVALID_PATH');
});
test('copy preserves bytes, source and digest',async t=>{
  const {fs}=await fixture(t);const before=await fs.read('a.txt');const r=await fs.copy('a.txt','nested/copy.bin',before.sha256);
  assert.equal(r.sha256,before.sha256);assert.deepEqual((await fs.read('nested/copy.bin')).data,before.data);assert.equal((await fs.read('a.txt')).sha256,before.sha256);
});
test('copy denies stale source hash and destination overwrite',async t=>{
  const {fs}=await fixture(t);await rejects(fs.copy('a.txt','new.txt','0'.repeat(64)),'CONFLICT');await rejects(fs.copy('a.txt','nested/b.txt',(await fs.read('a.txt')).sha256),'CONFLICT');await rejects(fs.read('new.txt'),'NOT_FOUND');
});
test('append supports binary bytes and compare-and-swap',async t=>{
  const {fs}=await fixture(t);const before=await fs.read('a.txt');await fs.append('a.txt',Buffer.from([0,255]),before.sha256);
  assert.deepEqual((await fs.read('a.txt')).data,Buffer.concat([before.data,Buffer.from([0,255])]));await rejects(fs.append('a.txt','x',before.sha256),'CONFLICT');
});
test('append bound preserves original bytes on failure',async t=>{
  const {fs}=await fixture(t,{maxBytes:20});const b=await fs.read('a.txt');await rejects(fs.append('a.txt','123',b.sha256),'SIZE_LIMIT');assert.equal((await fs.read('a.txt')).sha256,b.sha256);
});
test('name search has deterministic relative paths',async t=>{
  const {fs}=await fixture(t);const r=await fs.search({query:'.txt',mode:'name'});
  assert.deepEqual(r.matches.map(x=>x.path),['a.txt','nested/b.txt']);assert.equal(r.complete,true);
});
test('content search returns line and column, not source text',async t=>{
  const {fs}=await fixture(t);const r=await fs.search({query:'Alpha',mode:'content'});
  assert.deepEqual(r.matches,[{path:'a.txt',line:1,column:1},{path:'a.txt',line:2,column:6},{path:'nested/b.txt',line:1,column:1},{path:'nested/b.txt',line:1,column:7}]);assert.equal(r.complete,true);
});
test('case-sensitive content and subdirectory search',async t=>{
  const {fs}=await fixture(t);const r=await fs.search({query:'Alpha',mode:'content',caseSensitive:true,root:'nested'});assert.deepEqual(r.matches,[]);assert.equal(r.complete,true);
});
test('literal search does not interpret regex syntax',async t=>{
  const {fs}=await fixture(t);assert.deepEqual((await fs.search({query:'.*',mode:'content'})).matches,[]);
});
test('result limit is explicitly incomplete',async t=>{
  const {fs}=await fixture(t);const r=await fs.search({query:'alpha',mode:'content',maxResults:2});assert.equal(r.matches.length,2);assert.equal(r.complete,false);assert.ok(r.reasons.includes('RESULT_LIMIT'));
});
test('entry traversal and depth limits',async t=>{
  const {fs}=await fixture(t);let r=await fs.search({query:'.txt',mode:'name',maxVisited:1});assert.equal(r.complete,false);assert.ok(r.reasons.includes('VISIT_LIMIT'));
  r=await fs.search({query:'.txt',mode:'name',maxDepth:1});assert.deepEqual(r.matches.map(x=>x.path),['a.txt']);assert.ok(r.reasons.includes('DEPTH_LIMIT'));
});
test('scan byte budget is enforced',async t=>{
  const {fs}=await fixture(t);const r=await fs.search({query:'alpha',mode:'content',maxScanBytes:18});assert.equal(r.scannedBytes,18);assert.equal(r.matches.length,2);assert.ok(r.reasons.includes('SCAN_LIMIT'));
});
test('binary and malformed UTF-8 are reported without decoding',async t=>{
  const {fs,root}=await fixture(t);await writeFile(join(root,'binary'),Buffer.from([0,65,108,112,104,97]));await writeFile(join(root,'invalid'),Buffer.from([255,254]));
  const r=await fs.search({query:'alpha',mode:'content'});assert.equal(r.matches.length,4);assert.equal(r.skipped.BINARY,1);assert.equal(r.skipped.INVALID_UTF8,1);assert.equal(r.complete,false);
});
test('symlink junction and hard link are never searched or copied',async t=>{
  const {fs,root,parent}=await fixture(t);await symlink(parent,join(root,'escape'),process.platform==='win32'?'junction':'dir');await link(join(parent,'outside.txt'),join(root,'alias'));
  const r=await fs.search({query:'outside-secret',mode:'content'});assert.deepEqual(r.matches,[]);assert.equal(r.skipped.LINK_DENIED,2);await rejects(fs.copy('alias','new.txt','0'.repeat(64)),'LINK_DENIED');
});
test('oversized file reported and directory bound enforced',async t=>{
  const {fs}=await fixture(t,{maxBytes:15});const r=await fs.search({query:'alpha',mode:'content'});assert.equal(r.skipped.SIZE_LIMIT,1);assert.equal(r.matches.length,2);
  const bounded=await fixture(t,{maxEntries:1});await rejects(bounded.fs.list('.'),'ENTRY_LIMIT');const q=await bounded.fs.search({query:'.txt',mode:'name'});assert.ok(q.reasons.includes('ENTRY_LIMIT'));
});
test('invalid input and unsupported traversal are rejected',async t=>{
  const {fs}=await fixture(t);for(const opts of [{query:''},{query:'x',mode:'regex'},{query:'x',maxResults:0},{query:'x',maxDepth:99},{query:'x',root:'../'},{query:'x',caseSensitive:'false'}])await assert.rejects(fs.search(opts));
});
test('Unicode case folding preserves UTF-16 column offsets',async t=>{
  const {fs,root}=await fixture(t);await writeFile(join(root,'unicode.txt'),'İx Alpha\n');
  const r=await fs.search({query:'alpha',mode:'content'});assert.deepEqual(r.matches.find(x=>x.path==='unicode.txt'),{path:'unicode.txt',line:1,column:4});
});

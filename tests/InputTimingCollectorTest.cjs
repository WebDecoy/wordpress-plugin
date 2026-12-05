const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');
const paths = [path.join(__dirname,'../public/js/webdecoy-scanner.js')];
function source(file) {
 const s=fs.readFileSync(file,'utf8');
 return s.slice(s.indexOf('  // BEGIN bounded input timing'),s.indexOf('  // END bounded input timing'));
}
function setup(file) {
 let time=0; const listeners=new Map();
 const doc={addEventListener:(n,f)=>listeners.set(n,f),removeEventListener:(n)=>listeners.delete(n)};
 const create=vm.runInNewContext(source(file)+'\ncreateInputTimingCollector');
 const collector=create(doc,()=>time);
 const field=(type='text',auto=null)=>({tagName:'INPUT',type,getAttribute:()=>auto,get value(){throw Error('read value');},get name(){throw Error('read name');}});
 const input=field();
 const emit=(name,event={})=>listeners.get(name)?.({target:input,...event});
 const type=(i,event={})=>{time+=100+(i%2);emit('keydown',event);emit('input',{...event,inputType:'insertText'});time+=60+(i%3);emit('keyup',event);};
 return {collector,field,input,emit,type,listeners};
}
test('browser surfaces use identical bounded collectors',()=>{for(const p of paths) assert.equal(source(p),source(paths[0]));});
for(const file of paths) {
 test(file+': dynamic ordinary inputs yield summaries without reading content',()=>{
  const h=setup(file);h.emit('mousemove');for(let i=0;i<32;i++)h.type(i);
  const s=h.collector.snapshot(),t=s.behavioral.inputForensics.keyTiming;
  assert.equal(t.version,1);assert.equal(t.keydowns,32);assert.equal(t.intervals.samples,31);assert.equal(t.holds.samples,32);
  assert.equal(s.formAnalysis.typing.inputEvents,32);assert.ok(JSON.stringify(s).length<1024);
  assert.equal(s.behavioral.totalPoints,1);
  h.emit('focusout'); assert.equal(h.collector.snapshot().behavioral.inputForensics.keyTiming.version,1);
  h.type(1); assert.equal(h.collector.snapshot().behavioral.inputForensics.keyTiming.keydowns,1);
 });
 test(file+': sensitive inputs are excluded, mixed/editing input is unknown',()=>{
  for(const [type,auto] of [['password',null],['email',null],['tel',null],['text','cc-number'],['text','one-time-code']]) {
   const h=setup(file);h.type(1,{target:h.field(type,auto)});assert.equal(h.collector.snapshot().behavioral.inputForensics.keyTiming.keydowns,0);
  }
  for(const event of ['paste','compositionstart']) {
   const h=setup(file);h.type(1);h.emit(event);assert.equal(h.collector.snapshot().behavioral.inputForensics.keyTiming.version,0);
  }
  const h=setup(file);h.emit('input',{inputType:'insertReplacementText'});assert.equal(h.collector.snapshot().behavioral.inputForensics.keyTiming.version,0);
 });
 test(file+': modality, sample cap and listener cleanup',()=>{
  const h=setup(file);h.emit('touchstart');h.emit('pointerdown',{pointerType:'pen'});
  for(let i=0;i<250;i++)h.type(i);
  const s=h.collector.snapshot(),t=s.behavioral.inputForensics.keyTiming;
  assert.equal(t.version,0);assert.equal(t.keydowns,200);assert.ok(t.holds.samples<=200);assert.ok(t.intervals.samples<=199);
  assert.equal(s.behavioral.touchEvents,1);assert.equal(s.behavioral.pointerHasNonMouseType,true);
  h.collector.stop();h.collector.stop();assert.equal(h.listeners.size,0);
 });
}

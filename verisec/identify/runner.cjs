// Source replay in an offline, permission-restricted node child. No npm scripts.
'use strict';
const vm = require('node:vm');
const nodeAssert = require('node:assert');
const {stripTypeScriptTypes} = require('node:module');
const path = require('node:path').posix;
const {createHash} = require('node:crypto');
const raw = require('node:fs').readFileSync(0, 'utf8');
const item = JSON.parse(raw);
const {key, files, query, functionName, target, testFile, tests, replacement, extra} = item;
const digest = v => createHash('sha256').update(JSON.stringify(v)).digest('hex');
const normal = value => value === undefined ? {js:'undefined'} :
  typeof value === 'number' && !Number.isFinite(value) ? {js:String(value)} : value;
let ctx, modules, cache, current, matches, args, original, last;
const evaluate = (src,filename) => vm.runInContext(src,ctx,{filename,timeout:2500});
const simple = x => x;

function load(f) {
  if(cache[f]) return cache[f].exports;
  const mod = cache[f] = {exports:{}};
  if(!Object.hasOwn(files,f)) throw Error('file '+f);
  const local = name => {
    if(name.startsWith('.'))return load(path.normalize(path.join(path.dirname(f),name)).replace(/\.js$/,'')+'.js');
    if(name==='color-name'||name==='color-convert'||name==='parse-ms') return load('vendor/'+name+'/index.js');
    throw Error('import outside pinned set');
  };
  const fun=evaluate('(function(module,exports,require){\n'+files[f]+'\n})',f);
  fun(mod,mod.exports,local);
  return mod.exports;
}

function moduleFor(f){
  if(modules.has(f))return modules.get(f);
  if(!Object.hasOwn(files,f))throw Error('module '+f);
  let text=files[f];
  if(f.endsWith('.ts')) text=stripTypeScriptTypes(text);
  const m=new vm.SourceTextModule(text,{context:ctx,identifier:f});
  modules.set(f,m);
  return m;
}
function linker(spec,ref){
  if(spec==='decamelize')return moduleFor('vendor/decamelize/index.js');
  if(!spec.startsWith('.')) throw Error('unexpected link');
  return moduleFor(path.normalize(path.join(path.dirname(ref.identifier),spec)));
}

async function boot(){
  ctx=vm.createContext({console:{log(){},warn(){},error(){}}},{codeGeneration:{strings:false,wasm:false}});
  modules=new Map();cache=Object.create(null);matches=0;
  if(['d3-format','d3-array','dedent','decamelize','humanize-string','indent-string'].includes(key)){
    const m=moduleFor(key==='d3-format'?'src/index.js':target);
    await m.link(linker);await m.evaluate({timeout:2500});
    if(key==='d3-format') original={...m.namespace};
    else if(key==='d3-array') original={count:m.namespace.default};
    else original=m.namespace.default;
  }else original=load(key==='color-convert'?'index.js':target);
  args=evaluate('['+query+']','literal-args');
}
const method = obj => {
  if(key==='d3-format') return obj.format('~e');
  if(key==='color-convert')return obj.rgb.hcg.raw;
  if(key==='color-string')return obj.getRgba;
  if(key==='d3-array')return obj.count;
  if(key==='bytes.js')return obj.parse;
  return obj;
};
function observe(fn) {
  return new Proxy(fn,{apply(t,owner,a){
    try{if(digest(a)===digest(args))matches++}catch{}
    return Reflect.apply(t,owner,a);
  }});
}
function instrument(){
  if(key==='d3-format'){
    const fmt=original.format;
    original.format=s=>s==='~e'?observe(fmt(s)):fmt(s);
  } else if(key==='color-convert')original.rgb.hcg.raw=observe(original.rgb.hcg.raw);
  else if(key==='color-string')original.getRgba=observe(original.getRgba);
  else if(key==='d3-array')original.count=observe(original.count);
  else if(key==='bytes.js')original.parse=observe(original.parse);
  else original=observe(original);
}

function suite(file,source,mark){
  const stack=[],snapshots={},counts={};
  const out={run:0,failures:[],skipped:0,selected:[],snapshotChecks:0};
  let pending=false;
  function record(ok,actual,expected,what) {
    out.run++;
    if(!ok)out.failures.push([out.run,what]);
    if(pending){out.selected.push({ok,value:normal(actual),expected:normal(expected)});pending=false;}
  }
  const tools={};
  for(const property of ['equal','strictEqual','deepEqual','deepStrictEqual','ok','throws','doesNotThrow']){
    tools[property]=(a,b)=>{
      let ok=true;try{nodeAssert[property](a,b)}catch{ok=false}
      record(ok,property==='throws'?null:a,b,property);
    };
  }
  tools.is=(a,b)=>record(Object.is(a,b),a,b,'is');
  tools.true=a=>record(a===true,a,true,'true');
  tools.end=()=>{};
  tools.fail=()=>record(false,null,null,'fail');
  function test(name,fn){
    if(typeof name==='string' && /^(Performance:|handles large input without running out of memory)/i.test(name)){
      out.skipped++;return;
    }
    stack.push(name);
    try{const z=fn(tools); if(z&&typeof z.then==='function')throw Error('async test')}
    catch(e){out.failures.push([out.run,'harness '+e.name+' '+String(e.stack).split('\n').find(s=>s.includes(file))?.trim().slice(0,100)])}
    stack.pop();
  }
  function describe(name,fn){stack.push(name);fn();stack.pop()}
  describe.each=values=>(name,fn)=>{for(const x of values)describe(name.replace('%s',String(x)),()=>fn(x))};
  function expect(a) {
    const toBe=(b)=>tools.is(a,b);
    return {toBe,to:{be:toBe,throwError:()=>tools.throws(a),not:{throwError:()=>tools.doesNotThrow(a)}},
      toMatchSnapshot(){
        const title=stack.join(' ');
        counts[title]=(counts[title]||0)+1;
        const sid=title+' '+counts[title];
        const rendered='\"'+String(a)+'\"';
        const expected=snapshots[sid];
        out.snapshotChecks++;
        record(typeof expected==='string' && expected.trim()===rendered,a,expected,expected===undefined?'missing snapshot':'snapshot');
      }};
  }
  const requireTest = name => {
    if(name==='assert')return tools;
    if(name==='tape')return test;
    if(name==='chalk')return {bold:{black:simple,cyan:simple},red:simple};
    if(name==='color-name')return load('vendor/color-name/index.js');
    if(name==='../conversions')return load("conversions.js");
    if(name==='expect.js')return expect;
    if(['.','..','../','./','../color-string'].includes(name)){
      if(key==='slugify' && requireTest.cache.root===undefined){
        delete cache[target];original=observe(load(target));requireTest.cache.root=true;
      }
      return original;
    }
    throw Error('unsupported test import '+name);
  };
  requireTest.cache={root:true};requireTest.resolve=()=>'root';
  Object.assign(ctx,{test,it:test,describe,expect,require:requireTest,exports:snapshots,
    markValue:(a)=>{pending=true;return a}});
  if(key==='dedent')evaluate(extra[mark?'later':'prior'],'snapshots');
  if(mark){
    if(!source.includes(replacement.line)) throw Error("no test");
    source=source.replace(replacement.line,()=>replacement.newline);
  }
  // Import bindings are supplied to the historical test module, with no shell, fs or child process access.
  let prefix='';
  if(/^import /m.test(source)){
    source=source.replace(/^import [^\n]+$/gm,'');
    if (key==='humanize-string') source=source.replace("import.meta.resolve('./index.js')","'disabled-child-process'");
    ctx.subject=original;ctx.oldAssert={...tools,equal:tools.strictEqual};
    prefix='const '+functionName+'=subject; const assert=oldAssert;\n';
  }
  evaluate('(function(){\n'+prefix+source+'\n})();',file);
  out.queryCalls=matches;
  return out;
}

async function main(){
  await boot();
  const start=process.hrtime.bigint();
  let returned;try{returned={normal:true,value:normal(method(original)(...args))}}
  catch(e){returned={normal:false,error:e.name}}
  returned.ns=Number(process.hrtime.bigint()-start);
  const report={returned,tests:{}};
  for(const [label,source] of Object.entries(tests)){
    await boot();instrument();
    report.tests[label]=suite(testFile,source,label==='later');
  }
  process.stdout.write(JSON.stringify(report));
}
main().catch(e=>{process.stderr.write(e.name+' '+e.message.slice(0,90)+' '+String(e.stack).split('\n').filter(x=>x.includes('at ')).slice(0,3).join(' '));process.exitCode=1;});

// One permission-restricted Node process per pinned revision. Only selected library modules load.
'use strict';
const vm = require('node:vm');
const {stripTypeScriptTypes} = require('node:module');
const path = require('node:path').posix;
const data=JSON.parse(require('node:fs').readFileSync(0,'utf8'));
const {files,entry,method,calls}=data;
const ctx=vm.createContext({}, {codeGeneration:{strings:false,wasm:false}});
const load=f=>{
  if(!Object.hasOwn(files,f)) throw Error('outside archive');
  const s=files[f];
  return f.endsWith('.ts') ? stripTypeScriptTypes(s) : s;
};
const modules = new Map();
function unit(f){
  if(!modules.has(f)){
    modules.set(f,new vm.SourceTextModule(load(f),{context:ctx,identifier:f}));
  }
  return modules.get(f);
}
async function boot(){
  let api;
  if(/^export\s/m.test(load(entry))){
    const m=unit(entry);
    await m.link((ref,owner)=>{
      if(!ref.startsWith('.')) throw Error('external module');
      let f=path.normalize(path.join(path.dirname(owner.identifier),ref));
      return unit(f.endsWith('.js')?f:f+'.js');
    });
    await m.evaluate({timeout:1200});api=m.namespace;
    if(!method)api=api.default;
  }else{
    const m={exports:{}};
    function local(ref){
      if(ref!=='./irregular.json') throw Error('external module');
      return JSON.parse(load('irregular.json'));
    }
    const build=vm.runInContext('(function(module,exports,require){\n'+load(entry)+'\n})',ctx,{timeout:1200});
    build(m,m.exports,local);api=m.exports;
  }
  const fun=method ? api[method].bind(api) : api;
  if(typeof fun!=='function') throw Error('export mismatch');
  return fun;
}

// Fixed alternative input policies. Never generate or evaluate code from a model string.
function alternative(name,a){
  const x=a[0],s=typeof x==='string',n=typeof x==='number';
  switch(name){
    case 'identity':break;
    case 'single':a=a.slice(0,1);break;
    case 'defaultOptions':if(a.length>1 && Object.getPrototypeOf(Object(a.at(-1)))===Object.prototype)a.pop();break;
    case 'trim':if(s)a[0]=x.trim();break;
    case 'lower':if(s)a[0]=x.toLowerCase();break;
    case 'words':if(s)a[0]=x.replace(/[-_.\s]+/g,' ').trim();break;
    case 'ascii':if(s)a[0]=x.replace(/[^\x20-\x7e]/g,'');break;
    case 'asNumber':if(s && Number.isFinite(Number(x)))a[0]=Number(x);break;
    case 'asString':if(n || typeof x==='boolean')a[0]=String(x);break;
    case 'unsigned':if(n)a[0]=Math.abs(x);break;
    case 'integer':if(n)a[0]=Math.trunc(x);break;
    case 'noPrecision':if(a.length>1 && typeof a[1]==='number')a[1]=0;break;
    case 'reverse':if(a.length>1 && typeof a[0]===typeof a[1])[a[0],a[1]]=[a[1],a[0]];break;
    default:throw Error('unknown rule');
  }
  return a;
}
function response(fun,name,raw){
  try{
    const args=alternative(name,structuredClone(raw));
    // Pass arguments in the library's own realm.
    ctx.__clarify=fun;
    const y=vm.runInContext('__clarify(...'+JSON.stringify(args)+')',ctx,{timeout:150});
    const text=JSON.stringify(y,(_,v)=>{
      if(v===undefined || typeof v==='function' || (typeof v==='number' && !Number.isFinite(v)))throw Error();
      return v;
    });
    if(text.length>2000)throw Error();
    return {ok:true,value:JSON.parse(text)};
  } catch(e) {
    return {ok:false};
  }
}

(async()=>{
  const fun=await boot();
  const start=process.hrtime.bigint();
  const rows={};
  for(const name of data.operators){
    rows[name]=calls.map(args=>response(fun,name,args));
  }
  const recheck=calls.map(args=>response(fun,'identity',args));
  if(JSON.stringify(recheck)!==JSON.stringify(rows.identity))throw Error('unstable identity');
  process.stdout.write(JSON.stringify({rows,ns:Number(process.hrtime.bigint()-start)}));
})();

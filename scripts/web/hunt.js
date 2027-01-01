"use strict";
const hunt=(()=>{
 let filters={},facts={},loaded="",name="",offset=0,rows=[],include=false,loading=false;
 const size=25;
 const date=c=>new Date(c.observed).toISOString().slice(0,10);
 const labels={q:"Search events",ioc:"Exact indicator",start:"From · UTC",end:"Through · UTC",priority:"Priority",level:"Min. Wazuh level",rule:"Rule",technique:"ATT&CK",state:"State",source:"Source"};
 const field=(key,body)=>'<label>'+labels[key]+body+'</label>';
 const input=(key,type="text",hint="")=>field(key,'<input data-field="'+key+'" type="'+type+'" maxlength="200" placeholder="'+hint+'" value="'+esc(filters[key])+'">');
 const select=(key,items)=>field(key,'<select data-field="'+key+'"><option value="">Any</option>'+items.map(v=>'<option '+(v===filters[key]?'selected ':'')+'value="'+esc(v)+'">'+esc(v)+'</option>').join("")+'</select>');
 const norm=s=>String(s).trim().toLowerCase().replace(/\.$/,"");
 function indicators(c){
  const extra=facts[c.id]||{};
  return [...new Set([...c.hits.map(h=>h[1]),...["source","destination","dns","host","sha256"].map(k=>extra[k]).filter(Boolean)])];
 }
 function match(c){
  const f=filters,day=date(c);
  if((f.start&&day<f.start)||(f.end&&day>f.end))return false;
  if(f.source&&f.source!==(c.rule?"Wazuh":"TCP"))return false;
  if(f.level&&(!c.rule||c.level<Number(f.level)))return false;
  if(f.rule&&String(c.rule)!==f.rule)return false;
  if(f.technique&&f.technique!==c.technique)return false;
  if(f.priority&&f.priority!==c.priority||f.state&&f.state!==c.state)return false;
  if(f.ioc?.trim()&&!indicators(c).some(v=>norm(v)===norm(f.ioc)))return false;
  const text=["#"+c.id,c.endpoint,c.event,c.title,c.rule,c.state,c.outcome,c.priority,c.technique,c.origin?"DE-01":"",
    ...(data.catalog[c.technique]||[]),...c.hits.flat(),...Object.values(facts[c.id]||{})].join(" ").toLowerCase();
  return (f.q||"").toLowerCase().trim().split(/\s+/).every(t=>text.includes(t));
 }
 function update(){
  const target=$("#huntResults");if(!target)return;
  const invalid=filters.start&&filters.end&&filters.start>filters.end;
  rows=invalid?[]:data.cases.filter(match).sort((a,b)=>Date.parse(b.observed)-Date.parse(a.observed)||b.id-a.id);
  const counts=new Map();
  for(const c of rows)counts.set(date(c),(counts.get(date(c))||0)+1);
  const peak=Array.from(counts.values()).reduce((max,v)=>Math.max(max,v),1);
  const bars=[...counts].reverse().map(([day,n])=>'<button data-day="'+day+'" title="Filter to '+day+'"><b>'+n+'</b><i style="height:'+Math.max(3,65*n/peak)+'px"></i>'+day.slice(5)+'</button>').join("");
  if(offset>=rows.length)offset=0;
  const n=rows.length;
  target.innerHTML='<div class="line"><h2>'+n+' matching '+(n===1?'event':'events')+'</h2><div class="wrap"><button data-export="csv">Export CSV</button><button data-export="json">Export JSON</button></div></div>'+
   '<p class="muted">Observed time · UTC · select an active date to narrow the search</p>'+
   (n?'<div class="hbars">'+bars+'</div>':'<p class="empty">'+(invalid?'Start must be on or before the end date.':'No matches. Try fewer filters or load recent fields.')+'</p>')+
   '<label class="muted"><input id="includeIOC" type="checkbox" '+(include?"checked":"")+'> Include matched indicators and loaded event fields in exports</label>'+
   (n?table(rows.slice(offset,offset+size)):'')+
   (n>size?'<div class="line"><button data-step="-1" '+(!offset?'disabled':'')+'>Previous</button><span>'+(offset+1)+'–'+Math.min(n,offset+size)+' of '+n+'</span><button data-step="1" '+(offset+size>=n?'disabled':'')+'>Next</button></div>':'');
  $("#includeIOC").onchange=e=>include=e.target.checked;
  target.querySelectorAll("[data-export]").forEach(b=>b.disabled=!n);
 }
 function saveFile(format){
  if(!rows.length)return;
  const output=rows.map(c=>{
   const record={case_id:c.id,observed_utc:new Date(c.observed).toISOString(),source:c.rule?"Wazuh":"TCP",
     alert_id:c.rule?c.event:"",rule:c.rule||"",level:c.rule?c.level:"",title:c.title,priority:c.priority,
     risk:c.risk.score,state:c.state,outcome:c.outcome||"",technique:c.technique||"",linked_case:c.origin||""};
   if(include){record.indicators=indicators(c);record.fields=facts[c.id]||{}}
   return record;
  });
  const quote=value=>{
    let s=typeof value==="object"?JSON.stringify(value):String(value);
    if(/^\s*[=+@-]/.test(s))s="'"+s;
    return '"'+s.replaceAll('"','""')+'"';
  };
  const csv=format==="csv";
  const contents=csv?[Object.keys(output[0]),...output.map(Object.values)].map(r=>r.map(quote).join(",")).join("\r\n"):JSON.stringify(output,null,2);
  const a=document.createElement("a");
  a.href=URL.createObjectURL(new Blob([contents],{type:csv?"text/csv;charset=utf-8":"application/json"}));
  a.download="mini-soc-"+(data.demo?"demo-":"")+"hunt-"+new Date().toISOString().slice(0,10)+"."+format;
  a.click();setTimeout(()=>URL.revokeObjectURL(a.href),5000);
 }
 function render(){
  const saved=data.hunts||[];
  view.innerHTML='<article class="block"><div class="line"><h2>Search case events</h2><div class="wrap">'+
   '<button id="recent" '+(data.demo||loading?"disabled":"")+'>'+(loading?"Loading…":"Load recent fields")+'</button>'+
   '<button id="resetHunt">Clear filters</button></div></div>'+
   '<p class="muted">Retained Wazuh cases and local TCP matches. '+(data.demo?'Demo data only.':loaded?esc(loaded):'Load selected fields from the last 5,000 manager alerts for this tab.')+'</p>'+
   '<div class="hfields">'+input("q","text","Case, event, image or tactic")+input("ioc","text","IP, hostname or SHA-256")+
   input("start","date")+input("end","date")+select("priority",priority)+select("level",Array.from({length:15},(_,i)=>String(i+1)))+
   select("rule",[...new Set(data.cases.filter(c=>c.rule).map(c=>String(c.rule)))].sort())+
   select("technique",Object.keys(data.catalog))+select("state",["open","investigating","contained","recovered","closed"])+select("source",["Wazuh","TCP"])+'</div>'+
   '<div class="wrap htools"><select aria-label="Saved hunts" id="saved"><option value="">Saved hunts ('+saved.length+')</option>'+
   saved.map((s,i)=>'<option value="'+i+'">'+esc(s.name)+'</option>').join("")+'</select>'+
   '<input aria-label="Hunt name" id="huntName" maxlength="48" value="'+esc(name)+'" placeholder="Name this search">'+
   '<button class="primary" id="storeHunt">Save search</button><button id="removeHunt">Delete saved</button></div><p id="huntMsg" role="status"></p></article><article id="huntResults"></article>';
  view.querySelectorAll("[data-field]").forEach(el=>el.oninput=()=>{filters[el.dataset.field]=el.value;offset=0;update()});
  $("#huntName").oninput=e=>name=e.target.value;
  $("#saved").onchange=e=>{
    if(e.target.value==="")return;
    const s=saved[Number(e.target.value)];filters={...s.filters};name=s.name;offset=0;include=false;render();
  };
  $("#resetHunt").onclick=()=>{filters={};offset=0;name="";include=false;render()};
  $("#recent").onclick=async()=>{
    if(loading)return;
    loading=true;render();
    try{
      facts=await api("/context",{});
      loaded=Object.keys(facts).length+" cases enriched at "+new Date().toISOString().slice(11,19)+" UTC. Reload to clear.";
    }catch(e){error(e)}
    finally{loading=false;if(page===7)render()}
  };
  async function change(action){
    name=name.trim();
    const exists=saved.some(s=>s.name.toLowerCase()===name.toLowerCase());
    if(!name||(action==="delete"&&!exists)){ $("#huntMsg").textContent="Enter a name or choose an existing search.";return }
    if(exists&&!confirm((action==="delete"?"Delete":"Replace")+' saved search “'+name+'”?'))return;
    try{
      data.hunts=await api("/hunt",{action,name,filters});
      if(action==="delete")name="";
      if(page===7){render();$("#huntMsg").textContent=action==="delete"?"Saved search removed.":"Search saved locally."}
    }catch(e){error(e)}
  }
  $("#storeHunt").onclick=()=>change("save");
  $("#removeHunt").onclick=()=>change("delete");
  $("#huntResults").onclick=e=>{
   const b=e.target.closest("button");if(!b)return;
   if(b.dataset.day){filters.start=filters.end=b.dataset.day;offset=0;render()}
   if(b.dataset.step){offset+=Number(b.dataset.step)*size;update()}
   if(b.dataset.export)saveFile(b.dataset.export);
  };
  update();
 }
 function context(c){
  if(!facts[c.id])return;
  $("#detail h3").insertAdjacentHTML("beforebegin",'<h4>Recent event fields</h4>'+Object.entries(facts[c.id]).map(([k,v])=>pair(esc(k),esc(v))).join(""));
 }
 return {render,context};
})();

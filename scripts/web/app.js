"use strict";
const $=s=>document.querySelector(s), view=$("#view"), dialog=$("dialog");
const esc=s=>String(s??"").replace(/[&<>"']/g,c=>"&#"+c.charCodeAt(0)+";");
const paths=[
"M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z",
"M12 2l9 4v6q0 6-9 10-9-4-9-10V6zM12 7v5m0 4v.2",
"M12 2a10 10 0 1 0 .1 0M2 12h20M12 2q-8 10 0 20 8-10 0-20",
"M12 2l10 6-10 6L2 8zM2 13l10 6 10-6M2 17l10 6 10-6",
"M3 3v18h18M8 16v-5M13 16V5M18 16V8",
"M5 2h10l5 5v15H5zM14 2v6h6M9 12h7M9 16h7",
"M20 10a8 8 0 1 0 0 5M20 4v6h-6",
"M12 2a10 10 0 1 0 .1 0M12 6v6l4 2",
"M12 3v12m-5-5 5 5 5-5M4 15v6h16v-6"];
const icon=i=>'<svg class="ico" aria-hidden="true" viewBox="0 0 24 24"><path d="'+paths[i]+'"/></svg>';
paths[9]="M2 12h4l3-8 5 16 3-8h5";
paths[10]="M17 10a7 7 0 1 1-14 0 7 7 0 0 1 14 0M15 15l6 6";
paths[11]="M3 3h6v6H3zM15 15h6v6h-6zM15 3h6v6h-6zM9 6h6M6 9v9h9";
paths[12]="M2 17h4l3-12 4 15 3-10 3 7h3M3 10h1M20 10h1";
paths[13]="M2 4h20v13H2zM8 21h8M12 17v4";
paths[15]="M3 6h18v15H3zM8 6V3h8v3M3 12h18M10 11v3h4v-3";
paths[16]="M12 2l9 4v6q0 6-9 10-9-4-9-10V6zM8 12l3 3 5-6";
paths[17]="M5 4h14v17H5zM9 2h6v4H9zM8 13l3 3 5-6";
const pages=["Command center","Incidents","Intelligence","ATT&CK","Analytics","Reports","Risk queue","Threat hunting","SOAR","Anomalies","Endpoints","Account","Case desk","Posture","Compliance"];
const priority=["critical","high","medium","low"],colors=["#ff818c","#ffb36c","#82baff","#60ebcd"];
const title=s=>esc(s).replace(/^./,x=>x.toUpperCase());
const pill=p=>'<span class="pill '+esc(p)+'">'+title(p)+'</span>';
const fmt=s=>new Date(s).toISOString().slice(0,19).replace("T"," ");
const text=(s,attr)=>'<button class="text" '+attr+'>'+s+'</button>';
const pair=(s,v)=>'<div class="pair"><span>'+s+'</span><b>'+v+'</b></div>';
const opts=items=>items.map(i=>'<option value="'+esc(i)+'">'+title(i)+'</option>').join("");
let page=0,days=28,weekly=false,query="",state="",severity="",data,busy=false;
const key=sessionStorage.getItem("session")||"";
async function api(path,body,pdf=false,credential=key){
 const config={headers:{Authorization:"Bearer "+credential}};
 if(body){config.method="POST";config.headers["Content-Type"]="application/json";config.body=JSON.stringify(body)}
 const res=await fetch(path,config);
 if(res.status===401&&key){account.clear();throw Error("Session ended")}
 if(!res.ok)throw Error(await res.json());
 return pdf?res.blob():res.json();
}
function error(e){$("#error").hidden=false;$("#error").textContent=e.message}
async function load(force=false){
 if(busy){if(!force)return;while(busy)await new Promise(resolve=>setTimeout(resolve,50))}
 busy=true;
 try{
  data=await api("/api");
  center.observe(data.cases);
  account.show();
  $("#error").hidden=true;
  $("#mode").textContent=data.demo?"Synthetic demo":"Security operations";
  const ok=data.status.startsWith("Watcher running");
  $("#live").textContent=data.demo?"Demo mode":ok?"Watcher running":"Check watcher";
  $("#live").className=ok?"ok":"";
  $("#footer").textContent="Updated "+fmt(data.stamp)+" UTC   ·   Refreshes every 30 seconds   ·   "+(data.demo?"Synthetic workspace":data.status);
  if(force||(page!==11&&!(page===13&&posture.dirty())&&!(page===10&&editing)&&!dialog.open&&!view.querySelector("input:focus,select:focus")))render();
 }catch(e){$("#live").textContent="Disconnected";$("#live").className="";error(e)}
 finally{busy=false}
}
function table(rows){
 return '<div class="table"><table><thead><tr><th>Case</th><th>Endpoint</th><th>Detection</th><th>Risk</th><th>Priority</th><th>Status</th><th>Observed · UTC</th></tr></thead><tbody>'+
 rows.map(c=>'<tr><td><button data-case="'+c.id+'">#'+c.id+'</button></td><td>'+esc(c.endpoint)+'</td><td><button data-case="'+c.id+'">'+esc(c.title)+'</button>'+(c.origin?" · DE-01":"")+'</td><td>'+score(c.risk)+'</td><td>'+pill(c.priority)+'</td><td>'+title(c.state)+'</td><td class="muted">'+fmt(c.observed)+'</td></tr>').join("")+
 '</tbody></table></div>'+(rows.length?"":'<p class="empty">No cases in this selection.</p>');
}
function score(r){
 return '<span class="pill '+r.band+'">'+r.score+' · '+title(r.band)+'</span>';
}
function queue(compact=false){
 const {groups,active,feedback,baselineDays}=data.ranking;
 const counts=active-groups.length;
 const tickets=new Map(data.cases.map(c=>[c.id,c]));
 const head='<div class="line"><h2>'+(compact?"Risk queue":"Active investigations")+'</h2>'+text(compact?"View queue →":"View original cases →",'data-page="'+(compact?6:1)+'"')+'</div>';
 const lead='<p>'+active+' active '+(active===1?'case':'cases')+' · '+groups.length+' '+(groups.length===1?'investigation':'investigations')+' · '+counts+' fewer '+(counts===1?'row':'rows')+' after grouping</p>';
 const items=groups.slice(0,compact?4:groups.length).map(g=>{
  const rows=g.ids.map(id=>tickets.get(id));
  const first=rows[0],last=rows[rows.length-1];
  const stamp=fmt(first.observed)+(rows.length>1?' → '+fmt(last.observed):'')+' UTC';
  const body='<div class="riskline"><div>'+score(g)+'<b>'+esc(g.title)+'</b></div><small>'+esc(first.endpoint)+' · '+title(g.state)+' · '+rows.length+(rows.length===1?' case':' cases')+'</small></div>';
  if(rows.length===1)return '<button class="single" data-case="'+first.id+'">'+body+'<small>#'+first.id+' · '+stamp+'</small></button>';
  return '<details class="bundle" data-bundle="'+first.id+'"><summary>'+body+'<small>Loopback · 8443 · '+stamp+' · Expand timeline</small></summary><p>Low-priority dashboard connections within ten minutes. Group score uses the highest member score. Each case retains its own status.</p>'+table(rows)+'</details>';
 }).join("");
 let html='<article class="block">'+head+lead+(items||'<p class="empty">No active investigations</p>')+'</article>';
 if(!compact){
  const entries=Object.entries(feedback).sort((a,b)=>b[1]-a[1]);
  html+='<div class="split"><article><h2>Activity baseline</h2><p>'+baselineDays+' of 7 previous UTC dates with records on the least-covered endpoint. Scoring waits for all seven.</p><p>Five or more events at three times the previous daily average add ten points. See individual cases for the comparison.</p></article><article><h2>False-positive feedback</h2><p>Closed cases by source · all dates. Review noisy rules before tuning.</p>'+entries.map(([id,n])=>pair(id==="0"?"TCP snapshot":"Rule "+esc(id),n)).join("")+'</article></div>';
  html+='<article><h2>Scoring guide</h2><p>Low 0–24 · Medium 25–49 · High 50–74 · Critical 75–100</p><p>Open a case to review the contributing factors. Scores prioritize investigation. They do not establish compromise or automatically change a case outcome.</p></article>';
 }
 return html;
}
function trend(w){
 const series=weekly?w.weekly:w.daily,max=Math.max(4,Math.ceil(Math.max(...series.map(x=>x[1]))/4)*4);
 const x=i=>36+i*524/Math.max(1,series.length-1), y=n=>192-164*n/max;
 const line=series.map((v,i)=>(i?"L":"M")+x(i)+" "+y(v[1])).join(" ");
 let svg='<svg class="chart" role="img" aria-label="Cases opened, peak '+Math.max(...series.map(x=>x[1]))+'" viewBox="0 0 590 226"><defs><linearGradient id="fill" x2="0" y2="1"><stop stop-color="#60ebcd" stop-opacity=".35"/><stop offset="1" stop-color="#60ebcd" stop-opacity=".015"/></linearGradient></defs>';
 for(let i=0;i<=4;i++)svg+='<path stroke="#24394e" d="M36 '+y(i*max/4)+'h524"/><text y="'+(y(i*max/4)+4)+'" x="4">'+i*max/4+'</text>';
 svg+='<path fill="url(#fill)" d="'+line+' L'+x(series.length-1)+' 192H36Z"/><path stroke="#60ebcd" stroke-width="2.6" fill="none" stroke-linejoin="round" d="'+line+'"/>';
 series.forEach(([d,n],i)=>{
  svg+='<circle fill="#60ebcd" class="point" cx="'+x(i)+'" cy="'+y(n)+'" r="'+(series.length>31?2:4)+'"><title>'+d+' · '+n+' cases</title></circle>';
  if(i%Math.ceil(series.length/5)===0)svg+='<text text-anchor="middle" x="'+x(i)+'" y="219">'+d+'</text>';
 });
 return '<article><div class="line"><h2>Case volume</h2><div class="segment"><button data-bin="d" class="'+(!weekly?"on":"")+'">Daily</button><button data-bin="w" class="'+(weekly?"on":"")+'">7-day groups</button></div></div><p class="muted">Cases opened · UTC</p>'+svg+'</svg></article>';
}
function donut(w){
 let offset=0,total=w.metrics[0][1]*1;
 const stops=priority.map((p,i)=>{const left=offset;offset+=(w.priority[p]||0)*100/(total||1);return colors[i]+" "+left+"% "+offset+"%"});
 return '<article><h2>Priority distribution</h2><div class="ring" style="background:'+(total?'conic-gradient('+stops.join(",")+')':'#20374d')+'"><div><b>'+total+'</b><small>Cases</small></div></div><div class="keys">'+priority.map((p,i)=>'<div class="legend"><span><i class="dot" style="background:'+colors[i]+'"></i>'+title(p)+'</span><b>'+(w.priority[p]||0)+'</b></div>').join("")+'</div></article>';
}
function charts(){
 const w=data.windows[days];
 return '<div class="bar"><p>'+w.start+' &nbsp;–&nbsp; '+w.end+' · UTC</p><div class="segment">'+[7,28,84].map(n=>'<button data-days="'+n+'" class="'+(days===n?"on":"")+'">'+n+' days</button>').join("")+'</div></div>'+
 '<div class="cards">'+w.metrics.slice(0,4).map(([k,v,n],i)=>'<article class="metric"><div class="line">'+k+icon([1,3,7,7][i])+'</div><strong>'+v+'</strong>'+n+'</article>').join("")+'</div><div class="grid">'+trend(w)+donut(w)+'</div>';
}
function filter(){
 const rows=data.cases.filter(c=>(!state||state===c.state)&&(!severity||severity===c.priority)&&
 [c.endpoint,c.title,c.technique,c.origin?"DE-01":"",c.rule,"#"+c.id,c.outcome].join(" ").toLowerCase().includes(query.toLowerCase().trim()));
 $("#results").innerHTML=table(rows);
}
function render(){
 const expanded=Array.from(view.querySelectorAll("details[open]"),el=>el.dataset.bundle);
 $("nav").innerHTML=[0,12,10,13,14,6,9,1,8,7,2,3,4,5].map(i=>'<button data-page="'+i+'" class="'+(page===i?"on":"")+'">'+icon(i>=6?i+3:i)+esc(pages[i])+'</button>').join("");
 $("main").classList.toggle("command",page===0);
 if(page===14)compliance.render();
 if(page===13)posture.render();
 if(page===12)desk.render();
 if(page===11)account.render();
 if(page===10)renderFleet();
 if(page===9)anomaly.render();
 if(page===8)soar.render();
 if(page===7)hunt.render();
 $("h1").textContent=pages[page];
 const cases=data.cases,w=data.windows[days];
 if(page===0)center.render();
 if(page===6)view.innerHTML=queue();
 view.querySelectorAll("details").forEach(el=>{el.open=expanded.includes(el.dataset.bundle)});
 if(page===1){
  view.innerHTML='<article><div class="wrap"><input aria-label="Search cases" id="q" placeholder="Search endpoint, case or rule" value="'+esc(query)+'"><select aria-label="Status" id="s"><option value="">All statuses</option>'+opts(["open","investigating","contained","recovered","closed"])+'</select><select id="p" aria-label="Priority"><option value="">All priorities</option>'+opts(priority)+'</select>'+text("Reset","data-reset")+'</div><div id="results"></div></article>';
  $("#s").value=state;$("#p").value=severity;
  $("#q").oninput=e=>{query=e.target.value;filter()};
  $("#s").onchange=e=>{state=e.target.value;filter()};
  $("#p").onchange=e=>{severity=e.target.value;filter()};filter();
 }
 if(page===2)view.innerHTML='<article class="block"><h2>Local intelligence</h2>'+data.status.split(" | ").slice(3).filter(s=>!s.startsWith("Report")&&!s.startsWith("Dashboard")&&!s.includes("agents active")&&!s.startsWith("Inventory")&&!s.startsWith("Compliance")&&!s.startsWith("Posture")&&!s.startsWith("ML ")).map(s=>'<p>'+esc(s)+'</p>').join("")+'<p>Indicator matches require review. No automatic blocking.</p></article><article><h2>Matched cases</h2>'+table(cases.filter(c=>c.hits.length))+'</article>';
 if(page===3)view.innerHTML='<div class="split">'+Object.entries(data.mapping).map(([rule,id])=>{
  const [name,tactics,scope]=data.catalog[id];
  return '<article><span class="cap">'+esc(scope)+'</span><h2>'+esc(name)+'</h2><p>'+esc(tactics)+'</p><div class="line"><a rel="noreferrer" target="_blank" href="https://attack.mitre.org/techniques/'+id.replace(".","/")+'/">'+id+' ↗</a>'+text(cases.filter(c=>c.technique===id).length+' cases · '+rule,'data-search="'+id+'"')+'</div></article>';
 }).join("")+'</div><article><h2>DE-01 · Account added to Administrators</h2><p>Same agent and account within ten minutes. Labels describe behavior and include lab exercises.</p>'+table(cases.filter(c=>c.origin))+'</article>';
 if(page===4)view.innerHTML=charts()+'<div class="split"><article><h2>Outcomes</h2>'+["active","expected","false-positive","confirmed"].map(k=>pair(title(k),w.outcomes[k]||0)).join("")+'</article><article><h2>Timing definitions</h2>'+pair("Mean closure time",w.metrics[4][1])+'<p>MTTD measures Windows event to Wazuh alert. MTTR measures case opening to first manual action. Missing and reversed times are excluded.</p><p>Windows include today and lab exercises. Outcomes reflect current state.</p></article></div>';
 if(page===5)view.innerHTML='<article><div class="line"><h2>Operations reports</h2><button class="primary" data-generate>'+icon(8)+'Generate PDF</button></div><p>28-day snapshots · UTC. Generating replaces today’s local PDF.</p>'+data.reports.map(name=>pair(esc(name),text("Download ↓",'data-pdf="'+name+'"'))).join("")+'</article>';
}
function detail(id){
 const c=data.cases.find(c=>c.id===Number(id));if(!c)return;
 $("#caseNo").textContent="Case #"+id;
 $("#detail").innerHTML='<h2>'+esc(c.title)+'</h2>'+pill(c.priority)+' · '+title(c.state)+' '+esc(c.outcome)+pair("Endpoint",esc(c.endpoint))+pair("Source",c.rule?"Wazuh "+c.rule:"TCP snapshot")+pair("Observed UTC",fmt(c.observed))+pair("Event",esc(c.event))+(c.technique?pair("ATT&CK",esc(c.technique)):"")+(c.origin?text("Open creation case #"+c.origin,'data-case="'+c.origin+'"'):"")+c.hits.map(([s,i])=>pair(esc(s),esc(i))).join("")+'<h3>Timeline</h3><ol>'+c.history.map(([t,s,n,actor])=>'<li><b>'+title(s)+(actor?' · '+esc(actor):'')+'</b> · <small>'+fmt(t)+' UTC</small><p>'+esc(n)+'</p></li>').join("")+'</ol>'+
 (c.next.length&&data.user.role!=="viewer"?'<form><label>Next status<select id="next">'+opts(c.next)+'</select></label><label id="result">Outcome<select id="outcome"><option value="">Choose outcome</option>'+opts(["expected","false-positive","confirmed"])+'</select></label><label>Investigation note<textarea required maxlength="500" rows="3" placeholder="Summarize evidence without personal data"></textarea></label><p class="error" role="alert"></p><button class="primary">Save update</button></form>':"");
 desk.detail(c);
 const risk=c.risk;
 hunt.context(c);
 anomaly.detail(c);
 const factors=risk.factors.map(([label,n])=>pair(esc(label),"+"+n)).join("");
 const note=c.rule?'<p>'+risk.recent+' events in the trailing ten minutes · '+risk.volume+' that UTC day</p><p>Prior seven-day mean: '+(risk.baseline===null?'Insufficient history':risk.baseline+' per day')+'</p>':'';
 $("#detail h3").insertAdjacentHTML("beforebegin",'<div class="explain"><div class="line"><b>Risk factors</b>'+score(risk)+'</div>'+factors+note+'<small>Maximum score 100 · original priority preserved</small></div>');
 if(!dialog.open)dialog.showModal();
 dialog.scrollTop=0;
 if(!c.next.length||data.user.role==="viewer")return;
 $("dialog form").insertAdjacentHTML("afterbegin","<p>Updates record your decisions in this queue only. They do not change the endpoint.</p>");
 const change=()=>{$("#result").hidden=$("#next").value!=="closed";$("#outcome").required=!$("#result").hidden};
 $("#next").onchange=change;change();
 $("dialog form").onsubmit=async e=>{
  e.preventDefault();const btn=$("dialog form button");btn.disabled=true;
  try{await api("/transition",{id:c.id,revision:c.revision,state:$("#next").value,note:$("dialog form textarea").value,outcome:$("#result").hidden?null:$("#outcome").value});dialog.close();await load(true)}
  catch(err){$(".error").textContent=err.message;btn.disabled=false}
 };
}
async function download(name){
 const blob=await api("/"+name,null,true),a=document.createElement("a");
 a.href=URL.createObjectURL(blob);a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(a.href),5000);
}
document.addEventListener("click",async e=>{
 const b=e.target.closest("button");if(!b)return;
 const d=b.dataset;
 if(b.id==="refresh")return load(true);
 if(b.id==="dismiss")return dialog.close();
 if(d.case)return detail(d.case);
 if(d.scopeJump)desk.select(d.scopeJump);
 if(d.reviewJump)soar.review();
 if(d.page!==undefined){if(page===10)editing=false;page=Number(d.page);query=state=severity="";window.scrollTo(0,0)}
 else if("reset" in d||d.search){page=1;query=d.search||"";state=severity=""}
 else if(d.days)days=Number(d.days);
 else if(d.bin)weekly=d.bin==="w";
 else if("generate" in d||d.pdf){
  b.disabled=true;
  try{const name=d.pdf||await api("/report",{});await download(name);await load(true)}
  catch(err){error(err)}finally{b.disabled=false}
  return;
 }else return;
 render();
});
$("#refresh").innerHTML=icon(6)+"Refresh";


let selectedHost="",hostQuery="",hostStatus="",editing=false;
function renderFleet(){
 const {rows,checked,fresh}=data.fleet;
 const byHost=new Map(rows.map(r=>[r.endpoint,[]]));
 for(const c of data.cases)byHost.get(c.endpoint)?.push(c);
 const devices=rows.map(r=>{
  const cases=byHost.get(r.endpoint),active=cases.filter(c=>c.state!=="closed");
  const urgent=active.filter(c=>["high","critical"].includes(c.priority)).length;
  const last=cases.reduce((t,c)=>Math.max(t,Date.parse(c.observed)),0);
  return {...r,cases,active,urgent,last};
 });
 const online=devices.filter(r=>r.status==="Active").length;
 const attention=devices.filter(r=>r.urgent||r.status!=="Active").length;
 const metric=(name,value,hint,i)=>'<article class="metric"><div class="line">'+name+icon(i)+'</div><strong>'+value+'</strong>'+hint+'</article>';
 const current=devices.find(r=>r.endpoint===selectedHost);
 view.innerHTML='<div class="cards">'+metric("Known devices",rows.length,"Including history",13)+
  metric("Connected",fresh?online:"—","Active in Wazuh",6)+metric("Review",attention,"Status or urgent cases",1)+
  metric("Active cases",devices.reduce((n,r)=>n+r.active.length,0),"Across all devices",3)+'</div>'+
  '<article class="block"><div class="line"><h2>Device inventory</h2><small>'+(fresh?'Checked '+fmt(checked)+' UTC':'Inventory unavailable · status unknown')+'</small></div>'+
  '<div class="wrap"><input id="findhost" aria-label="Find endpoint or group" placeholder="Find endpoint or group" value="'+esc(hostQuery)+'"><select id="hoststatus" aria-label="Connection status"><option value="">All statuses</option>'+opts([...new Set(rows.map(r=>r.status))])+'</select>'+text("Reset","id=clearhost")+'</div><div id="hostrows"></div></article><div id="device"></div>';
 function list(){
  const matches=devices.filter(r=>(!hostStatus||r.status===hostStatus)&&
    [r.endpoint,r.team,r.importance].join(" ").toLowerCase().includes(hostQuery.trim().toLowerCase()));
  $("#hostrows").innerHTML=matches.length?'<div class="table"><table><thead><tr><th>Endpoint</th><th>Connection</th><th>Group</th><th>Importance</th><th>Active</th><th>Urgent</th><th>Last case · UTC</th></tr></thead><tbody>'+
   matches.map(r=>'<tr><td>'+text(esc(r.endpoint),'data-host="'+esc(r.endpoint)+'"')+'</td><td><span class="pill '+(r.status==="Active"?"low":"high")+'">'+esc(r.status)+'</span></td><td>'+esc(r.team||"Ungrouped")+'</td><td>'+esc(r.importance)+'</td><td>'+r.active.length+'</td><td>'+r.urgent+'</td><td>'+(r.last?fmt(r.last):"No cases")+'</td></tr>').join("")+'</tbody></table></div><p>Select an endpoint to review its cases and edit local settings.</p>':'<p class="empty">No matching endpoints.</p>';
  view.querySelectorAll("[data-host]").forEach(b=>b.onclick=()=>{
   selectedHost=b.dataset.host;editing=false;renderFleet();$("#device").scrollIntoView({block:"nearest"});
  });
 }
 $("#findhost").oninput=e=>{hostQuery=e.target.value;list()};
 $("#hoststatus").value=hostStatus;
 $("#hoststatus").onchange=e=>{hostStatus=e.target.value;list()};
 $("#clearhost").onclick=()=>{hostQuery=hostStatus=selectedHost="";editing=false;renderFleet()};
 list();
 if(!current)return;
 $("#device").innerHTML='<article><div class="line"><h2>'+esc(current.endpoint)+'</h2>'+text("Close","id=closehost")+'</div>'+
  '<p>Local labels only. Changes do not affect Wazuh, case priority or automation.</p>'+
  '<div class="wrap"><label>Group <input maxlength="40" id="team" value="'+esc(current.team)+'" placeholder="Lab"></label><label>Importance <select id="importance">'+opts(["Standard","Important","Critical"])+'</select></label><button class="primary" id="savehost">Save settings</button><span role="status" id="saved"></span></div>'+
  '<h3>Case history · '+current.cases.length+'</h3>'+table(current.cases)+'</article>';
 $("#importance").value=current.importance;
 if(data.user.role!=="admin"){$("#team").disabled=$("#importance").disabled=true;$("#savehost").hidden=true}
 $("#team").oninput=$("#importance").onchange=()=>{editing=true;$("#saved").textContent="Unsaved"};
 $("#closehost").onclick=()=>{selectedHost="";editing=false;renderFleet()};
 $("#savehost").onclick=async()=>{
  try{
   await api("/endpoint",{endpoint:selectedHost,team:$("#team").value,importance:$("#importance").value});
   editing=false;await load(true);if($("#saved"))$("#saved").textContent="Saved";
  }catch(e){error(e)}
 };
}
account.start();if(key)setInterval(()=>load(),30000);

"use strict";
const center=(()=>{
 let focus="Risk",selectedDate="",baseline=null;
 function observe(cases){
  if(baseline===null)baseline=cases[0]?.id||0;
 }
 const count=(v)=>v==null?"—":v;
 const link=(label,n)=>text(label+" ↗",'data-page="'+n+'"');
 const grade=(value,good)=>'<span class="ccflag '+(good?"good":"warn")+'">'+esc(value)+'</span>';
 function card(name,value,hint,i,action,tone){
  return '<button class="cccard '+tone+'" '+action+'><span class="line">'+esc(name)+icon(i)+'</span><strong>'+count(value)+'</strong><small>'+esc(hint)+'</small></button>';
 }
 function graph(series){
  const max=Math.max(2,...series.flatMap(row=>row.slice(1))),top=Math.ceil(max/2)*2;
  const bar=(n,style)=>'<i class="'+style+'" style="height:'+(100*n/top)+'%"></i>';
  const bars=series.map(([date,o,c],i)=>'<button class="ccbar'+(selectedDate===date?' chosen':'')+'" data-date="'+date+'" aria-label="'+date+' · '+o+' opened · '+c+' closed" title="'+date+' · '+o+' opened · '+c+' closed">'+bar(o,"in")+bar(c,"out")+'</button>').join("");
  const total=series.reduce(([a,b],[,o,c])=>[a+o,b+c],[0,0]);
  const tick=i=>series[Math.round((series.length-1)*i/4)][0].slice(5);
  return '<article class="ccgraph"><div class="line"><h2>Case activity</h2><div class="segment">'+[7,28,84].map(n=>'<button data-days="'+n+'" class="'+(days===n?"on":"")+'">'+n+'d</button>').join("")+'</div></div>'+
   '<div class="cclegend"><span><i class="dot in"></i>Opened <b>'+total[0]+'</b></span><span><i class="dot out"></i>Closed <b>'+total[1]+'</b></span><small>UTC</small></div>'+
   '<div class="ccplot"><div class="ccaxis"><span>'+top+'</span><span>'+top/2+'</span><span>0</span></div><div class="ccbars">'+bars+'</div></div>'+
   '<div class="ccticks">'+[0,1,2,3,4].map(i=>'<span>'+tick(i)+'</span>').join("")+'</div>'+
   '<div class="cccaption" id="ccdate">Select a day to inspect its cases below.</div></article>';
 }
 function coverage(s){
  const b=s.benchmark,f=data.fleet;
  function item(i,name,value,flag,pageNo,detail){
   return '<button class="ccsource" data-page="'+pageNo+'">'+icon(i)+'<span><b>'+name+'</b><small>'+esc(detail)+'</small></span><span>'+value+' '+flag+'</span></button>';
  }
  return '<article class="cccover"><div class="line"><h2>Security coverage</h2>'+link("Endpoints",10)+'</div>'+
   item(13,"Endpoints",s.online===null?"—":s.online+" / "+s.devices,
    grade(!f.fresh?"Unknown":!s.devices?"Empty":s.online===s.devices?"Active":"Review",f.fresh&&s.devices&&s.online===s.devices),10,"Active / known devices")+
   item(16,"Posture",count(s.findings),grade(!data.posture.checked?"Missing":s.postureFresh?"Current":"Stale",s.postureFresh),13,"Reported findings")+
   item(17,"Compliance",b?b.score+"%":"—",grade(!b?"Missing":b.fresh?"Current":"Stale",b?.fresh),14,b?b.failed+" failed · local policy":"Local benchmark")+
   item(12,"Anomalies",s.assessed?s.unusual:"—",grade(s.assessed?"Scored":"No scores",!!s.assessed),9,s.assessed?"Unusual · "+s.assessed+" scored":"Active cases")+'</article>';
 }
 function render(){
  const s=data.command,w=data.windows[days],series=w.activity;
  if(!series.some(r=>r[0]===selectedDate))selectedDate="";
  const active=data.cases.filter(c=>c.state!=="closed").sort((a,b)=>b.risk.score-a.risk.score||b.id-a.id);
  const recent=data.cases.filter(c=>c.id>baseline);
  const filters={Risk:()=>true,Urgent:c=>["critical","high"].includes(c.priority),Overdue:c=>c.sla==="Overdue",Unassigned:c=>!c.owner,Escalated:c=>c.escalated};
  if(recent.length)filters.New=c=>c.id>baseline;
  const metric=(n,i,t,p,attrs="")=>'<button data-page="'+p+'" '+attrs+'>'+icon(i)+'<span>'+t+'</span><b>'+n+'</b> ↗</button>';
  const healthy=data.status.startsWith("Watcher running");
  view.innerHTML='<div id="cc">'+
   '<div class="line ccbarhead"><div class="ccstamp">'+(data.demo?"Synthetic workspace":healthy?"Local monitoring":"Watcher needs attention")+' &nbsp; / &nbsp; '+fmt(data.stamp)+' UTC · 30s refresh</div><button class="primary" id="brief">'+icon(8)+' Briefing PDF · '+days+'d</button></div>'+
   (!healthy&&!data.demo?'<p class="ccalert">Live reads interrupted. Showing stored cases. Check Docker Desktop and Wazuh.</p>':"")+
   '<div class="cards">'+card("Active cases",s.active,s.unassigned+" unassigned",1,'data-focus="Risk"',"mint")+
   card("High or critical",s.urgent,(s.priority.critical||0)+(s.priority.critical===1?" critical case":" critical cases"),9,'data-focus="Urgent"',"red")+
   card("Overdue",s.overdue,"Awaiting first response",7,'data-focus="Overdue"',"amber")+
   card("Priority findings",s.severe,s.postureFresh?"High or critical severity":s.findings===null?"Report unavailable":"Last known · stale",16,'data-page="13"',"blue")+'</div>'+
   '<div class="ccgrid">'+graph(series)+coverage(s)+'</div>'+
   '<div class="ccgrid"><article class="ccwork"><div class="line"><h2 id="workTitle">Priority cases</h2>'+link("Case desk",12)+'</div><div class="wrap" id="ccfilters"></div><div id="ccrows"></div></article>'+
   '<article class="ccactions"><div class="line"><h2>Review queue</h2>'+link("Risk",6)+'</div>'+
   metric(s.escalated,7,"Escalated cases",12,'data-scope-jump="Escalated"')+metric(s.approvals,11,"Playbook approvals",8,'data-review-jump="yes"')+metric(s.intelligence,2,"Active cases with matches",2)+metric(s.unassigned,3,"Unassigned cases",12,'data-scope-jump="Unassigned"')+
   '<div class="ccfoot">'+link("Analytics",4)+link("Reports",5)+'</div></article></div></div>';
  if(recent.length){
   $(".ccstamp").insertAdjacentHTML("beforeend",' <button id="ccnew">'+recent.length+' new since opening</button>');
   $("#ccnew").onclick=()=>{focus="New";selectedDate="";list();mark();$("#workTitle").scrollIntoView({block:"nearest"})};
  }
  function list(){
   const inspecting=!!selectedDate;
   const matches=inspecting?data.cases.filter(c=>c.history.some(([stamp,state])=>["open","closed"].includes(state)&&new Date(stamp).toISOString().slice(0,10)===selectedDate)):focus==="New"?recent:active.filter(filters[focus]);
   $("#workTitle").textContent=(inspecting?selectedDate+" · opened or closed":focus==="New"?"New this session":"Priority cases")+" · "+matches.length;
   $("#ccfilters").innerHTML=Object.keys(filters).map(k=>'<button class="'+(!inspecting&&focus===k?"on":"")+'" data-focus="'+k+'">'+k+'</button>').join("");
   $("#ccrows").innerHTML=matches.length?matches.map(c=>'<button class="cccase" data-case="'+c.id+'">'+score(c.risk)+'<span><b>'+esc(c.title)+'</b><small>#'+c.id+' · '+esc(c.endpoint)+' · '+esc(c.owner||"Unassigned")+'</small></span><small>'+esc(c.state==="closed"?"Closed":c.sla)+'</small></button>').join(""):'<p class="empty">No cases in this selection.</p>';
   $("#cc").querySelectorAll("[data-focus]").forEach(b=>b.onclick=()=>{focus=b.dataset.focus;selectedDate="";list();mark();if(b.classList.contains("cccard"))$("#workTitle").scrollIntoView({block:"nearest"})});
  }
  function mark(){
   const point=series.find(r=>r[0]===selectedDate);
   $("#ccdate").textContent=point?point[0]+" · "+point[1]+" opened · "+point[2]+" closed":"Select a day to inspect its cases below.";
   view.querySelectorAll(".ccbar").forEach(b=>b.classList.toggle("chosen",b.dataset.date===selectedDate));
  }
  view.querySelectorAll(".ccbar").forEach(b=>b.onclick=()=>{selectedDate=b.dataset.date===selectedDate?"":b.dataset.date;list();mark()});
  $("#brief").onclick=async e=>{
   const btn=e.currentTarget;btn.disabled=true;
   try{await download("briefing-"+days+".pdf")}catch(err){error(err)}finally{btn.disabled=false}
  };
  list();mark();
 }
 return {render,observe};
})();

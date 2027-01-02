"use strict";
const desk=(()=>{
 let scope="All",owner="*";
 const label=c=>c.owner?esc(c.owner)+(data.people.includes(c.owner)?"":" · inactive"):"Unassigned";
 const badge=c=>'<span class="pill '+({Met:"low",Overdue:"critical",Late:"high"}[c.sla]||"medium")+'">'+esc(c.sla)+'</span>';
 function render(){
  const active=data.cases.filter(c=>c.state!=="closed");
  const people=[...new Set([...data.people,...active.map(c=>c.owner).filter(Boolean)])];
  const mine=c=>c.owner===data.user.name,late=c=>c.sla==="Overdue";
  const filters={All:()=>true,Mine:mine,Unassigned:c=>!c.owner,Overdue:late,Escalated:c=>c.escalated};
  const metric=(title,value,hint)=>'<article class="metric">'+title+'<strong>'+value+'</strong>'+hint+'</article>';
  const groups=["",...people].map(name=>{
   const cases=active.filter(c=>c.owner===name);
   return {name,cases,late:cases.filter(late).length};
  }).sort((a,b)=>b.cases.length-a.cases.length);
  const maximum=Math.max(1,...groups.map(g=>g.cases.length));
  if(!groups.some(g=>g.name===owner))owner="*";
  const rows=active.filter(c=>filters[scope](c)&&(owner==="*"||c.owner===owner))
   .sort((a,b)=>Number(b.escalated)-Number(a.escalated)||Number(late(b))-Number(late(a))||Date.parse(a.due)-Date.parse(b.due));
  view.innerHTML='<div class="cards">'+metric("Active cases",active.length,"All endpoints")+
   metric("Assigned to me",active.filter(mine).length,"Open workload")+
   metric("Overdue",active.filter(late).length,"Awaiting response")+
   metric("Escalated",active.filter(filters.Escalated).length,"Awaiting review")+'</div>'+
   '<div class="split"><article class="block"><h2>Analyst workload</h2>'+
   groups.map(g=>'<button class="workrow" data-owner="'+esc(g.name)+'"><span>'+esc(g.name||"Unassigned")+(g.name&&!data.people.includes(g.name)?" · inactive":"")+'</span><span class="mltrack"><i style="width:'+100*g.cases.length/maximum+'%"></i></span><b>'+g.cases.length+'</b><small>'+g.late+' overdue</small></button>').join("")+
   '</article><article class="block"><h2>First response targets</h2><p>Acknowledge the case or change its status to record a response. Assignments and comments leave the clock running.</p>'+
   pair("Critical","5 min")+pair("High","15 min")+pair("Medium","1 hour")+pair("Low","4 hours")+'</article></div>'+
   '<article><div class="line"><h2>Active queue · '+rows.length+'</h2><small>Escalations first · UTC</small></div>'+
   '<div class="wrap">'+Object.keys(filters).map(k=>'<button data-scope="'+k+'" class="'+(scope===k&&owner==="*"?"on":"")+'">'+k+'</button>').join("")+
   (owner!=="*"?'Showing '+esc(owner||"Unassigned"):"")+'</div>'+
   (rows.length?'<div class="table"><table><thead><tr><th>Case</th><th>Detection</th><th>Priority</th><th>Owner</th><th>Response SLA</th><th>Due · UTC</th></tr></thead><tbody>'+
   rows.map(c=>'<tr><td>'+text("#"+c.id,'data-case="'+c.id+'"')+'</td><td>'+text(esc(c.title),'data-case="'+c.id+'"')+'<br><small>'+esc(c.endpoint)+(c.escalated?" · Escalated":"")+'</small></td><td>'+pill(c.priority)+'</td><td>'+label(c)+'</td><td>'+badge(c)+'</td><td>'+(c.due?fmt(c.due):"Unknown")+'</td></tr>').join("")+'</tbody></table></div>':'<p class="empty">No active cases in this selection.</p>')+'</article>';
  view.querySelectorAll("[data-owner]").forEach(b=>b.onclick=()=>{scope="All";owner=b.dataset.owner;render()});
  view.querySelectorAll("[data-scope]").forEach(b=>b.onclick=()=>{scope=b.dataset.scope;owner="*";render()});
 }
 function panel(c){
  const writable=c.state!=="closed"&&data.user.role!=="viewer";
  const block=document.createElement("section");
  block.className="explain";
  block.innerHTML='<div class="line"><b>Case owner · '+label(c)+'</b>'+badge(c)+'</div>'+
   '<p>Due '+(c.due?fmt(c.due)+" UTC":"unknown")+(c.escalated?" · Escalated":"")+'</p>'+
   (c.responded?'<p>First response '+fmt(c.responded)+' UTC</p>':'')+
   (writable?'<label>Assign to<select id="assignTo"><option value="">Unassigned</option>'+opts(data.people)+'</select></label>'+
    '<div class="wrap"><button data-work="assign">Save owner</button><button data-work="claim">Assign to me</button>'+
    (c.responded?"":'<button data-work="acknowledge">Acknowledge</button>')+'</div>'+
    '<label>Comment or escalation reason<textarea id="message" rows="2" maxlength="500" placeholder="Record findings or a handoff"></textarea></label>'+
    '<div class="wrap"><button class="primary" data-work="comment">Post comment</button>'+
    (c.escalated?'<button data-work="review">Resolve escalation</button>':'<button data-work="escalate">Escalate</button>')+
    '<button data-work="refresh">Refresh case</button></div><p role="alert"></p>':"");
  $("#detail h2").after(block);
  if(!writable)return;
  $("#assignTo").value=data.people.includes(c.owner)?c.owner:"";
  block.onclick=async e=>{
   const cmd=e.target.dataset.work;
   if(!cmd||block.dataset.busy)return;
   block.dataset.busy="1";
   const message=$("#message").value, draft=$("dialog form textarea")?.value;
   try{
    if(cmd!=="refresh")await api("/case",{id:c.id,revision:c.revision,action:cmd==="claim"?"assign":cmd,
     owner:cmd==="claim"?data.user.name:$("#assignTo").value,note:message});
    await load(true);
    if(!dialog.open||!block.isConnected)return;
    detail(c.id);
    if($("#message")&&!["comment","review","escalate"].includes(cmd))$("#message").value=message;
    if(draft&&$("dialog form textarea"))$("dialog form textarea").value=draft;
   }catch(err){block.querySelector("[role=alert]").textContent=err.message}
   finally{delete block.dataset.busy}
  };
 }
 return {render,detail:panel,select:value=>{scope=value;owner='*'}};
})();

"use strict";
const soar=(()=>{
 let filter="all",selected="",notice="",working=false;
 const needs=r=>["pending","failed"].includes(r.status);
 const label=s=>({pending:"Awaiting approval",failed:"Failed",completed:"Completed",declined:"Declined",cancelled:"Cancelled"})[s];
 function runRow(r){
  const e=r.evidence;
  const tone=({pending:"high",failed:"critical",completed:"low"})[r.status]||"medium";
  const details=pair("Captured priority",title(e.priority))+pair("Source",e.rule?"Rule "+e.rule+" · level "+e.level:"Local TCP")+
    pair("Observed UTC",fmt(e.observed))+pair("Source time UTC",e.occurred?fmt(e.occurred):"Unavailable")+
    pair("Technique",esc(e.technique)||"Unmapped")+pair("Indicator sources",e.sources.map(esc).join(", ")||"None")+
    (e.origin?pair("Linked case",text("#"+e.origin,'data-case="'+e.origin+'"')):"");
  const actions=needs(r)?'<button class="primary" data-act="approve">'+(r.status==="failed"?"Retry simulation":"Approve simulation")+'</button><button data-act="decline">Decline</button>':"";
  return '<details class="run" data-bundle="run-'+r.id+'" data-run="'+r.id+'"><summary><span class="cap">'+r.book+'</span><b>'+esc(data.soar.books[r.book][0])+'</b><span class="muted">Case #'+r.ticket+' · '+r.trigger+' · '+fmt(r.started)+' UTC</span><span class="pill '+tone+'">'+label(r.status)+'</span></summary>'+
   '<div class="split"><div><h3>Evidence at trigger</h3>'+details+'</div><div><h3>Run #'+r.id+' · History</h3><ol>'+
   r.steps.map(([t,n])=>'<li>'+esc(n)+'<small>'+fmt(t)+' UTC</small></li>').join("")+'</ol></div></div>'+
   '<div class="wrap">'+actions+'<button data-case="'+r.ticket+'">Open case</button><button data-act="download">Evidence JSON</button></div></details>';
 }
 function render(){
  const runs=data.soar.runs,waiting=runs.filter(needs),done=runs.filter(r=>r.status==="completed");
  const avg=runs.length?(runs.reduce((sum,r)=>sum+r.elapsed,0)/runs.length).toFixed(2)+" ms":"N/A";
  const pending=waiting.filter(r=>r.status==="pending").length;
  const metrics=[["Playbook runs",runs.length,runs.filter(r=>r.trigger==="automatic").length+" automatic"],
    ["Awaiting approval",pending,"Simulation requests"],["Completed",done.length,(waiting.length-pending)+" failed"],
    ["Mean preparation",avg,"Local processing only"]];
  const cases=data.cases.filter(c=>["open","investigating"].includes(c.state)&&!runs.some(r=>r.ticket===c.id));
  const shown=filter==="review"?waiting:filter==="all"?runs:runs.filter(r=>r.status===filter);
  view.innerHTML='<div class="cards">'+metrics.map(([k,v,n],i)=>'<article class="metric"><div class="line">'+k+icon([11,7,1,4][i])+'</div><strong>'+v+'</strong>'+n+'</article>').join("")+'</div>'+
   '<article class="block"><div class="line"><h2>Playbook execution</h2><span class="pill low">Simulation only</span></div>'+
   '<p>New cases in automatic mode collect evidence once. Approving a simulation moves and restores a temporary test file. Your endpoint and case status stay unchanged.</p>'+
   '<div class="wrap"><select id="manualCase" aria-label="Case without a run"><option value="">'+(cases.length?"Choose an unprocessed case":"No unprocessed cases")+'</option>'+
   cases.map(c=>'<option value="'+c.id+'" '+(String(c.id)===selected?"selected":"")+'>#'+c.id+' · '+esc(c.title)+'</option>').join("")+
   '</select><button class="primary" data-act="start">Prepare evidence</button></div><p id="soarNotice" role="status">'+esc(notice)+'</p></article>'+
   '<article class="block"><div class="line"><h2>Execution history</h2><select id="runFilter" aria-label="Filter playbooks">'+
   Object.entries({all:"All runs",review:"Needs review",completed:"Completed",declined:"Declined",cancelled:"Cancelled"}).map(([k,v])=>'<option value="'+k+'" '+(k===filter?"selected":"")+'>'+v+'</option>').join("")+
   '</select></div><p class="muted">Select a run for evidence, decisions and recovery steps.</p>'+
   (shown.map(runRow).join("")||'<p class="empty">No runs for this selection.</p>')+'</article>'+
   '<article><h2>Playbook library</h2>'+Object.entries(data.soar.books).map(([k,[n,h]])=>'<div class="pair"><span><b>'+k+'</b> · '+esc(n)+'</span><small>'+esc(h)+'</small></div>').join("")+'</article>';
  $("#manualCase").onchange=e=>selected=e.target.value;
  $("#runFilter").onchange=e=>{filter=e.target.value;render()};
 }
 document.addEventListener("click",async e=>{
  const b=e.target.closest("[data-act]");
  if(!b||page!==8||working)return;
  const action=b.dataset.act,id=Number(action==="start"?$("#manualCase").value:b.closest("[data-run]").dataset.run);
  if(!id){$("#soarNotice").textContent="Select a case first.";return}
  if(action==="download"){
   const r=data.soar.runs.find(r=>r.id===id);
   const a=document.createElement("a");
   a.href=URL.createObjectURL(new Blob([JSON.stringify({demo:data.demo,run:r},null,2)],{type:"application/json"}));
   a.download="mini-soc-"+(data.demo?"demo-":"")+"run-"+id+".json";a.click();
   setTimeout(()=>URL.revokeObjectURL(a.href),5000);return;
  }
  if(action==="approve"&&!confirm("Approve isolated containment and recovery for run #"+id+"? Only a temporary exercise file will be moved and restored."))return;
  if(action==="decline"&&!confirm("Decline the simulation for run #"+id+"? This ends the request."))return;
  working=true;b.disabled=true;
  try{
   const number=await api("/soar",{action,id});
   selected="";filter="all";notice="Run #"+number+" updated. Review its execution history.";
   await load(true);
  }catch(err){error(err)}
  finally{working=false;b.disabled=false}
 });
 return {render,review:()=>{filter='review'}};
})();

"use strict";
const compliance=(()=>{
 let state="",framework="",query="",open=null,generation=0;
 const utc=t=>fmt(t*1000);
 const outcome=r=>'<span class="pill '+({passed:"low",failed:"high"}[r]||"medium")+'">'+title(r)+'</span>';
 const changed=r=>r.before&&r.result!==r.before;
 const labels=r=>r.tags.map(([key,value])=>key+" "+value).join(" · ");
 function download(s,rows){
  const fields=["Workspace","Endpoint","Policy","Score (%)","Assessment UTC","Import UTC","Freshness","Check","Title","Result","Previous assessment UTC","Previous result","Mappings","Guidance"];
  const cells=rows.map(r=>[data.demo?"Synthetic":"Local",s.endpoint,s.policy.name,s.policy.score,
   utc(s.policy.end_scan),fmt(s.checked),s.fresh?"Current":"Stale",r.id,r.title,r.result,
   s.previous?utc(s.previous):"",r.before||"",labels(r),r.remediation]);
  const quote=value=>{
   let raw=String(value??"").replace(/[\r\n\t]+/g," ");
   if(/^\s*[=+@-]/.test(raw))raw="'"+raw;
   return '"'+raw.replace(/"/g,'""')+'"';
  };
  const csv=[fields,...cells].map(row=>row.map(quote).join(",")).join("\r\n");
  const a=document.createElement("a");
  a.href=URL.createObjectURL(new Blob(["\uFEFF",csv],{type:"text/csv;charset=utf-8"}));
  a.download="Mini-SOC-"+(data.demo?"demo-":"")+"compliance-"+s.policy.end_scan+".csv";
  a.click();setTimeout(()=>URL.revokeObjectURL(a.href),5000);
 }
 async function render(){
  const request=++generation;
  if(!$("#assessments"))view.innerHTML='<article>Loading assessment…</article>';
  let s;
  try{s=await api("/compliance")}catch(err){if(page===14){view.innerHTML="<article>Assessment unavailable.</article>";error(err)}return}
  if(request!==generation||page!==14)return;
  if(!s){view.innerHTML='<article><h2>No completed assessment</h2><p>Check the local agent connection, policy availability and watcher status. A missing result has no score.</p></article>';return}
  const p=s.policy,previous=s.history[1],changes=s.rows.filter(changed);
  const regressions=changes.filter(r=>r.result==="failed").length,improved=changes.filter(r=>r.result==="passed").length;
  const tags=[...new Set(s.rows.flatMap(r=>r.tags.map(t=>t[0])))].sort();
  if(!tags.includes(framework))framework="";
  const metric=(label,n,sub)=>'<article class="metric">'+label+'<strong>'+n+'</strong>'+sub+'</article>';
  view.innerHTML='<article class="block" id="assessments"><div class="line"><h2>'+esc(p.name)+'</h2><span class="pill '+(s.fresh?"low":"high")+'">'+(s.fresh?"Latest import":"Stale · verify source")+'</span></div>'+
   '<p>'+esc(s.endpoint)+' · Assessed '+utc(p.end_scan)+' UTC · Imported '+fmt(s.checked)+' UTC</p></article>'+
   '<div class="cards">'+metric("Policy score",p.score+"%","Wazuh assessment")+metric("Passed",p.pass,"Meets benchmark")+
   metric("Failed",p.fail,"Review recommended")+metric("Not applicable",p.invalid,p.total_checks+" checks in total")+'</div>'+
   '<div class="split"><article class="block"><h2>Configuration drift</h2>'+
   (s.previous?'<p>Compared with '+utc(s.previous)+' UTC</p>'+pair("New failures",regressions)+pair("New passes",improved)+
    pair("Other result changes",changes.length-regressions-improved)+pair("Unmatched current checks",s.rows.filter(r=>!r.before).length)+pair("Removed checks",s.removed):
    '<p>'+(previous?"Policy changed. Starting a new baseline.":"First baseline recorded. Waiting for another completed assessment.")+'</p>')+
   '</article><article class="block"><h2>Assessment history</h2>'+s.history.slice(0,5).map(h=>pair(utc(h.completed)+" UTC",h.score+"%")).join("")+
   '<small>Framework mappings provide context. A benchmark score does not certify compliance.</small></article></div>'+
   '<article><div class="line"><h2 id="checkcount">Checks</h2><button class="primary" id="exportCompliance">Download CSV</button></div>'+
   '<div class="wrap"><input id="cq" aria-label="Search checks" placeholder="Check, title or mapping" value="'+esc(query)+'">'+
   '<select aria-label="Result" id="cstatus"><option value="">All results</option>'+opts(["failed","passed","not applicable","changed","new failures"])+'</select>'+
   '<select aria-label="Framework" id="ctag"><option value="">All frameworks</option>'+opts(tags)+'</select><button id="creset">Reset</button></div>'+
   '<p>Expand a check for guidance. The CSV includes the filtered rows and may contain private configuration details.</p><div id="checklist"></div></article>';
  function list(){
   const rows=s.rows.filter(r=>(!state||r.result===state||state==="changed"&&changed(r)||state==="new failures"&&changed(r)&&r.result==="failed")&&
    (!framework||r.tags.some(t=>t[0]===framework))&&[r.id,r.title,labels(r)].join(" ").toLowerCase().includes(query.trim().toLowerCase()));
   $("#checkcount").textContent="Checks · "+rows.length+" of "+s.rows.length;
   $("#checklist").innerHTML=rows.map(r=>'<details class="assessment" data-check="'+r.id+'" '+(r.id===open?"open":"")+'><summary>'+
    outcome(r.result)+' <b>#'+r.id+'</b> '+esc(r.title)+(changed(r)?' · Previously '+esc(r.before):"")+'</summary>'+
    '<small>'+esc(labels(r))+'</small><p>'+esc(r.remediation||"Check the approved baseline with your system owner.")+'</p></details>').join("")||'<p class="empty">No matching checks.</p>';
   $("#exportCompliance").disabled=!rows.length;
   $("#exportCompliance").onclick=()=>download(s,rows);
  }
  $("#checklist").onclick=e=>{
   const summary=e.target.closest("summary");if(summary)open=summary.parentElement.open?null:Number(summary.parentElement.dataset.check);
  };
  $("#cq").oninput=e=>{query=e.target.value;list()};
  $("#cstatus").value=state;$("#ctag").value=framework;
  $("#cstatus").onchange=e=>{state=e.target.value;list()};
  $("#ctag").onchange=e=>{framework=e.target.value;list()};
  $("#creset").onclick=()=>{state=framework=query="";open=null;render()};
  list();
 }
 return {render};
})();

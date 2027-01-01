"use strict";
const posture=(()=>{
 let revision=null;
 let host="",severity="",stage="",query="",archive=false,selected=null,draft="",decision="";
 const dirty=()=>!!(draft||decision);
 const clear=()=>{selected=null;revision=null;draft=decision=""};
 const next={
  Open:"Confirm the installed version and review the vendor advisory. Check whether the finding applies to this installation.",
  Reviewing:"Document the affected installation and the vendor’s supported update or mitigation. Assign a review date.",
  Planned:"Record a change window, backup and rollback plan. Use the approved update process.",
  "Awaiting verification":"Confirm the installed version after the change. Check a new inventory and Wazuh report before closing the review.",
  Exception:"Document the approval, compensating controls and next review date. The finding remains counted."
 };
 const metric=(name,n,caption)=>'<article class="metric">'+name+'<strong>'+n+'</strong>'+caption+'</article>';
 function render(){
  const p=data.posture,live=p.rows.filter(r=>r.present),fleet=data.fleet.rows;
  const hosts=[...new Set([...fleet.map(h=>h.endpoint),...Object.keys(p.packages),...p.rows.map(r=>r.endpoint)])].sort();
  const important=live.filter(r=>["high","critical"].includes(r.severity));
  const total=Object.values(p.packages).reduce((a,b)=>a+b,0);
  const counts=priority.map(k=>[k,live.filter(r=>r.severity===k).length]);
  const at=p.checked?fmt(p.checked)+" UTC":"No successful import";
  view.innerHTML='<article class="block"><div class="line"><h2>'+(data.demo?"Synthetic findings":"Wazuh findings")+'</h2><span class="pill '+(p.fresh?"low":"high")+'">'+(p.fresh?"Latest import":p.checked?"Stale · last known results":"Unavailable")+'</span></div>'+
   '<p>'+at+' · 15-minute import cycle. Inventory counts reflect indexed records. Missing findings do not establish a clean endpoint.</p></article>'+
   '<div class="cards">'+metric("Package records",p.checked?total:"—","Across indexed devices")+
   metric("Findings",p.checked?live.length:"—","CVE and package records")+
   metric("Distinct CVEs",p.checked?new Set(live.map(r=>r.cve)).size:"—","Reported by Wazuh")+
   metric("High or critical",p.checked?important.length:"—","Including exceptions")+'</div>'+
   '<div class="split"><article class="block"><h2>Severity distribution</h2>'+
   counts.map(([k,n],i)=>'<div class="workrow"><span>'+title(k)+'</span><div class="mltrack"><i style="background:'+colors[i]+';width:'+100*n/Math.max(1,live.length)+'%"></i></div><b>'+(p.checked?n:"—")+'</b></div>').join("")+
   '<small>Unknown severity · '+(p.checked?live.length-counts.reduce((a,b)=>a+b[1],0):"—")+'</small></article>'+
   '<article class="block"><h2>Endpoint coverage</h2>'+
   (hosts.map(h=>{
    const count=live.filter(r=>r.endpoint===h).length;
    const state=data.demo?"Demo":fleet.find(r=>r.endpoint===h)?.status||"Unknown";
    const status=!p.fresh?"Verify data":!p.packages[h]?"Inventory missing":state!=="Active"&&!data.demo?"Check connection":count?"Review findings":"No findings reported";
    return '<button class="coverage" data-device="'+esc(h)+'"><b>'+esc(h)+'</b> · '+esc(state)+'<br><small>'+(p.packages[h]||"No")+' package records · '+count+' findings</small><br>'+status+'</button>';
   }).join("")||'<p>No endpoint records.</p>')+
   '<small>Open Compliance for configuration checks. Assessments require the optional agent profile.</small></article></div>'+
   '<article class="block"><div class="line"><h2>Remediation queue</h2><button id="archived">'+(archive?"Show reported":"No longer reported")+'</button></div>'+
   '<div class="wrap"><input id="pquery" aria-label="Find CVE or package" placeholder="CVE or package" value="'+esc(query)+'">'+
   '<select id="phost" aria-label="Endpoint"><option value="">All endpoints</option>'+opts(hosts)+'</select>'+
   '<select id="psev" aria-label="Severity"><option value="">All severities</option>'+opts([...priority,"unknown"])+'</select>'+
   '<select id="pstage" aria-label="Stage"><option value="">All stages</option>'+opts(p.stages)+'</select>'+
   '<button id="preset">Reset</button></div><div id="findings"></div></article><div id="finding"></div>';
  function list(){
   const rows=p.rows.filter(r=>!!r.present!==archive&&(!host||r.endpoint===host)&&(!severity||r.severity===severity)&&(!stage||r.stage===stage)&&
    [r.cve,r.package,r.version].join(" ").toLowerCase().includes(query.trim().toLowerCase()));
   $("#findings").innerHTML=(archive?"<p>Absent from the last complete report. Verify the installation separately.</p>":"")+
    (rows.length?'<div class="table"><table><thead><tr><th>CVE</th><th>Package</th><th>Endpoint</th><th>Severity</th><th>CVSS</th><th>Stage</th></tr></thead><tbody>'+
    rows.map(r=>'<tr><td>'+text(esc(r.cve),'data-finding="'+r.id+'"')+(r.pending?" · Under evaluation":"")+'</td><td>'+esc(r.package)+" "+esc(r.version)+'</td><td>'+esc(r.endpoint)+'</td><td>'+pill(r.severity)+'</td><td>'+(r.score===null?"Unrated":r.score.toFixed(1)+(r.scale?" · v"+esc(r.scale):""))+'</td><td>'+esc(r.stage)+'</td></tr>').join("")+'</tbody></table></div>':
    '<p class="empty">'+(p.checked?"No matches in this selection.":"Waiting for a complete Wazuh report.")+'</p>');
   view.querySelectorAll("[data-finding]").forEach(b=>b.onclick=()=>{
    if(dirty()&&!confirm("Discard the unsaved note and stage?"))return;
    clear();selected=Number(b.dataset.finding);panel();$("#finding").scrollIntoView({block:"nearest"});
   });
  }
  function panel(){
   const r=p.rows.find(r=>r.id===selected);
   if(!r)return;
   if(!dirty())revision=r.revision;
   const writable=r.present&&data.user.role!=="viewer";
   $("#finding").innerHTML='<article><div class="line"><h2>'+esc(r.cve)+'</h2><button id="pclose">Close</button></div>'+
    '<p>'+esc(r.endpoint)+' · '+esc(r.package)+' '+esc(r.version)+' '+esc(r.arch)+'</p>'+
    pair("First imported · UTC",fmt(r.first_seen))+pair("Last reported · UTC",fmt(r.last_seen))+
    '<p>'+(r.present?next[r.stage]:"No longer reported. Verify the change against the endpoint inventory.")+'</p>'+
    (writable?'<label>Stage <select id="decision">'+opts(p.stages)+'</select></label><label>Review note<textarea id="pnote" rows="3" maxlength="500" placeholder="Record a change reference, evidence or review date"></textarea></label><button class="primary" id="psave">Save review</button><p role="alert"></p>':"")+
    '<h3>History</h3>'+r.history.map(([t,a,s,n])=>'<div class="run"><b>'+esc(s)+'</b> · '+esc(a||"Wazuh import")+' · '+fmt(t)+' UTC<p>'+esc(n)+'</p></div>').join("")+'</article>';
   $("#pclose").onclick=()=>{clear();$("#finding").replaceChildren()};
   if(!writable)return;
   $("#decision").value=decision||r.stage;$("#pnote").value=draft;
   $("#decision").onchange=e=>{decision=e.target.value};
   $("#pnote").oninput=e=>{draft=e.target.value};
   $("#psave").onclick=async e=>{
    const btn=e.target;btn.disabled=true;
    try{
     await api("/remediation",{id:r.id,revision,stage:$("#decision").value,note:$("#pnote").value});
     draft=decision="";await load(true);
    }catch(err){if(btn.isConnected)$("#finding [role=alert]").textContent=err.message}
    finally{btn.disabled=false}
   };
  }
  $("#phost").value=host;$("#psev").value=severity;$("#pstage").value=stage;
  $("#phost").onchange=e=>{host=e.target.value;list()};
  $("#psev").onchange=e=>{severity=e.target.value;list()};
  $("#pstage").onchange=e=>{stage=e.target.value;list()};
  $("#pquery").oninput=e=>{query=e.target.value;list()};
  $("#preset").onclick=()=>{host=severity=stage=query="";archive=false;render()};
  $("#archived").onclick=()=>{archive=!archive;render()};
  view.querySelectorAll("[data-device]").forEach(b=>b.onclick=()=>{host=b.dataset.device;$("#phost").value=host;list()});
  list();panel();
 }
 return {render,dirty};
})();

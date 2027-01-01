"use strict";
const anomaly=(()=>{
 let endpoint="001:MiniSOC-Win";
 let demo=null,flagged=false,selected=null;
 const badge=r=>'<span class="pill '+(r.flagged?'high':'low')+'">'+(r.flagged?'Unusual':'Within range')+'</span>';
 const reason=r=>esc(r.reasons.join(" · ")||"Identical neighbors");
 const ratio=r=>r.threshold>0?r.distance/r.threshold:0;
 function progress(value,target){
  return '<div class="mltrack"><i style="width:'+Math.min(100,value*100/target)+'%"></i></div>';
 }
 function card(k,v,h,i){
  return '<article class="metric"><div class="line">'+k+icon(i)+'</div><strong>'+v+'</strong>'+h+'</article>';
 }
 function detail(c){
  const r=data.anomaly.scores[c.id];
  if(!r)return;
  $("#detail h3").insertAdjacentHTML("beforebegin",'<div class="explain"><div class="line"><b>Local anomaly model</b>'+badge(r)+'</div>'+pair("Neighbor distance",r.distance)+pair("Threshold",r.threshold)+pair("Reference cases",r.reference)+'<p>'+reason(r)+'</p><small>Scored '+fmt(r.scored)+' UTC · advisory only</small></div>');
 }
 function chart(items){
  const rows=items.slice(-20);
  const peak=Math.max(1.25,...rows.map(ratio))*1.05;
  return '<article class="block"><div class="line"><h2>Distance from similar cases</h2><span class="pill high">Orange · above threshold</span></div>'+
    '<p>Each bar shows distance divided by its threshold. The dashed line marks 1×. Select a bar to inspect the differences.</p>'+
    '<div class="mlbars">'+rows.map((r,i)=>'<button data-point="'+i+'" class="'+(r.flagged?"outlier":"")+'" style="height:'+Math.max(1,ratio(r)*100/peak)+'%" aria-label="Sample '+(i+1)+' · '+ratio(r).toFixed(2)+' times threshold"><small>'+(i+1)+'</small></button>').join("")+
    '<div class="threshold" style="bottom:'+100/peak+'%"></div></div><p id="mlpoint"></p></article>';
 }
 function render(){
  const models=data.anomaly.model?.endpoints;
  const model=demo?demo.model:models?models[endpoint]:data.anomaly.model;
  const results=demo?demo.rows:data.cases.filter(c=>c.endpoint===endpoint&&data.anomaly.scores[c.id]).map(c=>({...data.anomaly.scores[c.id],id:c.id,title:c.title,stamp:c.observed})).sort((a,b)=>Date.parse(a.stamp)-Date.parse(b.stamp));
  const unusual=results.filter(r=>r.flagged);
  const shown=flagged?unusual:results;
  const mode=demo?"Synthetic exercise":data.demo?"Demo queue":"Local cases";
  const stale=!demo&&model&&(data.status.includes("ML unavailable")||Date.now()-Date.parse(model.checked)>150000);
  const status=stale?"Check watcher":!model?"Waiting for watcher":model.ready?"Ready":"Collecting history";
  let body='<article class="block"><div class="line"><div><span class="cap">'+mode+'</span><h2>Five nearest neighbors · '+status+'</h2></div><button class="primary" id="mlmode">'+(demo?"Back to case data":"Run synthetic exercise")+'</button></div>'+
    '<p>'+(demo?'Generated samples only. This exercise is independent of your case database.':'Advisory only. Findings do not modify case priority, notifications or playbook decisions.')+'</p></article>';
  if(!demo&&models)body='<article class="block"><label>Endpoint <select id="mlhost">'+opts(Object.keys(models))+'</select></label></article>'+body;
  if(model){
   body+='<div class="cards">'+card("Reference cases",model.count,progress(model.count,model.needed)+model.needed+" required",1)+
    card("Active dates",model.days,progress(model.days,model.neededDays)+model.neededDays+" required",7)+
    card("Scored cases",results.length,demo?"Held-out examples":"All stored results",4)+
    card("Unusual",unusual.length,"For analyst review",12)+'</div>';
   body+='<article class="block"><div class="line"><h2>Reference window</h2><span class="mlstatus">'+(model.ready?'Threshold '+model.threshold:'Learning period')+'</span></div>'+
    '<p>Prior 30 UTC days, excluding '+esc(model.day)+'. Scoring requires 50 earlier cases across seven dates. Each score compares rule, level, hour and recent volume.</p>'+
    (stale?'<p class="error">These are stored results. Check watcher status before relying on this view.</p>':'')+
    (model.checked?'<small>Last model check '+fmt(model.checked)+' UTC</small>':'')+'</article>';
  }
  if(results.length)body+=chart(results);
  body+='<article><div class="line"><h2>Findings</h2><div class="segment"><button id="mlall" class="'+(!flagged?"on":"")+'">All</button><button id="mlflag" class="'+(flagged?"on":"")+'">Unusual</button></div></div>'+
    (shown.length?'<div class="table"><table><thead><tr><th>Observed UTC</th><th>Detection</th><th>Result</th><th>Distance</th><th>Threshold</th><th>Largest differences</th></tr></thead><tbody>'+
     [...shown].reverse().map(r=>'<tr><td>'+fmt(r.stamp)+'</td><td>'+(demo?esc(r.title):text("#"+r.id+" "+esc(r.title),'data-case="'+r.id+'"'))+'</td><td>'+badge(r)+'</td><td>'+r.distance+'</td><td>'+r.threshold+'</td><td>'+reason(r)+'</td></tr>').join("")+
     '</tbody></table></div>':'<p class="empty">'+(results.length?"No unusual results.":model?.ready?"Waiting for eligible events today.":"No scores yet. Try the synthetic exercise while history accumulates.")+'</p>')+'</article>';
  view.innerHTML=body;
  if($("#mlhost")){
    $("#mlhost").value=endpoint;
    $("#mlhost").onchange=e=>{endpoint=e.target.value;selected=null;render()};
  }
  $("#mlmode").onclick=async e=>{
    e.currentTarget.disabled=true;
    try{demo=demo?null:await api("/anomaly-demo");flagged=false;selected=null;if(page===9)render()}
    catch(err){error(err);if(page===9)render()}
  };
  $("#mlall").onclick=()=>{flagged=false;render()};
  $("#mlflag").onclick=()=>{flagged=true;render()};
  if(results.length){
    const rows=results.slice(-20);
    function inspect(i){
      selected=i;const r=rows[i];
      $("#mlpoint").innerHTML='Sample '+(i+1)+' of the latest '+rows.length+' · '+esc(r.title)+' · '+ratio(r).toFixed(2)+'× threshold · '+reason(r);
    }
    view.querySelectorAll("[data-point]").forEach(b=>b.onclick=()=>inspect(Number(b.dataset.point)));
    inspect(selected!==null&&rows[selected]?selected:rows.length-1);
  }
 }
 return {render,detail};
})();

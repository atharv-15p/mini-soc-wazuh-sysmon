"use strict";
const account=(()=>{
 const roles=["viewer","analyst","admin"];
 const password=(id,label,current=false)=>'<label>'+label+'<input id="'+id+'" type="password" autocomplete="'+(current?'current':'new')+'-password" required minlength="15" maxlength="128"></label>';
 const username='<label>Username<input id="username" autocomplete="username" required pattern="[a-zA-Z0-9][a-zA-Z0-9_.\\-]{2,31}" maxlength="32"></label>';
 const hint='<small>Use 15 to 128 characters for passwords.</small>';
 function clear(){
  sessionStorage.removeItem("session");
  document.body.replaceChildren();
  location.replace("/");
 }
 async function start(){
  const launch=location.hash.slice(1);
  history.replaceState(null,"","/");
  sessionStorage.removeItem("key");
  if(key){await load(true);if(!data)$("#gate").textContent="Dashboard unavailable. Reopen the private launcher.";return}
  const gate=$("#gate");
  try{
   const setup=await api("/setup");
   if(setup&&!launch){gate.innerHTML="<h2>Administrator setup</h2><p>Open the private Launch.html file on this computer to create the first administrator.</p>";return}
   gate.innerHTML='<span class="cap">Mini SOC · Local workspace</span><h1>'+(setup?"Create administrator":"Sign in")+'</h1>'+
    '<form>'+username+password("pass","Password",!setup)+(setup?password("confirm","Confirm password")+hint:"")+
    '<p role="alert"></p><button class="primary">'+(setup?"Create account":"Sign in")+'</button></form>';
   $("#gate form").onsubmit=async e=>{
    e.preventDefault();
    const btn=$("#gate button");btn.disabled=true;
    try{
     if(setup&&$("#confirm").value!==$("#pass").value)throw Error("Passwords do not match.");
     const res=await api(setup?"/setup":"/login",{name:$("#username").value,password:$("#pass").value},false,setup?launch:"");
     sessionStorage.setItem("session",res.token);
     location.replace("/");
    }catch(err){$("#gate p").textContent=err.message;btn.disabled=false}
   };
  }catch(err){gate.textContent=err.message}
 }
 function show(){
  $("#gate").hidden=true;
  document.body.className=data.user.role;
  $("#identity").textContent=data.user.name+" · "+title(data.user.role);
  $("#signout").onclick=async()=>{try{await api("/logout",{})}finally{clear()}};
 }
 async function render(){
  view.innerHTML='<article class="block"><h2>'+esc(data.user.name)+' · '+title(data.user.role)+'</h2><p>Changing your password signs you out on all tabs.</p>'+
   '<form id="personal" class="wrap">'+password("current","Current password",true)+password("nextPass","New password")+password("repeatPass","Repeat password")+
   '<button class="primary">Change password</button></form>'+hint+'</article><div id="adminPanel"></div>';
  $("#personal").onsubmit=async e=>{
   e.preventDefault();
   try{
    if($("#nextPass").value!==$("#repeatPass").value)throw Error("Passwords do not match.");
    await api("/password",{current:$("#current").value,password:$("#nextPass").value});clear();
   }catch(err){error(err)}
  };
  if(data.user.role!=="admin")return;
  const target=$("#adminPanel");
  try{
   const directory=await api("/users");
   if(!target.isConnected)return;
   data.people=directory.users.filter(u=>u.enabled&&u.role!=="viewer").map(u=>u.name);
   target.innerHTML='<article class="block"><h2>Create user</h2><form class="wrap" id="createUser">'+username+
    '<label>Role<select id="newRole">'+opts(roles)+'</select></label>'+password("initial","Initial password")+
    '<button class="primary">Add user</button></form>'+hint+'<p>Viewers read records. Analysts also work cases and run playbooks. Administrators manage endpoints and users.</p></article>'+
    '<article class="block"><h2>Accounts · '+directory.users.length+'</h2>'+
    directory.users.map(u=>'<div class="run wrap" data-user="'+esc(u.name)+'"><b>'+esc(u.name)+'</b>'+pill(u.enabled?"active":"disabled")+
    (u.name===data.user.name?'Your account':'<select aria-label="Role for '+esc(u.name)+'">'+roles.map(r=>'<option '+(u.role===r?'selected':'')+' value="'+r+'">'+title(r)+'</option>').join("")+'</select>'+
     '<button data-manage="role">Save role</button><button data-manage="revoke">Sign out all</button><button data-manage="'+(u.enabled?"disable":"enable")+'">'+(u.enabled?"Disable":"Enable")+'</button><button data-manage="reset">Reset password</button>')+'</div>').join("")+
     '<div id="resetPanel"></div></article><article><h2>Recent activity · UTC</h2><div class="table"><table><thead><tr><th>When</th><th>Account</th><th>Action</th><th>Target</th></tr></thead><tbody>'+
     directory.audit.map(a=>'<tr>'+[a.stamp,a.actor,a.action,a.target].map(v=>'<td>'+esc(v)+'</td>').join("")+'</tr>').join("")+'</tbody></table></div></article>';
   async function change(payload){
    try{await api("/users",payload);$("#error").hidden=true;await render()}catch(err){error(err)}
   }
   $("#createUser").onsubmit=e=>{
    e.preventDefault();change({action:"create",name:$("#username").value,role:$("#newRole").value,password:$("#initial").value});
   };
   target.onclick=e=>{
    const action=e.target.dataset.manage;
    if(!action)return;
    const row=e.target.closest("[data-user]"),name=row.dataset.user;
    if(action==="reset"){
     $("#resetPanel").innerHTML='<form class="wrap">'+password("replacement","New password for "+esc(name))+'<button class="primary">Reset and sign out</button></form>'+hint;
     $("#resetPanel form").onsubmit=ev=>{ev.preventDefault();change({action,name,password:$("#replacement").value})};
     $("#replacement").focus();return;
    }
    if(confirm("Apply this change to "+name+"? Existing sessions will end."))change({action,name,role:row.querySelector("select").value});
   };
  }catch(err){error(err)}
 }
 return {start,show,render,clear};
})();

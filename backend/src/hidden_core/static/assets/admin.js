const $=id=>document.getElementById(id);let token=sessionStorage.getItem("hc_admin_token")||"";const headers=()=>({"Authorization":"Bearer "+token,"Content-Type":"application/json"});const number=n=>new Intl.NumberFormat("fr-FR").format(n||0);
function message(text,error=false){$("notice").textContent=text;$("notice").classList.toggle("error",error);$("notice").hidden=false;}
async function api(path,options={}){const r=await fetch(path,{...options,headers:{...headers(),...(options.headers||{})}});if(r.status===401||r.status===403){sessionStorage.removeItem("hc_admin_token");token="";showLogin("Session invalide ou expirée.");throw new Error("Authentification refusée");}if(!r.ok){const body=await r.json().catch(()=>({}));throw new Error(body.detail||("Erreur HTTP "+r.status));}return r.json();}
function showLogin(error=""){$("login").hidden=false;$("console").hidden=true;$("login-error").textContent=error;}
function showConsole(){$("login").hidden=true;$("console").hidden=false;}
async function loadStats(){const d=await api("/v1/admin/overview");const t=d.telemetry,r=d.risk;$("events").textContent=number(t.total_events);$("denied").textContent=number(t.denied);$("risks").textContent=number(r.high_or_critical);$("tokens").textContent=number(t.tokens);$("cost").textContent="$"+Number(t.cost_usd||0).toFixed(4);$("alerts").textContent=number(d.alerts);$("services").innerHTML=Object.entries(d.services).map(([k,v])=>'<span>'+k+': <b>'+v+'</b></span>').join("");}
function setForm(s){$("provider").value=s.model.provider;$("model-id").value=s.model.model_id;$("base-url").value=s.model.base_url||"";$("api-key-ref").value=s.model.api_key_ref||"";$("db-engine").value=s.database.engine;$("db-pool").value=s.database.pool_size;$("db-secret-ref").value=s.database.connection_secret_ref||"";$("cache-backend").value=s.cache.backend;$("redis-secret-ref").value=s.cache.redis_secret_ref||"";$("risk-medium").value=s.risk.medium_threshold;$("risk-high").value=s.risk.high_threshold;$("risk-critical").value=s.risk.critical_threshold;}
function getForm(){return{model:{provider:$("provider").value,model_id:$("model-id").value.trim(),base_url:$("base-url").value.trim()||null,api_key_ref:$("api-key-ref").value.trim()||null},database:{engine:$("db-engine").value,pool_size:Number($("db-pool").value),connection_secret_ref:$("db-secret-ref").value.trim()||null},cache:{backend:$("cache-backend").value,redis_secret_ref:$("redis-secret-ref").value.trim()||null},risk:{medium_threshold:Number($("risk-medium").value),high_threshold:Number($("risk-high").value),critical_threshold:Number($("risk-critical").value)}};}
async function connect(){token=$("token").value.trim();if(!token)return showLogin("Le jeton est obligatoire.");sessionStorage.setItem("hc_admin_token",token);try{const [settings]=await Promise.all([api("/v1/admin/settings"),loadStats()]);setForm(settings);showConsole();message("Connexion administrateur établie.");}catch(e){showLogin(e.message);}}
$("login-button").addEventListener("click",connect);$("token").addEventListener("keydown",e=>{if(e.key==="Enter")connect();});$("logout").addEventListener("click",()=>{sessionStorage.removeItem("hc_admin_token");token="";showLogin();});$("refresh").addEventListener("click",()=>loadStats().then(()=>message("Statistiques actualisées.")).catch(e=>message(e.message,true)));
$("settings-form").addEventListener("submit",async e=>{e.preventDefault();$("save").disabled=true;$("save-status").textContent="Enregistrement…";try{const s=await api("/v1/admin/settings",{method:"PUT",body:JSON.stringify(getForm())});setForm(s);$("save-status").textContent="Enregistré";message("Configuration enregistrée. OpenRouter utilise la clé serveur référencée par env:OPENROUTER_API_KEY.");}catch(err){$("save-status").textContent="Échec";message(err.message,true);}finally{$("save").disabled=false;}});
if(token){$("token").value=token;connect();}else showLogin();

$("test-openrouter").addEventListener("click",async()=>{$("test-openrouter").disabled=true;$("openrouter-status").textContent="Vérification…";try{const result=await api("/v1/admin/openrouter/test",{method:"POST"});$("openrouter-status").textContent="Clé valide"+(result.label?" — "+result.label:"")+(result.limit_remaining!=null?" — plafond restant : $"+result.limit_remaining:"");}catch(err){$("openrouter-status").textContent=err.message;}finally{$("test-openrouter").disabled=false;}});

async function loadFreePool(){const d=await api("/v1/admin/freepool");$("freepool-status").textContent=d.count+" modèles gratuits · dernière actualisation : "+(d.last_refresh||"pas encore actualisé")+(d.last_error?" · erreur : "+d.last_error:"");$("freepool-models").innerHTML=d.models.slice(0,40).map(m=>'<span><b>'+String(m.name||m.id).replace(/[&<>"]/g,'')+'</b><br><small>'+String(m.id).replace(/[&<>"]/g,'')+'</small></span>').join("")||"<span>Aucun modèle gratuit récupéré pour le moment.</span>";}
$("freepool-refresh").addEventListener("click",async()=>{$("freepool-refresh").disabled=true;try{const d=await api("/v1/admin/freepool/refresh",{method:"POST"});$("freepool-status").textContent=d.count+" modèles gratuits · actualisé";await loadFreePool();}catch(e){$("freepool-status").textContent=e.message;}finally{$("freepool-refresh").disabled=false;}});
const previousConnect=connect;
connect=async function(){await previousConnect();if(!$("console").hidden){try{await loadFreePool();}catch(e){$("freepool-status").textContent=e.message;}}};

$("login-button").addEventListener("click",()=>{setTimeout(()=>{if(!$("console").hidden)loadFreePool().catch(e=>{$("freepool-status").textContent=e.message;});},0);});
if(token){loadFreePool().catch(e=>{$("freepool-status").textContent=e.message;});}


async function loadShield(){
 const d=await api("/v1/admin/shield");
 $("shield-active").textContent=d.active?"ACTIVE":"INACTIVE";
 $("shield-agents").textContent=number(d.provisioned_agent_count);
 $("shield-rate").textContent=number(d.rate_limit)+" / "+number(d.window_seconds)+" s";
 $("shield-checks").textContent="Contrôles actifs : "+d.checks.join(" · ")+". Inspection du contenu métier : "+(d.content_inspection?"activée":"désactivée")+".";
}
const connectWithShield=connect;
connect=async function(){await connectWithShield();if(!$("console").hidden){try{await loadShield();}catch(e){$("shield-checks").textContent=e.message;}}};

$("login-button").addEventListener("click",()=>{setTimeout(()=>{if(!$"console").hidden)loadShield().catch(e=>{$("shield-checks").textContent=e.message;});},0);});
if(token){loadShield().catch(e=>{$("shield-checks").textContent=e.message;});}

const $=id=>document.getElementById(id);let token="";const headers=()=>({"Authorization":"Bearer "+token,"Content-Type":"application/json"});const number=n=>new Intl.NumberFormat("fr-FR").format(n||0);
function message(text,error=false){$("notice").textContent=text;$("notice").classList.toggle("error",error);$("notice").hidden=false;}
async function api(path,options={}){const r=await fetch(path,{...options,headers:{...headers(),...(options.headers||{})}});if(r.status===401||r.status===403){token="";showLogin("Session invalide ou expirée.");throw new Error("Authentification refusée");}if(!r.ok){const body=await r.json().catch(()=>({}));throw new Error(body.detail||("Erreur HTTP "+r.status));}return r.json();}
function showLogin(error=""){$("login").hidden=false;$("console").hidden=true;$("login-error").textContent=error;}
function showConsole(){$("login").hidden=true;$("console").hidden=false;}
async function loadStats(){const d=await api("/v1/admin/overview");const t=d.telemetry,r=d.risk;$("events").textContent=number(t.total_events);$("denied").textContent=number(t.denied);$("risks").textContent=number(r.high_or_critical);$("tokens").textContent=number(t.tokens);$("cost").textContent="$"+Number(t.cost_usd||0).toFixed(4);$("alerts").textContent=number(d.alerts);$("services").innerHTML=Object.entries(d.services).map(([k,v])=>'<span>'+k+': <b>'+v+'</b></span>').join("");}
function setForm(s){$("provider").value=s.model.provider;$("model-id").value=s.model.model_id;$("base-url").value=s.model.base_url||"";$("api-key-ref").value=s.model.api_key_ref||"";$("db-engine").value=s.database.engine;$("db-pool").value=s.database.pool_size;$("db-secret-ref").value=s.database.connection_secret_ref||"";$("cache-backend").value=s.cache.backend;$("redis-secret-ref").value=s.cache.redis_secret_ref||"";$("risk-medium").value=s.risk.medium_threshold;$("risk-high").value=s.risk.high_threshold;$("risk-critical").value=s.risk.critical_threshold;}
function getForm(){return{model:{provider:$("provider").value,model_id:$("model-id").value.trim(),base_url:$("base-url").value.trim()||null,api_key_ref:$("api-key-ref").value.trim()||null},database:{engine:$("db-engine").value,pool_size:Number($("db-pool").value),connection_secret_ref:$("db-secret-ref").value.trim()||null},cache:{backend:$("cache-backend").value,redis_secret_ref:$("redis-secret-ref").value.trim()||null},risk:{medium_threshold:Number($("risk-medium").value),high_threshold:Number($("risk-high").value),critical_threshold:Number($("risk-critical").value)}};}
async function connect(){token=$("token").value.trim();if(!token)return showLogin("Le jeton est obligatoire.");try{const [settings]=await Promise.all([api("/v1/admin/settings"),loadStats()]);setForm(settings);showConsole();message("Connexion administrateur établie.");}catch(e){showLogin(e.message);}}
$("login-button").addEventListener("click",connect);$("token").addEventListener("keydown",e=>{if(e.key==="Enter")connect();});$("logout").addEventListener("click",()=>{token="";showLogin();});$("refresh").addEventListener("click",()=>loadStats().then(()=>message("Statistiques actualisées.")).catch(e=>message(e.message,true)));
$("settings-form").addEventListener("submit",async e=>{e.preventDefault();$("save").disabled=true;$("save-status").textContent="Enregistrement…";try{const s=await api("/v1/admin/settings",{method:"PUT",body:JSON.stringify(getForm())});setForm(s);$("save-status").textContent="Enregistré";message("Configuration enregistrée. OpenRouter utilise la clé serveur référencée par env:OPENROUTER_API_KEY.");}catch(err){$("save-status").textContent="Échec";message(err.message,true);}finally{$("save").disabled=false;}});
showLogin();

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
 $("shield-checks").textContent="Contrôles actifs : "+d.checks.join(" · ")+". Mémoire : "+d.memory_max_events+" événements max. Cache mémoire : "+(d.memory_cache_max_entries??"n/a")+" entrées max. Cache navigateur : "+d.browser_cache_ttl_seconds+" s sur les assets. Agents en quarantaine : "+d.blocked_agent_count+". Inspection du contenu métier : désactivée.";
}
const connectWithShield=connect;
connect=async function(){await connectWithShield();if(!$("console").hidden){try{await loadShield();}catch(e){$("shield-checks").textContent=e.message;}}};

$("login-button").addEventListener("click",()=>{setTimeout(()=>{if(!$("console").hidden)loadShield().catch(e=>{$("shield-checks").textContent=e.message;});},0);});
if(token){loadShield().catch(e=>{$("shield-checks").textContent=e.message;});}


let routeRules=[];
const routeLabels={
 api_error:"Erreur API",latency:"Latence",risk:"Risque",content_verification:"Vérification contenu",
 agent_health:"Santé agent",language_mismatch:"Langue",manual:"Manuel",any:"Tous événements",
 verify_with_hidden_core:"Vérifier via HIDDEN CORE",hold_for_review:"Validation humaine",block:"Bloquer",
 retry_safe:"Relance idempotente",fallback_model:"Modèle de secours",quarantine_agent:"Quarantaine",
 normalize_contract:"Normaliser le contrat",translate_communication:"Traduction IA"
};
function renderRouteRules(){
 const root=$("route-rules-list");root.replaceChildren();
 if(!routeRules.length){const empty=document.createElement("p");empty.textContent="Aucune règle configurée. HIDDEN ROUTE appliquera le contrôle PEP par défaut.";root.append(empty);return;}
 for(const rule of routeRules){
  const card=document.createElement("article");card.className="route-rule";
  const title=document.createElement("b");title.textContent=rule.name+" · "+(routeLabels[rule.trigger]||rule.trigger);
  const detail=document.createElement("p");detail.textContent="Priorité "+rule.priority+" · "+(routeLabels[rule.route_action]||rule.route_action)+" · "+(rule.agent_id||"Tous les agents")+" · "+(rule.operation||"");
  const status=document.createElement("span");status.className="route-state";status.textContent=rule.enabled?"ACTIVE":"DÉSACTIVÉE";
  const remove=document.createElement("button");remove.type="button";remove.className="secondary";remove.textContent="Supprimer";
  remove.addEventListener("click",()=>{routeRules=routeRules.filter(x=>x.rule_id!==rule.rule_id);renderRouteRules();$("route-save-status").textContent="Modifications non enregistrées.";});
  const toggle=document.createElement("button");toggle.type="button";toggle.className="secondary";toggle.textContent=rule.enabled?"Désactiver":"Activer";
  toggle.addEventListener("click",()=>{rule.enabled=!rule.enabled;renderRouteRules();$("route-save-status").textContent="Modifications non enregistrées.";});
  card.append(title,status,detail,toggle,remove);root.append(card);
 }
}
async function loadRouteRules(){
 const data=await api("/v1/admin/route-rules");routeRules=data.rules||[];renderRouteRules();
}
$("route-trigger").addEventListener("change",()=>{
 const defaults={api_error:400,latency:1500,risk:50,content_verification:1,agent_health:1,language_mismatch:1,manual:1,any:1};
 $("route-threshold").value=defaults[$("route-trigger").value]||1;
});
$("route-add").addEventListener("click",()=>{
 const trigger=$("route-trigger").value,action=$("route-action").value;
 const targetModel=$("route-model").value.trim(),targetLanguage=$("route-language").value.trim();
 if(! $("route-name").value.trim()){$("route-status").textContent="Le nom de la règle est obligatoire.";return;}
 if(action==="fallback_model"&&!targetModel){$("route-status").textContent="Indiquez le modèle de secours.";return;}
 if(action==="translate_communication"&&trigger==="language_mismatch"&&!targetLanguage){$("route-status").textContent="Indiquez la langue cible.";return;}
 const threshold=Math.max(1,Number($("route-threshold").value)||400);
 const rule={
  rule_id:crypto.randomUUID(),name:$("route-name").value.trim(),enabled:true,
  priority:Math.max(1,Math.min(10000,Number($("route-priority").value)||100)),
  trigger,route_action:action,agent_id:$("route-agent").value.trim()||null,
  operation:$("route-operation").value.trim()||null,
  resource_prefix:$("route-resource").value.trim()||null,
  min_status_code:Math.max(400,Math.min(599,threshold)),
  min_latency_ms:threshold,min_risk_score:Math.min(100,threshold),
  content_verification:"failed",agent_health:"degraded",max_failure_count:1,
  target_model_id:targetModel||null,target_language:targetLanguage||null
 };
 renderRouteRules();$("route-status").textContent="Règle ajoutée localement. Enregistrez pour l'appliquer.";
 $("route-name").value="";
});
$("route-save").addEventListener("click",async()=>{
 $("route-save").disabled=true;$("route-save-status").textContent="Enregistrement…";
 try{
  const payload={version:1,rules:routeRules};
  const result=await api("/v1/admin/route-rules",{method:"PUT",body:JSON.stringify(payload)});
  routeRules=result.rules||[];renderRouteRules();$("route-save-status").textContent="Règles enregistrées.";
  message("Les règles HIDDEN ROUTE sont persistées et actives.");
 }catch(e){$("route-save-status").textContent=e.message;message(e.message,true);}
 finally{$("route-save").disabled=false;}
});
$("login-button").addEventListener("click",()=>{setTimeout(()=>{if(!$("console").hidden){loadRouteRules().catch(e=>{$("route-status").textContent=e.message;});loadRouteEvents().catch(e=>{$("route-events-list").textContent=e.message;});}},0);});

async function loadRouteEvents(){
 const events=await api("/v1/admin/route-events?limit=50");
 const root=$("route-events-list");root.replaceChildren();
 if(!events.length){const empty=document.createElement("p");empty.textContent="Aucun événement de routage observé.";root.append(empty);return;}
 for(const event of events){
  const card=document.createElement("article");card.className="route-rule";
  const title=document.createElement("b");title.textContent=(event.event_type||"event")+" · "+(event.observation_source||"API workload");
  const detail=document.createElement("p");detail.textContent=(event.subject||"agent inconnu")+" · "+(event.action||"action inconnue")+" · "+(event.resource||"ressource inconnue")+" · HTTP "+(event.http_status_code??"—")+" · "+(event.observed_latency_ms??"—")+" ms · PEP "+(event.pep_decision||"—")+" · "+(event.selected_action||"—");
  const time=document.createElement("span");time.className="route-state";time.textContent=event.observed_at||event.route_id||"";
  card.append(title,time,detail);root.append(card);
 }
}
$("route-events-refresh").addEventListener("click",()=>loadRouteEvents().catch(e=>message(e.message,true)));

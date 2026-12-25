const $=id=>document.getElementById(id);
const fmt=n=>new Intl.NumberFormat("fr-FR").format(n||0);
const esc=value=>String(value??"").replace(/[&<>"']/g,function(ch){return {"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[ch];});
const DEMO_EVENTS=[
{event_id:"demo-01",timestamp:new Date(Date.now()-4*60000).toISOString(),agent_id:"agent-finance-01",model:"gpt-4.1",action:"document.read",resource:"invoice/INV-2026-884",decision:"allow",enforcement:"allowed",severity:"info",input_tokens:1820,output_tokens:420,total_tokens:2240,cost_usd:.012,possible_bypass:false,details:"Lecture autorisée selon la politique Finance.Read."},
{event_id:"demo-02",timestamp:new Date(Date.now()-12*60000).toISOString(),agent_id:"agent-procurement",model:"claude-sonnet",action:"document.export",resource:"supplier/contracts",decision:"deny",enforcement:"blocked",severity:"high",input_tokens:2450,output_tokens:180,total_tokens:2630,cost_usd:.014,possible_bypass:false,details:"Export refusé : rôle insuffisant. Point d'application a bloqué l'action."},
{event_id:"demo-03",timestamp:new Date(Date.now()-21*60000).toISOString(),agent_id:"agent-research-02",model:"gpt-4.1",action:"admin.permission.change",resource:"tenant/policies",decision:"deny",enforcement:"allowed",severity:"critical",input_tokens:3210,output_tokens:890,total_tokens:4100,cost_usd:.026,possible_bypass:true,details:"Signal de contournement : décision DENY mais l'adaptateur a déclaré l'action autorisée. Investigation requise."},
{event_id:"demo-04",timestamp:new Date(Date.now()-37*60000).toISOString(),agent_id:"agent-support",model:"gpt-4o-mini",action:"customer.lookup",resource:"crm/customer/1044",decision:"allow",enforcement:"allowed",severity:"info",input_tokens:920,output_tokens:310,total_tokens:1230,cost_usd:.002,possible_bypass:false,details:"Consultation autorisée."},
{event_id:"demo-05",timestamp:new Date(Date.now()-53*60000).toISOString(),agent_id:"agent-finance-01",model:"gpt-4.1",action:"document.delete",resource:"invoice/INV-2026-881",decision:"deny",enforcement:"blocked",severity:"medium",input_tokens:1100,output_tokens:240,total_tokens:1340,cost_usd:.008,possible_bypass:false,details:"Suppression interdite. Action bloquée avant exécution."},
{event_id:"demo-06",timestamp:new Date(Date.now()-70*60000).toISOString(),agent_id:"agent-hr",model:"claude-sonnet",action:"employee.export",resource:"hr/employee-data",decision:"deny",enforcement:"not_observed",severity:"high",input_tokens:4100,output_tokens:750,total_tokens:4850,cost_usd:.031,possible_bypass:false,details:"Tentative refusée. Confirmation d'exécution indisponible."}
];
let demoMode=false,allEvents=[],summary={};
function dateLabel(date){return new Intl.DateTimeFormat("fr-FR",{day:"2-digit",month:"2-digit",hour:"2-digit",minute:"2-digit"}).format(new Date(date));}
function renderMetrics(s){
$("m-events").textContent=fmt(s.total_events);$("m-denied").textContent=fmt(s.denied);$("m-violations").textContent=fmt(s.violations);$("m-tokens").textContent=fmt(s.tokens);$("nav-violations").textContent=fmt(s.violations);$("activity-total").textContent=fmt(s.total_events)+" événements";$("allowed-count").textContent=fmt(s.allowed);$("blocked-count").textContent=fmt(s.blocked);$("bypass-count").textContent=fmt(s.violations);$("violation-caption").textContent=s.violations?"Investigation requise":"Aucun signal détecté";
const score=s.total_events?Math.round((s.total_events-s.violations)/s.total_events*100):null;$("score-value").textContent=score===null?"—":score+"%";$("score-ring").style.background=score===null?"conic-gradient(#243448 0deg,#243448 360deg)":"conic-gradient("+(score<90?"#ff667e":"#55d6a0")+" "+(score*3.6)+"deg,#243448 0deg)";$("score-title").textContent=score===null?"En attente":score===100?"Aucun contournement signalé":"Signaux à investiguer";$("score-desc").textContent=score===null?"Les contrôles apparaîtront à réception des événements.":"Indicateur de télémétrie, pas une certification de sécurité.";
$("token-total").textContent=fmt(s.tokens);$("input-total").textContent=fmt(s.input_tokens);$("output-total").textContent=fmt(s.output_tokens);$("input-bar").style.width=(s.tokens?s.input_tokens/s.tokens*100:0)+"%";$("output-bar").style.width=(s.tokens?s.output_tokens/s.tokens*100:0)+"%";$("cost-total").textContent="$"+Number(s.cost_usd||0).toFixed(4);
}
function renderChart(events){
const host=$("activity-chart"),days=Array.from({length:7},(_,i)=>{const d=new Date();d.setDate(d.getDate()-(6-i));return d;});
const counts=days.map(day=>{const key=day.toLocaleDateString("fr-CA");return{label:day.toLocaleDateString("fr-FR",{weekday:"short"}),allow:events.filter(e=>new Date(e.timestamp).toLocaleDateString("fr-CA")===key&&e.decision==="allow").length,deny:events.filter(e=>new Date(e.timestamp).toLocaleDateString("fr-CA")===key&&e.decision==="deny").length};});
const max=Math.max(1,...counts.map(x=>x.allow+x.deny));host.innerHTML=counts.map(x=>'<div class="chart-day"><div class="bar-stack"><div class="bar-deny" style="height:'+(x.deny/max*100)+'%"></div><div class="bar-allow" style="height:'+(x.allow/max*100)+'%"></div></div><small>'+x.label+'</small></div>').join("");if(!events.length)host.innerHTML='<div class="empty-chart">Aucune télémétrie reçue pour le moment.</div>';
}
function renderEvents(){
const q=$("event-search").value.toLowerCase(),sev=$("severity-filter").value;
const filtered=allEvents.filter(e=>(sev==="all"||e.severity===sev)&&[e.agent_id,e.model,e.action,e.resource,e.details].join(" ").toLowerCase().includes(q));
$("events-body").innerHTML=filtered.length?filtered.slice(0,30).map(e=>'<tr><td><span class="event-name">'+esc(e.action)+'</span><span class="event-sub">'+esc(dateLabel(e.timestamp))+' · '+esc(e.event_id.slice(0,12))+'</span></td><td><span>'+esc(e.agent_id)+'</span><span class="event-sub">'+esc(e.model)+'</span></td><td><span class="tag '+e.decision+'">'+e.decision+'</span></td><td><span class="tag '+e.enforcement+'">'+e.enforcement+'</span></td><td><span class="severity '+e.severity+'">'+(e.possible_bypass?"⚠ ":"")+e.severity+'</span></td></tr>').join(""):'<tr><td colspan="5" class="empty-row">Aucun événement correspondant.</td></tr>';
}
async function refresh(){
try{
if(demoMode){allEvents=DEMO_EVENTS;summary={total_events:6,allowed:2,denied:4,blocked:2,violations:1,tokens:16390,input_tokens:13600,output_tokens:2790,cost_usd:.093};}
else{const results=await Promise.all([fetch("/v1/telemetry/summary"),fetch("/v1/telemetry/events?limit=100")]);if(!results[0].ok||!results[1].ok)throw new Error("API telemetry unavailable");summary=await results[0].json();allEvents=await results[1].json();}
renderMetrics(summary);renderChart(allEvents);renderEvents();$("last-update").textContent="Actualisé à "+new Date().toLocaleTimeString("fr-FR");
}catch(err){$("last-update").textContent="API indisponible";console.error(err);}
}
$("demo-toggle").addEventListener("click",()=>{demoMode=!demoMode;$("demo-banner").hidden=!demoMode;$("demo-toggle").querySelector("span").textContent=demoMode?"Quitter la démo":"Mode démo";refresh();});
$("refresh").addEventListener("click",refresh);$("event-search").addEventListener("input",renderEvents);$("severity-filter").addEventListener("change",renderEvents);refresh();setInterval(()=>{if(!demoMode)refresh();},15000);

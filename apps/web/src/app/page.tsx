"use client";

import { useMemo, useState } from "react";
import type { FormEvent, ReactNode } from "react";
import { Activity, AlertTriangle, ArrowUpRight, Bell, CircleHelp, Database, Fingerprint, LayoutDashboard, LogOut, Search, Shield, ShieldCheck } from "lucide-react";

type Project = { id:string; name:string; owner:string; created_at:string };
type Finding = { id:string; project_id:string; title:string; status:string; evidence:string; created_at:string };
type Detection = { id:string; title:string; rationale:string; confidence:string; status:string; last_seen:string; event_ids:string[] };
type Event = { id:string; event_type:string; actor_key:string; resource_key:string; source:string; occurred_at:string };
type Page = "overview"|"detections"|"timeline"|"findings"|"ai-review";

export default function Home() {
  const [token,setToken]=useState("");
  const [draft,setDraft]=useState("");
  const [page,setPage]=useState<Page>("overview");
  const [projects,setProjects]=useState<Project[]>([]);
  const [findings,setFindings]=useState<Finding[]>([]);
  const [detections,setDetections]=useState<Detection[]>([]);
  const [events,setEvents]=useState<Event[]>([]);
  const [project,setProject]=useState("");
  const [query,setQuery]=useState("");
  const [error,setError]=useState("");
  const [busy,setBusy]=useState(false);
  async function get<T>(path:string):Promise<T>{const r=await fetch(path,{headers:{Authorization:"Bearer "+token}});if(!r.ok)throw new Error("API request failed ("+r.status+")");return r.json() as Promise<T>}
  async function connect(e:FormEvent){e.preventDefault();setToken(draft.trim());setBusy(true);setError("");try{
    const [p,f]=await Promise.all([getWith<Project[]>(draft,"/api/v1/projects"),getWith<Finding[]>(draft,"/api/v1/findings")]);
    setProjects(p);setFindings(f);const id=p[0]?.id??"";setProject(id);
    if(id){const [d,ev]=await Promise.all([getWith<Detection[]>(draft,"/api/v1/detections?project_id="+encodeURIComponent(id)),getWith<Event[]>(draft,"/api/v1/events?project_id="+encodeURIComponent(id)+"&limit=100")]);setDetections(d);setEvents(ev)}
  }catch(err){setError(err instanceof Error?err.message:"Connection failed")}finally{setBusy(false)}}
  async function getWith<T>(credential:string,path:string):Promise<T>{const r=await fetch(path,{headers:{Authorization:"Bearer "+credential}});if(!r.ok)throw new Error("API request failed ("+r.status+")");return r.json() as Promise<T>}
  const filtered=useMemo(()=>events.filter(x=>[x.id,x.event_type,x.actor_key,x.resource_key,x.source].join(" ").toLowerCase().includes(query.toLowerCase())),[events,query]);
  if(!token)return <main className="login"><section className="loginCard"><div className="logo"><ShieldCheck/></div><small>SECURITY INTELLIGENCE PLATFORM</small><h1>See the signal.<br/><i>Understand the story.</i></h1><p>Explainable detections, authorized assessments and evidence-led investigations.</p><form onSubmit={connect}><label htmlFor="token">SENTINEL API token</label><input id="token" type="password" value={draft} onChange={e=>setDraft(e.target.value)} placeholder="Paste viewer or analyst token" autoComplete="off"/><button disabled={busy||!draft.trim()}>{busy?"Connecting…":"Connect securely"} <ArrowUpRight size={16}/></button>{error&&<span className="error">{error}</span>}</form><footer>LOCAL API CONNECTION · BUILD 0.2</footer></section></main>;
  const nav:[Page,string,ReactNode][]=[["overview","Overview",<LayoutDashboard key="o"/>],["detections","Detections",<AlertTriangle key="d"/>],["timeline","Event timeline",<Activity key="t"/>],["findings","Findings",<Shield key="f"/>],["ai-review","AI review",<Activity key="ai"/>]];
  return <main className="shell"><aside className="sidebar"><div className="brand"><ShieldCheck/> SENTINEL <small>BETA</small></div><div className="workspace"><Database size={17}/> Security workspace <span>●</span></div><label>WORKSPACE</label>{nav.map(([id,name,icon])=><button key={id} className={page===id?"active":""} onClick={()=>setPage(id)}>{icon}{name}</button>)}<label>PLATFORM</label><div className="platform"><Fingerprint/> Identity & RBAC</div><div className="platform"><Database/> PostgreSQL</div><div className="sideBottom"><CircleHelp size={17}/> <a href="https://github.com/hunterkritik-byte/SENTINEL/tree/main/docs" target="_blank">Documentation</a><button onClick={()=>{setToken("");setDraft("")}}><LogOut size={16}/> Disconnect</button></div></aside>
  <section className="main"><header><span>Workspace / <b>{pageTitle(page)}</b></span><span className="status">● API connected <Bell size={16}/></span></header><div className="content"><div className="heading"><div><small>SECURITY OPERATIONS / {page.toUpperCase()}</small><h2>{pageTitle(page)}</h2><p>Investigate activity with traceable evidence and explainable signals.</p></div><span className="pill">{projects.length} PROJECTS</span></div>{error&&<div className="error">{error}</div>}
  {page==="overview"&&<><div className="stats"><Stat label="Projects" value={projects.length}/><Stat label="Findings" value={findings.length}/><Stat label="Detections" value={detections.length}/><Stat label="Events" value={events.length}/></div><div className="panel"><h3>Active workspace</h3>{projects.length?projects.map(p=><div className="line" key={p.id}><span><b>{p.name}</b><small>{p.id} · {p.owner}</small></span><span className="pill">REGISTERED</span></div>):<p>No projects available for this API role.</p>}</div><div className="panel"><h3>Recent detections</h3>{detections.slice(0,5).map(d=><div className="line" key={d.id}><span><b>{d.title}</b><small>{d.rationale}</small></span><span className="pill">{d.confidence}</span></div>)}</div></>}
  {page==="detections"&&<div className="panel"><h3>Explainable detections</h3>{detections.map(d=><article className="item" key={d.id}><b>{d.title}</b><p>{d.rationale}</p><small>{d.confidence} confidence · {d.event_ids.length} linked events · {d.status}</small></article>)}</div>}
  {page==="findings"&&<div className="panel"><h3>Finding register</h3>{findings.map(f=><article className="item" key={f.id}><b>{f.title}</b><p>{f.evidence}</p><small>{f.status} · {f.project_id}</small></article>)}</div>}
  {page==="ai-review"&&<AIReview token={token} projectId={project}/>}
  {page==="timeline"&&<div className="panel"><div className="search"><Search size={17}/><input value={query} onChange={e=>setQuery(e.target.value)} placeholder="Filter events by actor, resource, source…"/></div>{filtered.map(e=><div className="line" key={e.id}><span><b>{e.event_type}</b><small>{e.actor_key} → {e.resource_key} · {e.source}</small></span><time>{new Date(e.occurred_at).toLocaleString()}</time></div>)}</div>}
  <footer className="foot">SENTINEL SECURITY INTELLIGENCE · ALL MODEL OUTPUT REQUIRES HUMAN REVIEW</footer></div></section></main>;
}
function pageTitle(p:Page){return ({overview:"Overview",detections:"Detections",timeline:"Event timeline",findings:"Findings","ai-review":"AI evidence review"})[p]}
function Stat({label,value}:{label:string;value:number}){return <div className="stat"><small>{label}</small><strong>{value}</strong><span>LIVE FROM POSTGRESQL</span></div>}

function AIReview({token,projectId}:{token:string;projectId:string}){
 const [provider,setProvider]=useState("openai");const [prompt,setPrompt]=useState("Summarize the security-relevant observations and their evidence limitations.");const [evidence,setEvidence]=useState("");const [result,setResult]=useState<any>(null);const [error,setError]=useState("");const [busy,setBusy]=useState(false);
 async function run(e:React.FormEvent){e.preventDefault();setBusy(true);setError("");setResult(null);try{const r=await fetch("/api/v1/agent/analyze",{method:"POST",headers:{"Content-Type":"application/json",Authorization:"Bearer "+token},body:JSON.stringify({project_id:projectId,provider,prompt,evidence})});const body=await r.json();if(!r.ok)throw new Error(body.error??"AI analysis failed");setResult(body)}catch(err){setError(err instanceof Error?err.message:"AI analysis failed")}finally{setBusy(false)}}
 return <div className="panel"><h3>Bounded AI evidence review</h3><p>AI output is advisory. Evidence is treated as untrusted input; no tools or external actions are available to the model.</p><form className="aiForm" onSubmit={run}><label>Provider<select value={provider} onChange={e=>setProvider(e.target.value)}><option value="openai">OpenAI</option><option value="anthropic">Anthropic Claude</option><option value="google">Google</option><option value="groq">Groq</option><option value="openrouter">OpenRouter</option><option value="openai-compatible">Custom OpenAI-compatible endpoint</option></select></label><label>Analysis request<textarea value={prompt} onChange={e=>setPrompt(e.target.value)} rows={3}/></label><label>Redacted evidence or event context<textarea value={evidence} onChange={e=>setEvidence(e.target.value)} rows={8} maxLength={8000} placeholder="Paste redacted logs, event summaries, or evidence references…"/></label><button disabled={busy||!projectId||!prompt.trim()}>{busy?"Analyzing…":"Run bounded AI review"}</button></form>{error&&<p className="error">{error}</p>}{result&&<div className="aiResult"><h3>Analysis</h3><p>{result.analysis.summary}</p>{result.analysis.observations?.map((o:any,i:number)=><article className="item" key={i}><b>{o.title}</b><p>{o.explanation}</p><small>{o.confidence} confidence · Evidence: {o.evidence_refs.join(", ")||"none cited"}</small></article>)}{result.analysis.limitations?.map((x:string,i:number)=><p key={i}><small>Limitation: {x}</small></p>)}<small>Provider {result.provider} · Model {result.model} · Tokens {result.usage.input_tokens}+{result.usage.output_tokens} · Estimated cost ${Number(result.estimated_cost_usd).toFixed(5)}</small></div>}</div>
}

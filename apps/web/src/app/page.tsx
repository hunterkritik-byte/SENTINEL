"use client";

import { useMemo, useState } from "react";
import { Activity, AlertTriangle, ArrowUpRight, Bell, CircleHelp, Database, Fingerprint, LayoutDashboard, LogOut, Search, Shield, ShieldCheck } from "lucide-react";

type Project = { id:string; name:string; owner:string; created_at:string };
type Finding = { id:string; project_id:string; title:string; status:string; evidence:string; created_at:string };
type Detection = { id:string; title:string; rationale:string; confidence:string; status:string; last_seen:string; event_ids:string[] };
type Event = { id:string; event_type:string; actor_key:string; resource_key:string; source:string; occurred_at:string };
type Page = "overview"|"detections"|"timeline"|"findings";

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
  async function connect(e:React.FormEvent){e.preventDefault();setToken(draft.trim());setBusy(true);setError("");try{
    const [p,f]=await Promise.all([getWith<Project[]>(draft,"/api/v1/projects"),getWith<Finding[]>(draft,"/api/v1/findings")]);
    setProjects(p);setFindings(f);const id=p[0]?.id??"";setProject(id);
    if(id){const [d,ev]=await Promise.all([getWith<Detection[]>(draft,"/api/v1/detections?project_id="+encodeURIComponent(id)),getWith<Event[]>(draft,"/api/v1/events?project_id="+encodeURIComponent(id)+"&limit=100")]);setDetections(d);setEvents(ev)}
  }catch(err){setError(err instanceof Error?err.message:"Connection failed")}finally{setBusy(false)}}
  async function getWith<T>(credential:string,path:string):Promise<T>{const r=await fetch(path,{headers:{Authorization:"Bearer "+credential}});if(!r.ok)throw new Error("API request failed ("+r.status+")");return r.json() as Promise<T>}
  const filtered=useMemo(()=>events.filter(x=>[x.id,x.event_type,x.actor_key,x.resource_key,x.source].join(" ").toLowerCase().includes(query.toLowerCase())),[events,query]);
  if(!token)return <main className="login"><section className="loginCard"><div className="logo"><ShieldCheck/></div><small>SECURITY INTELLIGENCE PLATFORM</small><h1>See the signal.<br/><i>Understand the story.</i></h1><p>Explainable detections, authorized assessments and evidence-led investigations.</p><form onSubmit={connect}><label htmlFor="token">SENTINEL API token</label><input id="token" type="password" value={draft} onChange={e=>setDraft(e.target.value)} placeholder="Paste viewer or analyst token" autoComplete="off"/><button disabled={busy||!draft.trim()}>{busy?"Connecting…":"Connect securely"} <ArrowUpRight size={16}/></button>{error&&<span className="error">{error}</span>}</form><footer>LOCAL API CONNECTION · BUILD 0.2</footer></section></main>;
  const nav:[Page,string,React.ReactNode][]=[["overview","Overview",<LayoutDashboard key="o"/>],["detections","Detections",<AlertTriangle key="d"/>],["timeline","Event timeline",<Activity key="t"/>],["findings","Findings",<Shield key="f"/>]];
  return <main className="shell"><aside className="sidebar"><div className="brand"><ShieldCheck/> SENTINEL <small>BETA</small></div><div className="workspace"><Database size={17}/> Security workspace <span>●</span></div><label>WORKSPACE</label>{nav.map(([id,name,icon])=><button key={id} className={page===id?"active":""} onClick={()=>setPage(id)}>{icon}{name}</button>)}<label>PLATFORM</label><div className="platform"><Fingerprint/> Identity & RBAC</div><div className="platform"><Database/> PostgreSQL</div><div className="sideBottom"><CircleHelp size={17}/> <a href="https://github.com/hunterkritik-byte/SENTINEL/tree/main/docs" target="_blank">Documentation</a><button onClick={()=>{setToken("");setDraft("")}}><LogOut size={16}/> Disconnect</button></div></aside>
  <section className="main"><header><span>Workspace / <b>{pageTitle(page)}</b></span><span className="status">● API connected <Bell size={16}/></span></header><div className="content"><div className="heading"><div><small>SECURITY OPERATIONS / {page.toUpperCase()}</small><h2>{pageTitle(page)}</h2><p>Investigate activity with traceable evidence and explainable signals.</p></div><span className="pill">{projects.length} PROJECTS</span></div>{error&&<div className="error">{error}</div>}
  {page==="overview"&&<><div className="stats"><Stat label="Projects" value={projects.length}/><Stat label="Findings" value={findings.length}/><Stat label="Detections" value={detections.length}/><Stat label="Events" value={events.length}/></div><div className="panel"><h3>Active workspace</h3>{projects.length?projects.map(p=><div className="line" key={p.id}><span><b>{p.name}</b><small>{p.id} · {p.owner}</small></span><span className="pill">REGISTERED</span></div>):<p>No projects available for this API role.</p>}</div><div className="panel"><h3>Recent detections</h3>{detections.slice(0,5).map(d=><div className="line" key={d.id}><span><b>{d.title}</b><small>{d.rationale}</small></span><span className="pill">{d.confidence}</span></div>)}</div></>}
  {page==="detections"&&<div className="panel"><h3>Explainable detections</h3>{detections.map(d=><article className="item" key={d.id}><b>{d.title}</b><p>{d.rationale}</p><small>{d.confidence} confidence · {d.event_ids.length} linked events · {d.status}</small></article>)}</div>}
  {page==="findings"&&<div className="panel"><h3>Finding register</h3>{findings.map(f=><article className="item" key={f.id}><b>{f.title}</b><p>{f.evidence}</p><small>{f.status} · {f.project_id}</small></article>)}</div>}
  {page==="timeline"&&<div className="panel"><div className="search"><Search size={17}/><input value={query} onChange={e=>setQuery(e.target.value)} placeholder="Filter events by actor, resource, source…"/></div>{filtered.map(e=><div className="line" key={e.id}><span><b>{e.event_type}</b><small>{e.actor_key} → {e.resource_key} · {e.source}</small></span><time>{new Date(e.occurred_at).toLocaleString()}</time></div>)}</div>}
  <footer className="foot">SENTINEL SECURITY INTELLIGENCE · ALL MODEL OUTPUT REQUIRES HUMAN REVIEW</footer></div></section></main>;
}
function pageTitle(p:Page){return ({overview:"Overview",detections:"Detections",timeline:"Event timeline",findings:"Findings"})[p]}
function Stat({label,value}:{label:string;value:number}){return <div className="stat"><small>{label}</small><strong>{value}</strong><span>LIVE FROM POSTGRESQL</span></div>}

import { useCallback, useEffect, useMemo, useState } from "react";
import type { FormEvent, ReactNode } from "react";
import {
  Activity, AlertTriangle, ArrowUpRight, Bell, Network,
  ChevronDown, CircleHelp, Command, Database, Fingerprint, Gauge, LayoutDashboard,
  LockKeyhole, LogOut, Menu, Search, Shield, ShieldCheck, Sparkles, X
} from "lucide-react";

type Project = { id: string; name: string; owner: string; created_at: string };
type Finding = { id: string; project_id: string; title: string; status: string; evidence: string; created_at: string };
type Detection = {
  id: string; project_id: string; asset_id: string; rule_id: string; title: string;
  rationale: string; confidence: string; first_seen: string; last_seen: string;
  event_ids: string[]; evidence_ids: string[]; status: string;
};
type Event = {
  id: string; asset_id: string; source: string; event_type: string; actor_key: string;
  resource_key: string; occurred_at: string; received_at: string; evidence_id: string;
};
type Asset = { id: string; project_id: string; kind: string; value: string; authorization: string; created_at: string };
type VerifiedPoC = { id:string; finding_id:string; status:"fixture_reproduced"|"not_reproduced"; fixture_name:string; fixture_sha256:string; created_at:string };
type Page = "overview" | "detections" | "timeline" | "findings" | "surface";

const fmt = (value?: string) => value ? new Date(value).toLocaleString() : "—";
const short = (value: string) => value.length > 26 ? value.slice(0, 23) + "…" : value;

async function api<T>(path: string, token: string): Promise<T> {
  const response = await fetch(path, { headers: { Authorization: `Bearer ${token}`, Accept: "application/json" } });
  if (!response.ok) {
    const body = await response.json().catch(() => ({}));
    throw new Error(body.error ?? `API request failed (${response.status})`);
  }
  return response.json() as Promise<T>;
}

export default function App() {
  const [token, setToken] = useState("");
  const [draft, setDraft] = useState("");
  const [page, setPage] = useState<Page>("overview");
  const [projects, setProjects] = useState<Project[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [detections, setDetections] = useState<Detection[]>([]);
  const [events, setEvents] = useState<Event[]>([]);
  const [assets, setAssets] = useState<Asset[]>([]);
  const [project, setProject] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [online, setOnline] = useState(false);
  const [query, setQuery] = useState("");
  const [mobileMenu, setMobileMenu] = useState(false);

  const refresh = useCallback(async (credential: string) => {
    setLoading(true); setError("");
    try {
      const [p, f] = await Promise.all([
        api<Project[]>("/api/v1/projects", credential),
        api<Finding[]>("/api/v1/findings", credential)
      ]);
      setProjects(p); setFindings(f);
      const selected = project || p[0]?.id || "";
      setProject(selected);
      if (selected) {
        const [d, e, a] = await Promise.all([
          api<Detection[]>(`/api/v1/detections?project_id=${encodeURIComponent(selected)}`, credential),
          api<Event[]>(`/api/v1/events?project_id=${encodeURIComponent(selected)}&limit=100`, credential),
          api<Asset[]>(`/api/v1/assets?project_id=${encodeURIComponent(selected)}`, credential)
        ]);
        setDetections(d); setEvents(e); setAssets(a);
      } else { setDetections([]); setEvents([]); setAssets([]); }
      setOnline(true);
    } catch (err) {
      setOnline(false); setError(err instanceof Error ? err.message : "Unable to connect to SENTINEL");
    } finally { setLoading(false); }
  }, [project]);

  useEffect(() => { if (token) void refresh(token); }, [token, refresh]);

  const projectFindings = useMemo(() => findings.filter(f=>f.project_id===project), [findings,project]);

  const filteredEvents = useMemo(() => events.filter(e =>
    [e.id, e.event_type, e.actor_key, e.resource_key, e.source].join(" ").toLowerCase().includes(query.toLowerCase())
  ), [events, query]);

  const signIn = async (event: FormEvent) => {
    event.preventDefault();
    if (!draft.trim()) return;
    setToken(draft.trim());
  };

  if (!token) return <main className="login-shell">
    <div className="login-glow glow-a" /><div className="login-glow glow-b" />
    <section className="login-card">
      <div className="brand-mark"><ShieldCheck size={25} /></div>
      <div className="eyebrow"><span className="pulse" /> SECURITY INTELLIGENCE PLATFORM</div>
      <h1>See the signal.<br /><em>Understand the story.</em></h1>
      <p className="login-copy">A unified workspace for explainable detections, authorized assessments, and evidence-led investigations.</p>
      <form onSubmit={signIn} className="login-form">
        <label htmlFor="api-token">SENTINEL API token</label>
        <div className="token-input"><LockKeyhole size={17} /><input id="api-token" type="password" value={draft} onChange={e => setDraft(e.target.value)} placeholder="Paste a viewer or analyst token" autoComplete="off" /><button type="submit" aria-label="Connect"><ArrowUpRight size={18} /></button></div>
        <span className="field-note">Token stays in memory for this tab and is not saved to browser storage.</span>
      </form>
      <div className="login-footer"><span><span className="tiny-dot" /> LOCAL API CONNECTION</span><span>BUILD 0.1.0</span></div>
    </section>
  </main>;

  return <div className="app-shell">
    <aside className={`sidebar ${mobileMenu ? "sidebar-open" : ""}`}>
      <div className="brand"><div className="brand-mark small"><ShieldCheck size={20} /></div><span>SENTINEL</span><span className="brand-beta">BETA</span><button className="mobile-close" onClick={() => setMobileMenu(false)}><X size={18} /></button></div>
      <div className="workspace"><div className="workspace-icon"><Command size={16} /></div><div><strong>Security workspace</strong><small>Local environment</small></div><ChevronDown size={15} /></div>
      <div className="nav-label">WORKSPACE</div>
      <nav>
        <NavItem icon={<LayoutDashboard size={18}/>} label="Overview" active={page==="overview"} onClick={()=>{setPage("overview");setMobileMenu(false);}} />
        <NavItem icon={<AlertTriangle size={18}/>} label="Detections" count={detections.length} active={page==="detections"} onClick={()=>{setPage("detections");setMobileMenu(false);}} />
        <NavItem icon={<Activity size={18}/>} label="Event timeline" active={page==="timeline"} onClick={()=>{setPage("timeline");setMobileMenu(false);}} />
        <NavItem icon={<Shield size={18}/>} label="Findings" count={findings.length} active={page==="findings"} onClick={()=>{setPage("findings");setMobileMenu(false);}} />
        <NavItem icon={<Network size={18}/>} label="Surface Mapper" count={assets.length} active={page==="surface"} onClick={()=>{setPage("surface");setMobileMenu(false);}} />
      </nav>
      <div className="nav-label tools-label">PLATFORM</div>
      <div className="platform-link"><Database size={17}/> PostgreSQL <span className="connected-dot" /></div>
      <div className="platform-link"><Fingerprint size={17}/> Identity & RBAC</div>
      <div className="sidebar-bottom">
        <div className="help-card"><div className="help-icon"><CircleHelp size={17}/></div><strong>Need a hand?</strong><p>Explore the API and investigation guides.</p><a href="https://github.com/hunterkritik-byte/SENTINEL/tree/main/docs" target="_blank" rel="noreferrer">Open documentation <ArrowUpRight size={13}/></a></div>
        <button className="profile" onClick={()=>{setToken("");setDraft("");}}><div className="avatar">S</div><div><strong>API session</strong><small>Disconnect securely</small></div><LogOut size={16}/></button>
      </div>
    </aside>

    {mobileMenu && <button className="scrim" aria-label="Close menu" onClick={()=>setMobileMenu(false)} />}
    <main className="main-area">
      <header className="topbar">
        <div className="top-left"><button className="menu-button" onClick={()=>setMobileMenu(true)}><Menu size={20}/></button><div className="breadcrumbs">Workspace <span>/</span> <strong>{pageTitle(page)}</strong></div></div>
        <div className="top-actions"><div className={`connection ${online?"online":"offline"}`}><span />{online?"API connected":"API disconnected"}</div><button className="icon-button" title="Notifications"><Bell size={18}/><i /></button><div className="top-avatar">S</div></div>
      </header>
      <div className="content">
        <div className="page-heading"><div><div className="eyebrow">SECURITY OPERATIONS <span>/</span> {page.toUpperCase()}</div><h2>{pageTitle(page)}</h2><p>{pageDescription(page)}</p></div><div className="heading-actions"><button className="ghost-button" onClick={()=>void refresh(token)} disabled={loading}>{loading?"Refreshing…":"↻ Refresh"}</button><button className="primary-button" onClick={()=>setPage("timeline")}><Activity size={16}/> Investigate activity</button></div></div>
        {error && <div className="error-banner"><AlertTriangle size={17}/><span>{error}</span><button onClick={()=>void refresh(token)}>Retry</button></div>}
        {page==="overview" && <Overview projects={projects} findings={findings} detections={detections} events={events} setPage={setPage}/>}
        {page==="detections" && <Detections items={detections} />}
        {page==="timeline" && <Timeline items={filteredEvents} query={query} setQuery={setQuery}/>}
        {page==="findings" && <Findings items={projectFindings} token={token} projectId={project}/>}
        {page==="surface" && <SurfaceMapper assets={assets} project={projects.find(p=>p.id===project)} />}
        <footer className="page-footer"><span>© 2026 SENTINEL SECURITY INTELLIGENCE</span><span><span className="tiny-dot"/> All detection signals require human review</span></footer>
      </div>
    </main>
  </div>;
}

function NavItem({icon,label,count,active,onClick}:{icon:ReactNode;label:string;count?:number;active:boolean;onClick:()=>void}) {
  return <button className={`nav-item ${active?"active":""}`} onClick={onClick}>{icon}<span>{label}</span>{count!==undefined&&<b>{count}</b>}</button>;
}
function pageTitle(page:Page){return ({overview:"Overview",detections:"Detections",timeline:"Event timeline",findings:"Findings",surface:"Surface Mapper"})[page];}
function pageDescription(page:Page){return ({overview:"Your security posture, distilled into one clear view.",detections:"Understand unusual behavior with explainable, evidence-linked signals.",timeline:"Follow the sequence of activity across authorized assets.",findings:"Review tracked security findings and their current validation state.",surface:"Explore the authorized assets registered to this project and their relationships."})[page];}

function Overview({projects,findings,detections,events,setPage}:{projects:Project[];findings:Finding[];detections:Detection[];events:Event[];setPage:(p:Page)=>void}) {
  const needsReview=detections.filter(d=>d.status==="needs_review").length;
  const latest=[...detections].sort((a,b)=>new Date(b.last_seen).getTime()-new Date(a.last_seen).getTime()).slice(0,4);
  return <>
    <div className="welcome-banner"><div className="welcome-orb"><Sparkles size={25}/></div><div><span className="welcome-kicker">YOUR INVESTIGATION SPACE</span><h3>Clarity over noise.</h3><p>Correlate behavior, trace evidence, and make better security decisions.</p></div><div className="welcome-meta"><span>ENGINE STATUS</span><strong><span className="pulse"/> ADVISORY MODE</strong><small>Human review required</small></div></div>
    <div className="stat-grid">
      <StatCard icon={<Database/>} label="Tracked projects" value={projects.length} note="PostgreSQL-backed" trend="neutral"/>
      <StatCard icon={<AlertTriangle/>} label="Detection signals" value={detections.length} note="Current project" trend={detections.length?"up":"neutral"}/>
      <StatCard icon={<ShieldCheck/>} label="Tracked findings" value={findings.length} note="Across workspace" trend="neutral"/>
      <StatCard icon={<Activity/>} label="Events in view" value={events.length} note="Latest 100 events" trend="neutral"/>
    </div>
    <div className="section-grid">
      <section className="panel activity-panel"><div className="panel-head"><div><span className="panel-kicker">INVESTIGATION FEED</span><h3>Recent detection signals</h3></div><button className="text-button" onClick={()=>setPage("detections")}>View all <ArrowUpRight size={14}/></button></div>
        {latest.length?latest.map(d=><DetectionRow key={d.id} item={d}/>):<EmptyState title="No detection signals yet" detail="When authorized telemetry is correlated, explainable findings will appear here."/>}
      </section>
      <section className="panel posture-panel"><div className="panel-head"><div><span className="panel-kicker">WORKSPACE HEALTH</span><h3>System overview</h3></div><Gauge size={19} className="muted-icon"/></div>
        <div className="health-row"><div className="health-icon good"><Database size={17}/></div><div><strong>Persistent storage</strong><small>PostgreSQL connected through API</small></div><span className="status-pill good">Ready</span></div>
        <div className="health-row"><div className="health-icon blue"><Fingerprint size={17}/></div><div><strong>Access control</strong><small>Bearer authentication + RBAC</small></div><span className="status-pill good">Active</span></div>
        <div className="health-row"><div className="health-icon violet"><Activity size={17}/></div><div><strong>Detection engine</strong><small>Explainable correlation rules</small></div><span className="status-pill info">Advisory</span></div>
        <div className="health-note"><LockKeyhole size={15}/> No active scanning or automatic response is enabled.</div>
      </section>
    </div>
    <section className="panel projects-panel"><div className="panel-head"><div><span className="panel-kicker">SCOPE INVENTORY</span><h3>Projects</h3></div><span className="count-label">{projects.length} total</span></div>
      {projects.length?<div className="table-wrap"><table><thead><tr><th>PROJECT</th><th>OWNER</th><th>CREATED</th><th>STATUS</th></tr></thead><tbody>{projects.slice(0,6).map(p=><tr key={p.id}><td><span className="project-symbol">{p.name.slice(0,1).toUpperCase()}</span><strong>{p.name}</strong><small className="sub-id">{p.id}</small></td><td>{p.owner}</td><td>{fmt(p.created_at)}</td><td><span className="status-pill good">Registered</span></td></tr>)}</tbody></table></div>:<EmptyState title="No projects registered" detail="Create a project through the authorized SENTINEL API to begin organizing assets."/>}
    </section>
    <div className="disclaimer"><Shield size={16}/><p><strong>Signals are not verdicts.</strong> Detection output is advisory and may contain false positives. Review source telemetry and linked evidence before drawing conclusions.</p></div>
  </>;
}
function SurfaceMapper({assets,project}:{assets:Asset[];project?:Project}) {
  const [selected,setSelected]=useState("");
  const active=assets.find(a=>a.id===selected) ?? assets[0];
  const groups=useMemo(()=>assets.reduce<Record<string,Asset[]>>((out,a)=>{(out[a.kind]??=[]).push(a);return out;},{}),[assets]);
  const kindLabel=(kind:string)=>({"domain":"Domain","application":"Application","repository":"Repository","cloud-account":"Cloud account"}[kind]??kind);
  return <section className="panel surface-panel">
    <div className="panel-head"><div><span className="panel-kicker">AUTHORIZED ASSET INVENTORY</span><h3>Project surface graph</h3></div><span className="count-label">{assets.length} registered assets</span></div>
    <div className="surface-notice"><ShieldCheck size={16}/><span>This view maps assets already registered in the selected project. It does not perform network discovery or probe targets.</span></div>
    {assets.length===0?<EmptyState title="No authorized assets registered" detail="Register a domain, application, repository, or cloud account with an authorization reference to begin building this graph."/> :<>
      <div className="surface-graph"><div className="surface-root"><Network size={18}/><div><strong>{project?.name??"Selected project"}</strong><small>PROJECT · ROOT NODE</small></div></div><div className="surface-connector" />
        <div className="surface-nodes">{assets.map((asset,i)=><button key={asset.id} className={"surface-node "+(active?.id===asset.id?"selected":"")} onClick={()=>setSelected(asset.id)}><span className="surface-node-line"/><span className="surface-node-icon"><Shield size={16}/></span><span className="surface-node-copy"><strong>{asset.value}</strong><small>{kindLabel(asset.kind)} · {asset.id}</small></span><span className="surface-node-index">{String(i+1).padStart(2,"0")}</span></button>)}</div>
      </div><div className="surface-details"><div><span className="panel-kicker">SELECTED NODE</span><h3>{active?.value}</h3><p>{kindLabel(active?.kind??"asset")} · Registered {fmt(active?.created_at)}</p></div><div className="surface-meta"><span>Asset ID</span><code>{active?.id}</code><span>Authorization reference</span><code>{active?.authorization}</code></div></div>
      <div className="surface-groups">{Object.entries(groups).map(([kind,list])=><div key={kind} className="surface-group"><span>{kindLabel(kind)}</span><strong>{list.length}</strong></div>)}</div>
    </>}
  </section>;
}
function StatCard({icon,label,value,note,trend}:{icon:React.ReactNode;label:string;value:number;note:string;trend:"up"|"neutral"}) {
  return <div className="stat-card"><div className="stat-top"><div className="stat-icon">{icon}</div>{trend==="up"?<span className="stat-trend"><ArrowUpRight size={14}/> Signals</span>:<span className="stat-neutral">LIVE DATA</span>}</div><div className="stat-value">{value.toLocaleString()}</div><div className="stat-label">{label}</div><div className="stat-note">{note}</div></div>;
}
function DetectionRow({item}:{item:Detection}) {
  return <div className="detection-row"><div className="detection-symbol"><AlertTriangle size={17}/></div><div className="detection-main"><strong>{item.title}</strong><small>{item.rule_id} · {item.event_ids?.length??0} linked events</small><p>{item.rationale}</p></div><div className="detection-side"><span className={`confidence ${item.confidence}`}>{item.confidence} confidence</span><small>{fmt(item.last_seen)}</small></div></div>;
}
function Detections({items}:{items:Detection[]}) {
  return <section className="panel full-panel"><div className="panel-head"><div><span className="panel-kicker">CORRELATED ANOMALIES</span><h3>Explainable detection signals</h3></div><span className="count-label">{items.length} results</span></div>{items.length?items.map(d=><DetectionRow key={d.id} item={d}/>):<EmptyState title="Nothing to investigate right now" detail="No persisted detections were returned for the selected project."/>}</section>;
}
function Timeline({items,query,setQuery}:{items:Event[];query:string;setQuery:(v:string)=>void}) {
  return <section className="panel full-panel"><div className="panel-head"><div><span className="panel-kicker">EVENT STREAM</span><h3>Activity timeline</h3></div><span className="count-label">{items.length} events</span></div><div className="table-toolbar"><div className="search-box"><Search size={16}/><input value={query} onChange={e=>setQuery(e.target.value)} placeholder="Filter actor, event, resource…"/></div><span className="muted-caption">Latest 100 · newest first</span></div>{items.length?<div className="table-wrap"><table><thead><tr><th>EVENT</th><th>ACTOR</th><th>RESOURCE</th><th>OBSERVED</th><th>EVIDENCE</th></tr></thead><tbody>{items.map(e=><tr key={e.id}><td><strong>{e.event_type}</strong><small className="sub-id">{short(e.id)}</small></td><td>{e.actor_key||"—"}</td><td>{e.resource_key||"—"}</td><td>{fmt(e.occurred_at)}</td><td>{e.evidence_id?<span className="status-pill good">Linked</span>:<span className="muted-caption">None</span>}</td></tr>)}</tbody></table></div>:<EmptyState title="No events match this view" detail="Ingest authorized, redacted telemetry or adjust your filter."/>}</section>;
}
function Findings({items,token,projectId}:{items:Finding[];token:string;projectId:string}) {
 const [selected,setSelected]=useState(""); const [fixtureName,setFixtureName]=useState("offline-fixture.txt");
 const [fixture,setFixture]=useState(""); const [expected,setExpected]=useState(""); const [observed,setObserved]=useState("");
 const [summary,setSummary]=useState("Controlled offline reproduction fixture"); const [reports,setReports]=useState<Record<string,VerifiedPoC[]>>({});
 const [busy,setBusy]=useState(false); const [message,setMessage]=useState("");
 useEffect(()=>{if(items.length&&!items.some(f=>f.id===selected))setSelected(items[0].id);},[items,selected]);
 const load=useCallback(async()=>{if(!projectId)return;try{const pairs=await Promise.all(items.map(async f=>[f.id,await api<VerifiedPoC[]>(`/api/v1/findings/${encodeURIComponent(f.id)}/verified-poc?project_id=${encodeURIComponent(projectId)}`,token)] as const));setReports(Object.fromEntries(pairs));}catch(e){setMessage(e instanceof Error?e.message:"Unable to load verification reports.");}},[items,projectId,token]);
 useEffect(()=>{void load();},[load]);
 const run=async(e:FormEvent)=>{e.preventDefault();if(!selected)return;setBusy(true);setMessage("");try{const response=await fetch(`/api/v1/findings/${encodeURIComponent(selected)}/verified-poc?project_id=${encodeURIComponent(projectId)}`,{method:"POST",headers:{Authorization:`Bearer ${token}`,"Content-Type":"application/json",Accept:"application/json"},body:JSON.stringify({fixture_name:fixtureName,fixture,expected_marker:expected,observed_marker:observed,analysis_summary:summary})});const data=await response.json().catch(()=>({}));if(!response.ok)throw new Error(data.error??`Verification failed (${response.status})`);setMessage("Offline fixture check recorded. This does not establish live exploitability.");setFixture("");setExpected("");setObserved("");await load();}catch(e){setMessage(e instanceof Error?e.message:"Unable to verify fixture.");}finally{setBusy(false);}};
 const current=items.find(f=>f.id===selected);
 return <div className="poc-workspace"><section className="panel full-panel"><div className="panel-head"><div><span className="panel-kicker">SECURITY REGISTER</span><h3>Tracked findings</h3></div><span className="count-label">{items.length} total</span></div>{items.length?<div className="table-wrap"><table><thead><tr><th>FINDING</th><th>STATE</th><th>CREATED</th><th>FIXTURE CHECKS</th></tr></thead><tbody>{items.map(f=><tr key={f.id}><td><strong>{f.title}</strong><small className="sub-id">{f.id}</small></td><td><span className="status-pill info">{f.status}</span></td><td>{fmt(f.created_at)}</td><td>{(reports[f.id]??[]).length}</td></tr>)}</tbody></table></div>:<EmptyState title="No findings recorded" detail="Select a project with findings to review verification evidence."/>}</section>
 <section className="panel poc-panel"><div className="panel-head"><div><span className="panel-kicker">OFFLINE EVIDENCE WORKBENCH</span><h3>Verified PoC fixture review</h3></div><span className="status-pill info">No code execution</span></div>
 <div className="poc-warning"><ShieldCheck size={16}/><span>Only inert fixture text is checked. No submitted code is executed, no exploit payloads are generated, and no target is contacted. A fixture match is not proof of live exploitability.</span></div>
 {items.length>0&&<form className="poc-form" onSubmit={e=>void run(e)}><label>Finding<select value={selected} onChange={e=>setSelected(e.target.value)}>{items.map(f=><option key={f.id} value={f.id}>{f.title} · {f.id}</option>)}</select></label>
 <label>Fixture name<input value={fixtureName} onChange={e=>setFixtureName(e.target.value)} required maxLength={120}/></label>
 <label>Offline fixture content<textarea value={fixture} onChange={e=>setFixture(e.target.value)} required maxLength={65536} rows={5} placeholder="Paste inert fixture text for marker verification."/></label>
 <div className="poc-fields"><label>Expected marker<input value={expected} onChange={e=>setExpected(e.target.value)} required maxLength={256}/></label><label>Observed marker<input value={observed} onChange={e=>setObserved(e.target.value)} required maxLength={256}/></label></div>
 <label>Analysis note<input value={summary} onChange={e=>setSummary(e.target.value)} maxLength={500}/></label><button className="primary-button" disabled={busy||!fixture.trim()||!expected.trim()||!observed.trim()}>{busy?"Checking fixture…":"Verify offline fixture"}</button></form>}
 {message&&<div className="poc-message" role="status">{message}</div>}<div className="poc-history"><div className="panel-kicker">RECORDED EVIDENCE {current?"· "+current.id:""}</div>{(reports[selected]??[]).length?(reports[selected]??[]).map(r=><article className="poc-record" key={r.id}><div><strong>{r.fixture_name}</strong><small>{r.fixture_sha256}</small></div><span className={r.status==="fixture_reproduced"?"status-pill good":"status-pill info"}>{r.status==="fixture_reproduced"?"Fixture reproduced":"Not reproduced"}</span><time>{fmt(r.created_at)}</time></article>):<p className="muted-caption">No fixture verification reports recorded for this finding.</p>}</div></section></div>;
}
function EmptyState({title,detail}:{title:string;detail:string}) {
  return <div className="empty-state"><div className="empty-icon"><ShieldCheck size={21}/></div><strong>{title}</strong><p>{detail}</p></div>;
}

import { Fragment, useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { FormEvent } from "react";

type EventRecord = {
  event_id: string; timestamp: string; source: string; event_type: string;
  host: string; source_ip?: string | null; destination_ip?: string | null;
  username?: string | null; process_name?: string | null; command_line?: string | null;
  domain?: string | null; data_origin: string;
};
type Alert = {
  alert_id: string; rule_id: string; title: string; description: string;
  severity: "Critical" | "High" | "Medium" | "Low" | "Informational";
  mitre_attack: string[]; event_ids: string[]; created_at: string;
  status: "New" | "In Progress" | "Closed";
};
type PcapResult = { packet_count:number; protocol_counts:Record<string,number>; top_talkers:{ip:string;packets:number}[]; top_conversations:{flow:string;packets:number}[]; dns_queries:{name:string;source_ip:string;destination_ip:string}[]; findings:{rule_id:string;severity:string;source_ip:string;distinct_destination_ports:number;description:string}[]; analysis_note:string };
type Incident = { incident_id:string; title:string; description:string; severity:"Critical"|"High"|"Medium"|"Low"; status:"Open"|"Investigating"|"Contained"|"Resolved"|"Closed"; assignee?:string|null; alert_ids:string[]; event_ids:string[]; analyst_notes:{note:string;created_at:string}[]; created_at:string };
type Metrics = {
  total_events: number; total_alerts: number; total_incidents: number; open_alerts: number;
  events_by_source?: Record<string, number>; alerts_by_severity?: Record<string, number>;
};
const API = (import.meta.env.VITE_API_BASE_URL || "").replace(/\/$/, "");
const emptyEvent = {
  source: "windows", event_type: "authentication_failure", host: "",
  source_ip: "", destination_ip: "", username: "", process_name: "", command_line: "", domain: ""
};

export default function App() {
  const [tab, setTab] = useState<"overview" | "alerts" | "events" | "ingest" | "incidents" | "pcap">("overview");
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [events, setEvents] = useState<EventRecord[]>([]);
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [pcapResult, setPcapResult] = useState<PcapResult | null>(null);
  const pcapRef = useRef<HTMLInputElement>(null);
  const [metrics, setMetrics] = useState<Metrics>({ total_events: 0, total_alerts: 0, total_incidents: 0, open_alerts: 0 });
  const [apiState, setApiState] = useState<"checking" | "online" | "offline">("checking");
  const [apiKey, setApiKey] = useState("");
  const [showApiKey, setShowApiKey] = useState(false);
  const [lastRefresh, setLastRefresh] = useState<Date | null>(null);
  const [query, setQuery] = useState("");
  const [severity, setSeverity] = useState("All");
  const [status, setStatus] = useState("All");
  const [form, setForm] = useState(emptyEvent);
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const [noteDrafts, setNoteDrafts] = useState<Record<string,string>>({});
  const fileRef = useRef<HTMLInputElement>(null);

  const refresh = useCallback(async () => {
    if (!API) { setApiState("offline"); return; }
    try {
      const [h, a, e, m, inc] = await Promise.all([
        fetch(`${API}/health`), fetch(`${API}/api/v1/alerts`),
        fetch(`${API}/api/v1/events`), fetch(`${API}/api/v1/metrics`), fetch(`${API}/api/v1/incidents`)
      ]);
      if (![h, a, e, m, inc].every(r => r.ok)) throw new Error("API request failed");
      setAlerts(await a.json()); setEvents(await e.json()); setMetrics(await m.json()); setIncidents(await inc.json());
      setApiState("online");
      setLastRefresh(new Date());
    } catch { setApiState("offline"); }
  }, []);

  useEffect(() => { refresh(); const id = window.setInterval(refresh, 12000); return () => window.clearInterval(id); }, [refresh]);
  useEffect(() => {
    if (!message) return;
    const id = window.setTimeout(() => setMessage(""), 6000);
    return () => window.clearTimeout(id);
  }, [message]);


  const filteredAlerts = useMemo(() => alerts.filter(a => {
    const text = `${a.title} ${a.description} ${a.rule_id}`.toLowerCase();
    return (severity === "All" || a.severity === severity) &&
      (status === "All" || a.status === status) && text.includes(query.toLowerCase());
  }), [alerts, severity, status, query]);
  const filteredEvents = useMemo(() => events.filter(e =>
    `${e.host} ${e.event_type} ${e.username || ""} ${e.source_ip || ""} ${e.process_name || ""}`.toLowerCase().includes(query.toLowerCase())
  ), [events, query]);
  const filteredIncidents = useMemo(() => incidents.filter(i => {
    const text = `${i.incident_id} ${i.title} ${i.description} ${i.assignee || ""}`.toLowerCase();
    return text.includes(query.toLowerCase()) &&
      (severity === "All" || i.severity === severity) &&
      (status === "All" || i.status === status);
  }), [incidents, query, severity, status]);

  async function submitEvent(e: FormEvent) {
    e.preventDefault(); setBusy(true); setMessage("");
    const payload = { ...form, source_ip: form.source_ip || null, destination_ip: form.destination_ip || null,
      username: form.username || null, process_name: form.process_name || null, command_line: form.command_line || null,
      domain: form.domain || null, data_origin: "real" };
    try {
      const r = await fetch(`${API}/api/v1/events/single`, { method: "POST", headers: { "Content-Type": "application/json", "X-API-Key": apiKey }, body: JSON.stringify(payload) });
      const body = await r.json(); if (!r.ok) throw new Error(body.detail || "Event submission failed");
      setMessage(`Event ingested. ${body.length} alert(s) generated.`); setForm(emptyEvent); await refresh(); setTab("alerts");
    } catch (err) { setMessage(err instanceof Error ? err.message : "Submission failed"); }
    finally { setBusy(false); }
  }

  async function uploadFile(file?: File) {
    if (!file) return; setBusy(true); setMessage("");
    try {
      const parsed = JSON.parse(await file.text());
      const rows = Array.isArray(parsed) ? parsed : [parsed];
      const payload = rows.map((row: Record<string, unknown>) => ({ ...row, data_origin: row.data_origin ?? "real" }));
      const r = await fetch(`${API}/api/v1/events`, { method: "POST", headers: { "Content-Type": "application/json", "X-API-Key": apiKey }, body: JSON.stringify(payload) });
      const body = await r.json(); if (!r.ok) throw new Error(body.detail || "Import failed");
      setMessage(`Imported ${rows.length} events. ${body.length} alert(s) generated.`); await refresh(); setTab("events");
    } catch (err) { setMessage(err instanceof Error ? err.message : "Invalid JSON file"); }
    finally { setBusy(false); if (fileRef.current) fileRef.current.value = ""; }
  }


  async function analyzePcap(file?:File) {
    if(!file) return;
    setBusy(true); setMessage(""); setPcapResult(null);
    try {
      const data=new FormData(); data.append("file",file);
      const response=await fetch(`${API}/api/v1/pcap/analyze`,{method:"POST",headers:{"X-API-Key":apiKey},body:data});
      const body=await response.json();
      if(!response.ok) throw new Error(body.detail||"PCAP analysis failed");
      setPcapResult(body); setMessage(`Analyzed ${body.packet_count} packets from ${file.name}.`);
    } catch(err) { setMessage(err instanceof Error?err.message:"PCAP analysis failed"); }
    finally { setBusy(false); if(pcapRef.current) pcapRef.current.value=""; }
  }

  async function promoteAlert(alertId:string) {
    const r=await fetch(`${API}/api/v1/alerts/${alertId}/incident`,{method:"POST",headers:{"X-API-Key":apiKey}});
    const body=await r.json(); if(!r.ok){setMessage(body.detail||"Could not create incident");return;}
    setMessage(`Incident ${body.incident_id} created or already linked.`); await refresh(); setTab("incidents");
  }

  async function addIncidentNote(id:string) {
    const note=(noteDrafts[id]||"").trim(); if(!note) return;
    const r=await fetch(`${API}/api/v1/incidents/${id}/notes`,{method:"POST",headers:{"Content-Type":"application/json","X-API-Key":apiKey},body:JSON.stringify({note})});
    const body=await r.json(); if(!r.ok){setMessage(body.detail||"Could not add investigation note");return;}
    setNoteDrafts(current=>({...current,[id]:""})); setMessage("Investigation note added."); await refresh();
  }

  async function exportIncidentEvidence(id:string) {
    const r=await fetch(`${API}/api/v1/incidents/${id}/evidence`,{headers:{"X-API-Key":apiKey}});
    const body=await r.json(); if(!r.ok){setMessage(body.detail||"Evidence export failed");return;}
    const blob=new Blob([JSON.stringify(body,null,2)],{type:"application/json"});
    const url=URL.createObjectURL(blob); const link=document.createElement("a");
    link.href=url; link.download=`${id}-evidence.json`; document.body.appendChild(link); link.click(); link.remove(); URL.revokeObjectURL(url);
    setMessage(`Evidence bundle exported for ${id}.`);
  }

  async function changeIncident(id:string,next:Incident["status"]) {
    const r=await fetch(`${API}/api/v1/incidents/${id}`,{method:"PATCH",headers:{"Content-Type":"application/json","X-API-Key":apiKey},body:JSON.stringify({status:next})});
    if(!r.ok){setMessage("Could not update incident");return;} await refresh();
  }

  async function changeAlert(alertId: string, next: Alert["status"]) {
    const r = await fetch(`${API}/api/v1/alerts/${alertId}`, { method: "PATCH", headers: { "Content-Type": "application/json", "X-API-Key": apiKey }, body: JSON.stringify({ status: next }) });
    if (!r.ok) { setMessage("Could not update alert status"); return; } await refresh();
  }

  const nav = [
    {id:"overview",label:"Command center",glyph:"⌘",group:"OPERATIONS"},
    {id:"alerts",label:"Detection queue",glyph:"!",group:"OPERATIONS"},
    {id:"incidents",label:"Incident cases",glyph:"▣",group:"OPERATIONS"},
    {id:"events",label:"Telemetry search",glyph:"⌕",group:"INTELLIGENCE"},
    {id:"pcap",label:"Packet forensics",glyph:"⌁",group:"INTELLIGENCE"},
    {id:"ingest",label:"Event intake",glyph:"+",group:"INTELLIGENCE"},
  ] as const;
  const pageTitles = {
    overview: ["Command center", "Threat monitoring at a glance"],
    alerts: ["Detection queue", "Triage signals from your detection rules"],
    events: ["Telemetry search", "Investigate normalized endpoint and network events"],
    incidents: ["Incident cases", "Track ownership, response and evidence"],
    pcap: ["Packet forensics", "Inspect authorized network capture metadata"],
    ingest: ["Event intake", "Send normalized telemetry into the detection pipeline"],
  } as const;
  return <main className="shell">
    <aside className="sidebar">
      <div className="brand">
        <span className="brand-mark" aria-hidden="true"><svg viewBox="0 0 36 36"><path d="M18 3 30 8v9c0 8-4.8 13-12 16C10.8 30 6 25 6 17V8z"/><path d="m12 18 4 4 8-9"/></svg></span>
        <span>BlueTeam<span className="accent">X</span><small>THREAT OPERATIONS</small></span>
      </div>
      <div className="nav-label">SECURITY WORKSPACE</div>
      <nav className="workspace-nav" aria-label="Security operations workspace">
        {nav.map((n,index)=><Fragment key={n.id}>
          {(index===0||nav[index-1].group!==n.group)&&<div className="nav-group">{n.group}</div>}
          <button title={n.label} aria-label={n.label} aria-current={tab===n.id?"page":undefined} className={`nav-item ${tab===n.id?"active":""}`} onClick={()=>{setTab(n.id);setQuery("");setSeverity("All");setStatus("All");}}>
            <span className="nav-glyph" aria-hidden="true">{n.glyph}</span><span className="nav-text">{n.label}</span>
            {n.id==="alerts"&&alerts.length>0&&<span className="nav-count">{alerts.length}</span>}
          </button>
        </Fragment>)}
      </nav>
      <div className="sidebar-bottom">
        <div className="sensor-state"><span className={`pulse ${apiState}`}/><span><strong>SENSOR NETWORK</strong><small>{apiState==="online"?"RECEIVING TELEMETRY":apiState==="checking"?"INITIALIZING":"CONNECTION LOST"}</small></span></div>
        <div className="sidebar-build"><span>BTX / SOC</span><span>v1.1</span></div>
      </div>
    </aside>
    <section className="content">
      <header className="topbar">
        <div className="page-heading">
          <div className="eyebrow"><span className="prompt-mark">BTX</span> / SOC CONSOLE / {tab.toUpperCase()}</div>
          <h1>{pageTitles[tab][0]}</h1>
          <p>{pageTitles[tab][1]}</p>
        </div>
        <div className="top-actions">
          <div className="api-key-control">
            <input aria-label="Operator API key" type={showApiKey?"text":"password"} autoComplete="off" placeholder="Operator API key" value={apiKey} onChange={e=>setApiKey(e.target.value)} />
            <button type="button" aria-label={showApiKey?"Hide API key":"Show API key"} aria-pressed={showApiKey} onClick={()=>setShowApiKey(v=>!v)}>{showApiKey?"Hide":"Show"}</button>
          </div>
          <div className={`connection ${apiState}`} title={lastRefresh?`Last refreshed ${lastRefresh.toLocaleTimeString()}`:"Waiting for API"}><i/><span><strong>{apiState==="online"?"SYSTEM ONLINE":apiState==="checking"?"CONNECTING":"API OFFLINE"}</strong><small>{lastRefresh?`SYNC ${lastRefresh.toLocaleTimeString([], {hour:"2-digit",minute:"2-digit",second:"2-digit"})}`:"AWAITING HEALTH CHECK"}</small></span></div>
        </div>
      </header>
      <div className="page-scroll">
      {apiState==="offline" && <div className="notice error" role="alert">Backend unavailable. Check the Render API service and VITE_API_BASE_URL.</div>}
      {message && <div className="notice" role="status" aria-live="polite">{message}<button onClick={()=>setMessage("")}>Dismiss</button></div>}
      {tab==="overview" && <>
        <section className={`soc-banner ${metrics.open_alerts>0?"has-alerts":""}`}>
          <div className="banner-signal"><span className="signal-ring"><i/></span><div><span className="banner-label">THREAT MONITOR</span><strong>{metrics.open_alerts>0?"Analyst attention required":"No active alert escalation"}</strong><small>{metrics.open_alerts>0?`${metrics.open_alerts} open alert${metrics.open_alerts===1?"":"s"} in the queue`:"Detection pipeline is monitoring incoming telemetry"}</small></div></div>
          <div className="banner-meta"><span><small>INGESTED SOURCES</small><strong>{Object.keys(metrics.events_by_source||{}).length.toString().padStart(2,"0")}</strong></span><i/><span><small>LAST SYNC</small><strong>{lastRefresh?lastRefresh.toLocaleTimeString([], {hour:"2-digit",minute:"2-digit"}):"—"}</strong></span></div>
          <div className="banner-circuit" aria-hidden="true"><i/><i/><i/><i/><i/><i/><i/><i/></div>
        </section>
        <section className="stats">
          <article className="stat-card event-stat"><div className="stat-top"><span className="stat-icon">↘</span><small>TELEMETRY</small><span className="stat-index">01</span></div><strong>{metrics.total_events.toLocaleString()}</strong><span className="stat-name">Events observed</span><small className="stat-foot">Normalized security records</small></article>
          <article className="stat-card alert-stat"><div className="stat-top"><span className="stat-icon">⌁</span><small>DETECTION</small><span className="stat-index">02</span></div><strong>{metrics.total_alerts.toLocaleString()}</strong><span className="stat-name">Alerts generated</span><small className="stat-foot">Across enabled rule set</small></article>
          <article className="stat-card critical-stat"><div className="stat-top"><span className="stat-icon">!</span><small>TRIAGE</small><span className="stat-index">03</span></div><strong>{metrics.open_alerts.toLocaleString()}</strong><span className="stat-name">Needs investigation</span><small className="stat-foot">Open or in-progress alerts</small></article>
          <article className="stat-card case-stat"><div className="stat-top"><span className="stat-icon">▣</span><small>RESPONSE</small><span className="stat-index">04</span></div><strong>{metrics.total_incidents.toLocaleString()}</strong><span className="stat-name">Incident cases</span><small className="stat-foot">Tracked investigations</small></article>
        </section>
        <section className="overview-grid">
          <div className="panel overview-alerts"><div className="panel-head"><div><div className="eyebrow">DETECTION MONITOR</div><h2>Latest alerts</h2></div><button onClick={()=>setTab("alerts")}>View queue →</button></div><div className="overview-alert-list">{alerts.slice(0,5).map(a=><article className="overview-alert" key={a.alert_id}><div className="overview-alert-main"><span className={`severity ${a.severity.toLowerCase()}`}>{a.severity}</span><div><strong>{a.title}</strong><small>{a.description}</small><small className="mono">{a.rule_id} · {a.mitre_attack.join(", ")||"No mapping"}</small></div></div><div className="overview-alert-actions"><select aria-label={`Update ${a.title} status`} value={a.status} onChange={e=>changeAlert(a.alert_id,e.target.value as Alert["status"])}><option>New</option><option>In Progress</option><option>Closed</option></select><button onClick={()=>promoteAlert(a.alert_id)}>Create incident</button></div></article>)}{alerts.length===0&&<div className="empty">No alerts yet. Ingest security events to evaluate detection rules.</div>}</div></div>
          <div className="panel overview-sources"><div className="eyebrow">INGESTION SOURCES</div><h2>Telemetry sources</h2><div className="source-total">{metrics.total_events} events ingested</div>{Object.entries(metrics.events_by_source||{}).length===0?<div className="empty">No telemetry received yet.</div>:Object.entries(metrics.events_by_source||{}).map(([k,v])=><div className="source-row" key={k}><span>{k}</span><strong>{v}</strong></div>)}</div>
        </section>
        <section className="overview-lower">
          <div className="panel posture-panel">
            <div className="panel-head"><div><div className="eyebrow">THREAT POSTURE</div><h2>Alert severity breakdown</h2></div><span className="mini-live"><i/> LIVE</span></div>
            {(["Critical","High","Medium","Low","Informational"] as const).map(level=>{const count=alerts.filter(a=>a.severity===level).length;const total=Math.max(alerts.length,1);return <div className="severity-meter" key={level}><div className="meter-label"><span>{level}</span><strong>{count}</strong></div><div className="meter-track"><span className={level.toLowerCase()} style={{width:(count/total*100)+"%"}}/></div></div>;})}
          </div>
          <div className="panel activity-panel">
            <div className="panel-head"><div><div className="eyebrow">TELEMETRY STREAM</div><h2>Recent activity</h2></div><button onClick={()=>setTab("events")}>Explore events →</button></div>
            {events.slice(0,4).map(event=><div className="activity-item" key={event.event_id}><span className="activity-dot"/><div><strong>{event.event_type.replace(/_/g," ")}</strong><small>{event.host} · {event.source}</small></div><time>{new Date(event.timestamp).toLocaleTimeString([], {hour:"2-digit",minute:"2-digit"})}</time></div>)}
            {events.length===0&&<div className="empty">Waiting for telemetry.</div>}
          </div>
        </section>
      </>}
      {tab==="alerts" && <section className="panel data-panel"><div className="panel-head"><div><div className="eyebrow">DETECTION MONITOR</div><h2>All alerts ({filteredAlerts.length})</h2></div><button onClick={refresh}>↻ Refresh</button></div><div className="filters"><input value={query} onChange={e=>setQuery(e.target.value)} placeholder="Search title, description or rule..."/><select value={severity} onChange={e=>setSeverity(e.target.value)}><option>All</option>{["Critical","High","Medium","Low","Informational"].map(x=><option key={x}>{x}</option>)}</select><select value={status} onChange={e=>setStatus(e.target.value)}><option>All</option>{["New","In Progress","Closed"].map(x=><option key={x}>{x}</option>)}</select></div><AlertTable rows={filteredAlerts} onChange={changeAlert} onIncident={promoteAlert}/></section>}
      {tab==="events" && <section className="panel data-panel"><div className="panel-head"><div><div className="eyebrow">RAW TELEMETRY</div><h2>Ingested events ({filteredEvents.length})</h2></div><button onClick={()=>setTab("ingest")}>＋ Ingest events</button></div><div className="filters"><input value={query} onChange={e=>setQuery(e.target.value)} placeholder="Search host, user, IP, event type..."/></div><div className="table-wrap"><table><thead><tr><th>TIME</th><th>SOURCE</th><th>EVENT</th><th>HOST</th><th>IDENTITY / IP</th><th>ORIGIN</th></tr></thead><tbody>{filteredEvents.map(e=><tr key={e.event_id}><td className="mono">{new Date(e.timestamp).toLocaleString()}</td><td>{e.source}</td><td><strong>{e.event_type}</strong></td><td>{e.host}</td><td className="mono">{e.username||e.source_ip||e.destination_ip||"—"}</td><td>{e.data_origin}</td></tr>)}</tbody></table></div>{filteredEvents.length===0&&<div className="empty">No events match this search.</div>}</section>}

      {tab==="pcap" && <section className="panel pcap-page"><div className="eyebrow">NETWORK FORENSICS</div><h2>PCAP / PCAPNG analysis</h2><p className="form-help">Upload an authorized lab capture. BlueTeamX extracts packet metadata, protocol counts, top talkers, DNS questions and basic SYN-scan indicators. Maximum file size: 20 MiB.</p><button className="primary" disabled={busy||apiState!=="online"||!apiKey} onClick={()=>pcapRef.current?.click()}>{busy?"Analyzing capture...":"Choose PCAP / PCAPNG file"}</button><input ref={pcapRef} hidden type="file" accept=".pcap,.pcapng,.cap,application/vnd.tcpdump.pcap" onChange={e=>analyzePcap(e.target.files?.[0])}/>{pcapResult&&<><section className="stats pcap-stats"><article className="stat-card"><span>Packets analyzed</span><strong>{pcapResult.packet_count}</strong></article><article className="stat-card"><span>Protocols observed</span><strong>{Object.keys(pcapResult.protocol_counts).length}</strong></article><article className="stat-card"><span>DNS questions</span><strong>{pcapResult.dns_queries.length}</strong></article><article className="stat-card"><span>Potential findings</span><strong className="orange">{pcapResult.findings.length}</strong></article></section><div className="overview-grid"><div className="panel"><h2>Protocol distribution</h2>{Object.entries(pcapResult.protocol_counts).map(([name,count])=><div className="source-row" key={name}><span>{name.toUpperCase()}</span><strong>{count}</strong></div>)}</div><div className="panel"><h2>Top talkers</h2>{pcapResult.top_talkers.map(x=><div className="source-row" key={x.ip}><span className="mono">{x.ip}</span><strong>{x.packets}</strong></div>)}</div></div><div className="panel pcap-subpanel"><h2>Top conversations</h2>{pcapResult.top_conversations.length?pcapResult.top_conversations.map(x=><div className="source-row" key={x.flow}><span className="mono">{x.flow}</span><strong>{x.packets}</strong></div>):<div className="empty">No conversations identified.</div>}</div><div className="panel pcap-subpanel"><h2>Potential findings</h2>{pcapResult.findings.length?pcapResult.findings.map((x,i)=><div className="source-row" key={i}><span><strong>{x.rule_id}</strong><small>{x.description}</small></span><strong>{x.source_ip} · {x.distinct_destination_ports} ports</strong></div>):<div className="empty">No configured heuristic findings in this capture.</div>}</div><div className="panel pcap-subpanel"><h2>DNS queries</h2>{pcapResult.dns_queries.length?pcapResult.dns_queries.map((x,i)=><div className="source-row" key={i}><span>{x.name}</span><small>{x.source_ip} → {x.destination_ip}</small></div>):<div className="empty">No DNS questions identified.</div>}</div><p className="form-help">{pcapResult.analysis_note}</p></>}</section>}

      {tab==="incidents" && <section className="panel data-panel incidents-panel">
        <div className="panel-head"><div><div className="eyebrow">CASE MANAGEMENT</div><h2>Incidents ({filteredIncidents.length})</h2></div><button onClick={refresh}>↻ Refresh</button></div>
        <div className="filters">
          <input aria-label="Search incidents" value={query} onChange={e=>setQuery(e.target.value)} placeholder="Search incident, analyst or case ID..."/>
          <select aria-label="Filter incidents by severity" value={severity} onChange={e=>setSeverity(e.target.value)}><option>All</option>{["Critical","High","Medium","Low"].map(x=><option key={x}>{x}</option>)}</select>
          <select aria-label="Filter incidents by status" value={status} onChange={e=>setStatus(e.target.value)}><option>All</option>{["Open","Investigating","Contained","Resolved","Closed"].map(x=><option key={x}>{x}</option>)}</select>
        </div>
        <div className="table-wrap"><table><thead><tr><th>INCIDENT</th><th>SEVERITY</th><th>STATUS</th><th>ASSIGNEE</th><th>LINKED ALERTS</th><th>UPDATE</th><th>INVESTIGATION</th></tr></thead><tbody>{filteredIncidents.map(i=><tr key={i.incident_id}><td><strong>{i.title}</strong><small className="mono">{i.incident_id} · {i.event_ids.length} events</small><small>{i.description}</small></td><td><span className={`severity ${i.severity.toLowerCase()}`}>{i.severity}</span></td><td><span className="status">{i.status}</span></td><td>{i.assignee||"Unassigned"}</td><td>{i.alert_ids.length}</td><td><select aria-label={`Update ${i.incident_id} status`} value={i.status} onChange={e=>changeIncident(i.incident_id,e.target.value as Incident["status"])}>{["Open","Investigating","Contained","Resolved","Closed"].map(x=><option key={x}>{x}</option>)}</select></td><td><input aria-label={`Investigation note for ${i.incident_id}`} placeholder="Add analyst note" value={noteDrafts[i.incident_id]||""} onChange={e=>setNoteDrafts(current=>({...current,[i.incident_id]:e.target.value}))}/><button onClick={()=>addIncidentNote(i.incident_id)}>Add note</button><button onClick={()=>exportIncidentEvidence(i.incident_id)}>Export evidence</button><small>{i.analyst_notes.length} note(s)</small></td></tr>)}</tbody></table></div>
        {filteredIncidents.length===0&&<div className="empty">No incidents match this view. Promote an alert or adjust the filters.</div>}
      </section>}
      {tab==="ingest" && <section className="ingest-grid"><form className="panel ingest-form" onSubmit={submitEvent}><div className="eyebrow">MANUAL EVENT SUBMISSION</div><h2>Submit security event</h2><p className="form-help">Enter a real or authorized lab observation. Required fields are marked.</p><div className="form-grid">
        <label>Source<select value={form.source} onChange={e=>setForm({...form,source:e.target.value})}>{["windows","sysmon","linux","firewall","dns","network"].map(x=><option key={x}>{x}</option>)}</select></label>
        <label>Event type *<input required value={form.event_type} onChange={e=>setForm({...form,event_type:e.target.value})}/></label>
        <label>Hostname *<input required value={form.host} onChange={e=>setForm({...form,host:e.target.value})}/></label>
        <label>Username<input value={form.username} onChange={e=>setForm({...form,username:e.target.value})}/></label>
        <label>Source IP<input value={form.source_ip} onChange={e=>setForm({...form,source_ip:e.target.value})}/></label>
        <label>Destination IP<input value={form.destination_ip} onChange={e=>setForm({...form,destination_ip:e.target.value})}/></label>
        <label>Process name<input value={form.process_name} onChange={e=>setForm({...form,process_name:e.target.value})}/></label>
        <label>Domain<input value={form.domain} onChange={e=>setForm({...form,domain:e.target.value})}/></label>
        <label className="wide">Command line<input value={form.command_line} onChange={e=>setForm({...form,command_line:e.target.value})}/></label>
      </div><button className="primary" disabled={busy||apiState!=="online"||!apiKey}>{busy?"Submitting...":"Submit event and run detections"}</button></form>
      <div className="panel"><div className="eyebrow">BULK INGESTION</div><h2>Import JSON events</h2><p className="form-help">Upload a JSON object or an array of normalized event objects. Each event must include source, event_type and host.</p><button className="primary" disabled={busy||apiState!=="online"||!apiKey} onClick={()=>fileRef.current?.click()}>{busy?"Importing...":"Choose JSON file"}</button><input ref={fileRef} hidden type="file" accept=".json,application/json" onChange={e=>uploadFile(e.target.files?.[0])}/><div className="format-note">Supported sources: Windows, Sysmon, Linux, Firewall, DNS and Network. Invalid records are rejected with validation details.</div></div></section>}
      <footer>BlueTeamX <span>·</span> SOC monitoring and detection workspace <span>·</span> Authorized telemetry only</footer>
      </div>
    </section>
  </main>;
}

function AlertTable({rows,onChange,onIncident}:{rows:Alert[];onChange:(id:string,s:Alert["status"])=>void;onIncident:(id:string)=>void}) {
  return <div className="table-wrap"><table><thead><tr><th>SEVERITY</th><th>ALERT / DESCRIPTION</th><th>RULE</th><th>MITRE ATT&CK</th><th>STATUS</th><th>UPDATE</th><th>CASE</th></tr></thead><tbody>{rows.map(a=><tr key={a.alert_id}><td><span className={`severity ${a.severity.toLowerCase()}`}>{a.severity}</span></td><td><strong>{a.title}</strong><small>{a.description}</small></td><td className="mono">{a.rule_id}</td><td className="mono">{a.mitre_attack.join(", ")||"—"}</td><td><span className="status">{a.status}</span></td><td><select aria-label={`Update ${a.title} status`} value={a.status} onChange={e=>onChange(a.alert_id,e.target.value as Alert["status"])}><option>New</option><option>In Progress</option><option>Closed</option></select></td><td><button onClick={()=>onIncident(a.alert_id)}>Create incident</button></td></tr>)}</tbody></table>{rows.length===0&&<div className="empty">No alerts yet. Ingest security events to evaluate detection rules.</div>}</div>;
}

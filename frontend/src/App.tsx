import { useEffect, useMemo, useState } from "react";

type Alert = {
  alert_id: string;
  rule_id: string;
  title: string;
  description: string;
  severity: "Critical" | "High" | "Medium" | "Low" | "Informational";
  mitre_attack: string[];
  event_ids: string[];
  created_at: string;
  status: string;
};

type Metrics = { total_events: number; total_alerts: number; open_alerts: number };

const API = (import.meta.env.VITE_API_BASE_URL || "").replace(/\/$/, "");

export default function App() {
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [metrics, setMetrics] = useState<Metrics>({ total_events: 0, total_alerts: 0, open_alerts: 0 });
  const [apiState, setApiState] = useState<"checking" | "online" | "offline">("checking");
  const [query, setQuery] = useState("");
  const [severity, setSeverity] = useState("All");

  async function refresh() {
    if (!API) { setApiState("offline"); return; }
    try {
      const [health, alertResponse, metricResponse] = await Promise.all([
        fetch(`${API}/health`),
        fetch(`${API}/api/v1/alerts`),
        fetch(`${API}/api/v1/metrics`)
      ]);
      if (!health.ok || !alertResponse.ok || !metricResponse.ok) throw new Error("API request failed");
      setAlerts(await alertResponse.json());
      setMetrics(await metricResponse.json());
      setApiState("online");
    } catch {
      setApiState("offline");
    }
  }

  useEffect(() => {
    refresh();
    const timer = window.setInterval(refresh, 15000);
    return () => window.clearInterval(timer);
  }, []);

  const filtered = useMemo(() => alerts.filter((a) => {
    const matchesSeverity = severity === "All" || a.severity === severity;
    const text = `${a.title} ${a.description} ${a.rule_id}`.toLowerCase();
    return matchesSeverity && text.includes(query.toLowerCase());
  }), [alerts, severity, query]);

  return (
    <main className="shell">
      <aside className="sidebar">
        <div className="brand"><span className="brand-mark">B</span><span>BlueTeam<span className="accent">X</span><small>SECURITY OPERATIONS</small></span></div>
        <div className="nav-label">WORKSPACE</div>
        <div className="nav-item active">◈ <span>Overview</span></div>
        <div className="nav-item">▤ <span>Alert queue</span></div>
        <div className="nav-item">⌕ <span>Event explorer</span></div>
        <div className="nav-item">◎ <span>Investigations</span></div>
        <div className="sidebar-bottom"><span className="pulse"></span> SOC workspace <small>LOCAL MVP</small></div>
      </aside>

      <section className="content">
        <header className="topbar">
          <div><div className="eyebrow">SECURITY OPERATIONS CENTER / OVERVIEW</div><h1>Good evening, Analyst</h1><p>Monitor detections and investigate security activity.</p></div>
          <div className={`connection ${apiState}`}><i /> API {apiState === "checking" ? "CHECKING" : apiState.toUpperCase()}</div>
        </header>

        <section className="stats">
          <article className="stat-card"><span>Total events</span><strong>{metrics.total_events}</strong><small>Events received by API</small></article>
          <article className="stat-card"><span>Total alerts</span><strong>{metrics.total_alerts}</strong><small>Detection findings</small></article>
          <article className="stat-card"><span>Open alerts</span><strong className="orange">{metrics.open_alerts}</strong><small>Require analyst review</small></article>
          <article className="stat-card"><span>Detection rules</span><strong>04</strong><small>MVP rules configured</small></article>
        </section>

        <section className="panel">
          <div className="panel-head"><div><div className="eyebrow">DETECTION MONITOR</div><h2>Recent alerts</h2></div><button onClick={refresh}>↻ Refresh</button></div>
          <div className="filters">
            <input value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Search alerts or rule IDs..." />
            <select value={severity} onChange={(e) => setSeverity(e.target.value)}><option>All</option><option>Critical</option><option>High</option><option>Medium</option><option>Low</option><option>Informational</option></select>
          </div>
          {apiState === "offline" ? <div className="empty"><strong>API not connected</strong><span>Deploy the FastAPI service and set VITE_API_BASE_URL in Vercel to its URL.</span></div> :
            filtered.length === 0 ? <div className="empty"><strong>No alerts to display</strong><span>Submit sample security events to the API to generate detection findings.</span></div> :
            <div className="table-wrap"><table><thead><tr><th>SEVERITY</th><th>ALERT</th><th>RULE</th><th>MITRE ATT&CK</th><th>STATUS</th></tr></thead><tbody>
              {filtered.map((a) => <tr key={a.alert_id}><td><span className={`severity ${a.severity.toLowerCase()}`}>{a.severity}</span></td><td><strong>{a.title}</strong><small>{a.description}</small></td><td className="mono">{a.rule_id}</td><td className="mono">{a.mitre_attack.join(", ") || "—"}</td><td><span className="status">{a.status}</span></td></tr>)}
            </tbody></table></div>}
          <div className="panel-foot">Auto-refreshes every 15 seconds · Alert data is currently held in backend memory.</div>
        </section>
        <footer>BlueTeamX <span>·</span> Practical SOC monitoring MVP <span>·</span> For authorized lab use</footer>
      </section>
    </main>
  );
}
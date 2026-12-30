# BlueTeamX

BlueTeamX is a practical SOC monitoring and threat-detection workspace built with FastAPI, React, and Supabase PostgreSQL. It accepts normalized security telemetry, evaluates explainable starter detection rules, and supports alert triage, incident tracking, and a starter Windows/Sysmon telemetry collector.

## Live deployment

- **Dashboard:** https://blueteamx-dashboard.onrender.com
- **API:** https://blueteamx-api.onrender.com
- **Interactive API docs:** https://blueteamx-api.onrender.com/docs
- **Health endpoint:** https://blueteamx-api.onrender.com/health

## Capabilities

- Manual single-event submission and bulk JSON ingestion (up to 1,000 events per batch).
- Event explorer with source and text filtering.
- Seven explainable detection rules: brute-force indicators, suspicious process execution, configured IOC matches, network-scan indicators, privileged-group changes, remote execution utilities, and unusually long DNS labels.
- Alert queue with severity, MITRE ATT&CK technique references, search, filters, and New / In Progress / Closed triage states.
- Incident management: promote alerts into incidents, link evidence event IDs, assign an analyst, track Open / Investigating / Contained / Resolved / Closed states, and add investigation notes.
- Windows/Sysmon PowerShell collector for selected Security and Sysmon event IDs.
- Authenticated PCAP/PCAPNG metadata analysis with a 20 MiB upload cap, protocol counts, top talkers, DNS questions, and basic SYN-scan heuristics.
- Dashboard metrics for events, alerts, severity, status, and telemetry sources.
- PostgreSQL persistence for events, alerts, and incidents through Supabase.
- GitHub Actions CI for Python tests and frontend production builds.
- Supabase Auth sign-in with backend-verified analyst/admin roles; dashboard reads and writes require an authenticated session, and workspace clearing is admin-only.
- Legacy API keys remain available for trusted Windows collector and service-to-service compatibility.

## Architecture

```text
React dashboard (Render Static Site)
          |
          | HTTPS / JSON
          v
FastAPI service (Render)
          |
          | psycopg / PostgreSQL
          v
Supabase PostgreSQL
  - security_events
  - security_alerts
```

The API uses a server-side `DATABASE_URL` environment variable. The database password must never be committed to Git or exposed in frontend configuration. If the password contains URL-reserved characters, URL-encode the password component before saving the connection URI in Render.

## Detection rules

| Rule ID | Detection logic | MITRE ATT&CK |
|---|---|---|
| BTX-AUTH-001 | Five or more authentication failures for the same source IP and username within five minutes | T1110 |
| BTX-PROC-001 | Configured suspicious process names or an encoded-command indicator | T1059 |
| BTX-IOC-001 | Source or destination IP matches an operator-configured `BLUETEAMX_IOCS` list | T1071 |
| BTX-NET-001 | Connection-attempt events from one source reach ten or more distinct destination IPs | T1046 |\n| BTX-ID-001 | Privileged account or group membership change | T1098, T1078 |\n| BTX-LAT-001 | Remote execution utilities observed with process or remote-execution telemetry | T1021, T1569 |\n| BTX-DNS-001 | DNS query contains a label of at least 45 characters; analyst validation required | T1071.004 |

These are starter heuristics, not a substitute for a tuned production detection engineering programme. Validate alert context before taking action. The IOC list is empty by default.

## API endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/` | Service identity and version |
| GET | `/health` | API health and storage mode |
| POST | `/api/v1/events/single` | Ingest one normalized event |
| POST | `/api/v1/events` | Ingest a batch of 1–1,000 events |
| GET | `/api/v1/events` | List/search events |
| GET | `/api/v1/alerts` | List/filter alerts |\n| POST | `/api/v1/pcap/analyze` | Analyze an authorized PCAP/PCAPNG capture (20 MiB max) |\n| GET | `/api/v1/rules` | List detection rules and MITRE mappings |
| PATCH | `/api/v1/alerts/{alert_id}` | Update alert triage status |\n| GET | `/api/v1/incidents` | List/filter incidents |\n| POST | `/api/v1/incidents` | Create an incident |\n| POST | `/api/v1/alerts/{alert_id}/incident` | Promote an alert to an incident |\n| PATCH | `/api/v1/incidents/{incident_id}` | Update incident details and status |\n| POST | `/api/v1/incidents/{incident_id}/notes` | Add an analyst note |
| GET | `/api/v1/metrics` | Dashboard metrics |
| DELETE | `/api/v1/data?confirm=true` | Delete all events and alerts |

## Normalized event format

Required fields: `source`, `event_type`, and `host`.

Supported sources: `windows`, `sysmon`, `linux`, `firewall`, `dns`, `network`, and `simulation`.

Optional fields include `timestamp`, `source_ip`, `destination_ip`, `username`, `process_name`, `command_line`, `file_hash`, `domain`, and `details`. The `data_origin` field can be `real` or `simulated`.

## Local development (Windows PowerShell)

Backend:

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
uvicorn app.main:app --reload
```

Frontend, in a second terminal:

```powershell
cd frontend
npm install
Copy-Item .env.example .env
npm run dev
```

Set `VITE_API_BASE_URL=http://127.0.0.1:8000` in `frontend/.env`.

For persistent local storage, set `DATABASE_URL` in the backend environment to a PostgreSQL connection URI. Do not commit local environment files.

## Testing

```powershell
python -m pytest -q
```

Frontend production build:

```powershell
cd frontend
npm ci
npm run build
```

GitHub Actions runs backend tests and the frontend build on pushes to `main` and pull requests.

## Security and limitations

- This is a portfolio/lab MVP, not a production SIEM.
- Dashboard API access now requires Supabase Auth. The backend validates bearer tokens with Supabase Auth and reads analyst/admin roles from trusted `app_metadata`; user-editable `user_metadata` is never used for authorization.
- The destructive clear-data endpoint is not protected by an application login. Do not treat it as safe for a public multi-user deployment.
- Configure `CORS_ORIGINS` with only trusted frontend origins.
- Do not submit credentials, personal information, or confidential production telemetry. Use systems you own or are authorized to monitor.
- The Windows/Sysmon collector is a starter script and requires operator configuration of the API URL and API key. It is not an enterprise endpoint agent.
- Detection rules are intentionally small starter heuristics and need tuning, enrichment, and analyst validation.
- The Render free service may spin down when idle; the first request after inactivity can be delayed.

See [Authentication and Roles](docs/AUTHENTICATION.md), [Security Notes](docs/SECURITY.md), [Detection Rules](docs/DETECTION_RULES.md), and [Roadmap](docs/ROADMAP.md).

## License

Apache-2.0. See [LICENSE](LICENSE).


## Endpoint telemetry

A starter PowerShell collector is available at [`collectors/windows_event_collector.ps1`](collectors/windows_event_collector.ps1).
It normalizes selected Windows Security and Sysmon events and sends them to the authenticated ingestion API.
See [Windows Collector Guide](docs/WINDOWS_COLLECTOR.md) for supported event IDs, setup and limitations.\n\nSee [PCAP Analysis Guide](docs/PCAP_ANALYSIS.md) for capture support, upload limits, output fields and analysis limitations.

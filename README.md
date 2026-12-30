# BlueTeamX

BlueTeamX is a hands-on SOC monitoring MVP for ingesting authorized security telemetry, applying explainable detection rules, and triaging alerts.

## Working capabilities
- Manual security-event submission from the dashboard.
- Bulk JSON event ingestion.
- Event explorer with search.
- Detection rules for repeated authentication failures, suspicious process indicators, configurable IOC matching, and network-scan indicators.
- Alert queue with severity, MITRE ATT&CK references, search, filtering, and status updates (New / In Progress / Closed).
- Live API health and dashboard metrics.

## Deployment
- Frontend: https://blueteamx-dashboard.onrender.com
- API: https://blueteamx-api.onrender.com
- API documentation: https://blueteamx-api.onrender.com/docs

## Local setup (Windows PowerShell)
```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
uvicorn app.main:app --reload
```

In another terminal:
```powershell
cd frontend
npm install
Copy-Item .env.example .env
npm run dev
```

Set `VITE_API_BASE_URL=http://127.0.0.1:8000` in `frontend/.env`.

## API
| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/health` | API health and current counts |
| POST | `/api/v1/events/single` | Ingest one normalized event |
| POST | `/api/v1/events` | Ingest a batch (1–1000 events) |
| GET | `/api/v1/events` | Search/list ingested events |
| GET | `/api/v1/alerts` | Search/filter alerts |
| PATCH | `/api/v1/alerts/{alert_id}` | Update alert status |
| GET | `/api/v1/metrics` | Dashboard metrics |
| DELETE | `/api/v1/data?confirm=true` | Clear all runtime data |

## Normalized event schema
Required: `source`, `event_type`, `host`. Optional fields include timestamp, source_ip, destination_ip, username, process_name, command_line, file_hash, domain and details.

Allowed sources: `windows`, `sysmon`, `linux`, `firewall`, `dns`, `network`, `simulation`.

## Detection rules
| Rule | Detection |
|---|---|
| BTX-AUTH-001 | Five or more failed logins for the same source IP and username within five minutes |
| BTX-PROC-001 | Configured suspicious process names or encoded-command indicator |
| BTX-IOC-001 | Match against comma-separated `BLUETEAMX_IOCS` environment variable |
| BTX-NET-001 | Ten or more distinct destination IPs from one source in connection-attempt events |

IOC list is empty by default; configure only indicators you have a valid reason to monitor. Rules are starter heuristics and require tuning.

## Data retention and security limitations
- No login or registration is required or provided.
- Current event and alert storage is in process memory. Render restarts or instance replacement clear the data. This is not durable storage.
- No live endpoint agent is included. Events must be submitted manually or imported as normalized JSON.
- Do not submit credentials, personal information, or confidential production telemetry. Use systems you own or are authorized to monitor.
- This is a portfolio/lab MVP, not a production SIEM.

## Continuous integration\nGitHub Actions runs the Python test suite and the frontend TypeScript/Vite production build on pushes and pull requests.\n\n## Tests\n```powershell
python -m pytest
```

## License
Apache-2.0. See [LICENSE](LICENSE).

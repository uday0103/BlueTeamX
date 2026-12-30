# BlueTeamX

A practical Security Operations Center (SOC) monitoring and threat-detection MVP built for hands-on SOC analyst learning.

> **Project status:** Initial MVP scaffold. This repository is a learning and portfolio project, not a production SIEM.

## MVP scope

- Ingest sample JSON security events.
- Normalize and validate events.
- Run explainable detection rules for:
  - Brute-force login activity
  - Suspicious process execution
  - Basic IOC matching
  - Port-scan indicators
- Review generated alerts with severity and MITRE ATT&CK references.
- Explore a small API-driven SOC workflow.

## Technology

- Python 3.11+
- FastAPI
- Pydantic
- Uvicorn
- Pytest

## Quick start (Windows PowerShell)

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
uvicorn app.main:app --reload
```

Open the API documentation at http://127.0.0.1:8000/docs.

Run the sample detection pipeline:

```powershell
python -m app.demo
```

Run tests:

```powershell
python -m pytest
```

## API endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/` | Service information |
| GET | `/health` | Health check |
| POST | `/api/v1/events` | Submit one event |
| GET | `/api/v1/alerts` | List generated alerts |
| GET | `/api/v1/metrics` | Basic event and alert counts |

## Event format

Example event:

```json
{
  "timestamp": "2026-12-31T10:00:00Z",
  "source": "windows",
  "event_type": "authentication_failure",
  "host": "workstation-01",
  "source_ip": "203.0.113.10",
  "username": "analyst",
  "details": {}
}
```

The initial implementation uses in-memory storage for easy local demonstration. Data resets when the process restarts. It does not yet provide authentication, persistent storage, live endpoint collection, or production-grade incident management.

## Safety

Use synthetic data or telemetry from systems you own or are explicitly authorized to monitor. Do not upload credentials, personal data, or confidential production logs.

## Roadmap

- [x] Initial FastAPI project scaffold
- [ ] Tested detection rules and sample scenarios
- [ ] Persistent event and alert storage
- [ ] SOC dashboard
- [ ] Windows/Sysmon and Linux log parsers
- [ ] PCAP analysis and DNS indicators
- [ ] Incident investigation workflow
- [ ] Broader V1 detection coverage

Only mark a capability complete after implementation and testing.

## License

MIT. See [LICENSE](LICENSE).

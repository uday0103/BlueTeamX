# BlueTeamX Detection Rules

| Rule ID | Logic | Severity | MITRE ATT&CK |
|---|---|---|---|
| BTX-AUTH-001 | Five or more failed logins for one source IP and username within five minutes | High | T1110 |
| BTX-PROC-001 | Configured suspicious process names or encoded-command indicator | High | T1059 |
| BTX-IOC-001 | Source or destination IP matches `BLUETEAMX_IOCS` | High | Context-dependent |
| BTX-NET-001 | Ten or more distinct destination IPs from one source in connection-attempt events | Medium | T1046 |

## Configuration
Set `BLUETEAMX_IOCS` to a comma-separated list of authorized indicators. It is empty by default; no demonstration IOC records are preloaded.

## Limitations
- These are explainable starter heuristics, not production detection content.
- Network scan rule counts destination IPs, not destination ports.
- Process and command-line matching may produce false positives.
- IOC matches depend on analyst-supplied indicators and do not use a live threat-intelligence feed.
- MITRE ATT&CK IDs provide context and do not prove a technique occurred.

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


## Additional enabled rules

| Rule ID | Detection | Severity | MITRE ATT&CK |
|---|---|---|---|
| BTX-ID-001 | Normalized privileged-group or privilege-grant events | High | T1098, T1078 |
| BTX-LAT-001 | PsExec, WMIC or WinRS in process/remote-execution telemetry | Medium | T1021, T1569 |
| BTX-DNS-001 | DNS query containing a label of 45+ characters | Medium | T1071.004 |

### Analyst validation notes

- **BTX-ID-001:** Confirm the actor, target account, group, change ticket and whether the change was approved.
- **BTX-LAT-001:** These utilities have legitimate administrative uses. Validate the parent process, initiating user, source host, destination host and change window.
- **BTX-DNS-001:** Long DNS labels can be benign. Review query frequency, label entropy, destination reputation and the originating process before escalating.
- These rules depend on normalized event types and fields. They do not independently prove compromise.
- IOC matches use the operator-configured `BLUETEAMX_IOCS` list. The list is local configuration, not a continuously updated threat-intelligence feed.

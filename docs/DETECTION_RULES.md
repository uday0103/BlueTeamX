# MVP Detection Rules

These rules are intentionally small, explainable demonstrations. They are not a substitute for vendor SIEM rules or a complete threat-detection program.

| Rule ID | Capability | Initial logic | MITRE ATT&CK |
|---|---|---|---|
| BTX-AUTH-001 | Brute-force | At least five failed logins for one source IP and username within five minutes | T1110 |
| BTX-PROC-001 | Suspicious process | Known process names or an encoded-command indicator | T1059 |
| BTX-IOC-001 | IOC matching | Source/destination IP matches a local demonstration IOC list | T1071 |
| BTX-NET-001 | Scan indicator | At least ten distinct destination IPs from one source with connection-attempt events | T1046 |

## Limitations

- IOC values in the source are documentation/test indicators, not live threat intelligence.
- Port-scan logic currently counts distinct destination IPs, not destination ports. It is a simplified network-scan indicator.
- Process-name and command-line matches can produce false positives.
- Rules require environment-specific tuning and negative testing before operational use.
- MITRE mappings are contextual references, not proof that a technique occurred.

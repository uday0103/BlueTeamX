# BlueTeamX Roadmap

## MVP foundation
- [x] FastAPI service scaffold
- [x] Normalized event model
- [x] Four initial demonstration detection rules
- [x] API and detection tests
- [ ] Run tests and verify local setup
- [x] Add SOC dashboard

## Future releases
- [x] Starter Windows Event Log and Sysmon collector
- [ ] Linux authentication log parser
- [x] DNS query anomaly heuristic
- [x] Privileged-group change and remote-execution starter detections
- [ ] Data-exfiltration indicators and multi-event correlation
- [ ] Full MITRE ATT&CK mapping coverage
- [x] Incident workflow with alert and event evidence links (evidence export remains planned)
- [x] PCAP/PCAPNG metadata analysis (Zeek/Suricata integrations remain planned)
- [x] Supabase persistence and shared API-key write protection (per-user authentication/RBAC remains planned)
- [ ] Agent-based telemetry collection

Do not describe roadmap items as implemented until code and tests support the claim.

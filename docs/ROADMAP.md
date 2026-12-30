# BlueTeamX Roadmap

## MVP foundation
- [x] FastAPI service scaffold
- [x] Normalized event model
- [x] Four initial demonstration detection rules
- [x] API and detection tests
- [ ] Run final automated tests and deployment verification
- [x] Add SOC dashboard

## Future releases
- [x] Starter Windows Event Log and Sysmon collector
- [x] Linux authentication log collector
- [x] DNS query anomaly heuristic
- [x] Privileged-group change and remote-execution starter detections
- [x] Large outbound transfer indicator (single-event heuristic); advanced multi-event correlation remains planned
- [ ] Full MITRE ATT&CK mapping coverage
- [x] Incident workflow with alert and event evidence links, analyst notes and JSON evidence export
- [x] PCAP/PCAPNG metadata analysis (Zeek/Suricata integrations remain planned)
- [x] Supabase persistence and shared API-key write protection (per-user authentication/RBAC remains planned)
- [ ] Enterprise agent-based telemetry collection and secure enrollment

Do not describe roadmap items as implemented until code and tests support the claim.

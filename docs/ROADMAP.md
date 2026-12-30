# BlueTeamX Roadmap

## MVP foundation
- [x] FastAPI service scaffold
- [x] Normalized event model
- [x] Four initial demonstration detection rules
- [x] API and detection tests
- [ ] Run final automated tests and deployment verification
- [x] Add SOC dashboard

## Beyond the current MVP
- [ ] Full MITRE ATT&CK coverage beyond the eight implemented starter rules
- [ ] Advanced multi-event correlation and time-windowed exfiltration analysis
- [ ] Zeek / Suricata ingestion adapters
- [ ] Enterprise agent enrollment, policy management and secure update channel
- [ ] Multi-user RBAC is intentionally not part of this no-login single-operator design

## Future releases
- [x] Starter Windows Event Log and Sysmon collector
- [x] Linux authentication log collector
- [x] DNS query anomaly heuristic
- [x] Privileged-group change and remote-execution starter detections
- [x] Large outbound transfer indicator (single-event heuristic); advanced multi-event correlation remains planned
- [x] Incident workflow with alert and event evidence links, analyst notes and JSON evidence export
- [x] PCAP/PCAPNG metadata analysis (Zeek/Suricata integrations remain planned)
- [x] Supabase persistence and shared operator-key write protection (no dashboard login by design)

Do not describe roadmap items as implemented until code and tests support the claim.

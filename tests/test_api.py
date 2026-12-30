from datetime import datetime, timedelta, timezone
from io import BytesIO

import dpkt

from fastapi.testclient import TestClient

import app.main as main
from app.main import app, EVENTS, ALERTS

client = TestClient(app, headers={"X-API-Key": "test-key"})


def setup_function():
    main.API_KEY = "test-key"
    main.ADMIN_API_KEY = ""
    EVENTS.clear()
    ALERTS.clear()
    main.INCIDENTS.clear()


def event_payload(**overrides):
    payload = {
        "source": "windows",
        "event_type": "authentication_failure",
        "host": "lab-windows",
        "source_ip": "203.0.113.50",
        "username": "analyst",
        "data_origin": "simulated",
    }
    payload.update(overrides)
    return payload


def test_health_endpoint():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "healthy"


def test_single_event_ingestion_and_listing():
    response = client.post("/api/v1/events/single", json=event_payload())
    assert response.status_code == 200
    assert response.json() == []
    listed = client.get("/api/v1/events")
    assert listed.status_code == 200
    assert len(listed.json()) == 1


def test_batch_ingestion_and_duplicate_ids():
    payload = [
        event_payload(event_id="event-1"),
        event_payload(event_id="event-2", event_type="process_start"),
    ]
    assert client.post("/api/v1/events", json=payload).status_code == 200
    assert client.post("/api/v1/events", json=payload).status_code == 409


def test_brute_force_alert_generated_after_threshold():
    now = datetime.now(timezone.utc)
    payload = [
        event_payload(
            event_id=f"failure-{index}",
            timestamp=(now + timedelta(seconds=index)).isoformat(),
        )
        for index in range(5)
    ]
    response = client.post("/api/v1/events", json=payload)
    assert response.status_code == 200
    assert len(response.json()) == 1
    assert response.json()[0]["rule_id"] == "BTX-AUTH-001"


def test_alert_status_can_be_updated():
    now = datetime.now(timezone.utc)
    payload = [
        event_payload(
            event_id=f"failure-{index}",
            timestamp=(now + timedelta(seconds=index)).isoformat(),
        )
        for index in range(5)
    ]
    alert = client.post("/api/v1/events", json=payload).json()[0]
    response = client.patch(
        f"/api/v1/alerts/{alert['alert_id']}",
        json={"status": "In Progress"},
    )
    assert response.status_code == 200
    assert response.json()["status"] == "In Progress"


def test_batch_size_is_validated():
    assert client.post("/api/v1/events", json=[]).status_code == 422


def test_write_endpoint_rejects_missing_api_key():
    unauthenticated = TestClient(app)
    response = unauthenticated.post("/api/v1/events/single", json=event_payload())
    assert response.status_code == 401


def test_health_reports_write_access_state():
    response = client.get("/health")
    assert response.json()["write_access"] == "enabled"



def test_detection_rule_catalog_exposes_enabled_rules_and_mitre():
    response = client.get("/api/v1/rules")
    assert response.status_code == 200
    rules = {item["rule_id"]: item for item in response.json()}
    assert len(rules) == 8
    assert "T1098" in rules["BTX-ID-001"]["mitre_attack"]
    assert "T1071.004" in rules["BTX-DNS-001"]["mitre_attack"]
    assert "T1048" in rules["BTX-EXF-001"]["mitre_attack"]


def test_incident_can_be_created_updated_and_noted():
    created = client.post("/api/v1/incidents", json={"title":"Suspicious endpoint activity","description":"Investigate endpoint telemetry","severity":"High"})
    assert created.status_code == 200
    incident = created.json()
    assert incident["status"] == "Open"
    updated = client.patch(f"/api/v1/incidents/{incident['incident_id']}", json={"status":"Investigating","assignee":"SOC Analyst"})
    assert updated.status_code == 200
    assert updated.json()["status"] == "Investigating"
    noted = client.post(f"/api/v1/incidents/{incident['incident_id']}/notes", json={"note":"Validated source host and collected event evidence."})
    assert noted.status_code == 200
    assert len(noted.json()["analyst_notes"]) == 1
    assert client.get("/api/v1/incidents?status=Investigating").json()[0]["incident_id"] == incident["incident_id"]


def test_alert_can_be_promoted_to_incident():
    now = datetime.now(timezone.utc)
    payload = [event_payload(event_id=f"bf-{i}", timestamp=(now + timedelta(seconds=i)).isoformat()) for i in range(5)]
    alert = client.post("/api/v1/events", json=payload).json()[0]
    response = client.post(f"/api/v1/alerts/{alert['alert_id']}/incident")
    assert response.status_code == 200
    assert alert["alert_id"] in response.json()["alert_ids"]
    assert len(response.json()["event_ids"]) == 5


def test_incident_writes_require_api_key():
    unauthenticated = TestClient(app)
    response = unauthenticated.post("/api/v1/incidents", json={"title":"Test incident","severity":"Low"})
    assert response.status_code == 401


def make_test_pcap():
    buffer = BytesIO()
    writer = dpkt.pcap.Writer(buffer)
    tcp = dpkt.tcp.TCP(sport=51515, dport=443, flags=dpkt.tcp.TH_SYN)
    ip = dpkt.ip.IP(src=b"\xcb\x00\x71\x0a", dst=b"\xcb\x00\x71\x14", p=dpkt.ip.IP_PROTO_TCP, data=tcp)
    ip.len = len(ip)
    eth = dpkt.ethernet.Ethernet(src=b"\x00\x11\x22\x33\x44\x55", dst=b"\x66\x77\x88\x99\xaa\xbb", type=dpkt.ethernet.ETH_TYPE_IP, data=ip)
    writer.writepkt(eth.pack(), ts=1700000000)
    return buffer.getvalue()


def test_pcap_analysis_returns_packet_metadata():
    response = client.post("/api/v1/pcap/analyze", files={"file": ("lab.pcap", make_test_pcap(), "application/vnd.tcpdump.pcap")})
    assert response.status_code == 200
    result = response.json()
    assert result["packet_count"] == 1
    assert result["protocol_counts"]["tcp"] == 1
    assert result["top_talkers"][0]["ip"] == "203.0.113.10"


def test_pcap_analysis_rejects_unsupported_file_and_bad_capture():
    wrong_type = client.post("/api/v1/pcap/analyze", files={"file": ("capture.txt", b"not a capture", "text/plain")})
    assert wrong_type.status_code == 415
    malformed = client.post("/api/v1/pcap/analyze", files={"file": ("capture.pcap", b"not a capture", "application/octet-stream")})
    assert malformed.status_code == 400


def test_pcap_analysis_requires_api_key():
    unauthenticated = TestClient(app)
    response = unauthenticated.post("/api/v1/pcap/analyze", files={"file": ("capture.pcap", make_test_pcap(), "application/octet-stream")})
    assert response.status_code == 401


def make_syn_scan_pcap():
    buffer = BytesIO()
    writer = dpkt.pcap.Writer(buffer)
    for port in range(30000, 30020):
        tcp = dpkt.tcp.TCP(sport=51515, dport=port, flags=dpkt.tcp.TH_SYN)
        ip = dpkt.ip.IP(src=b"\xcb\x00\x71\x0a", dst=b"\xcb\x00\x71\x14", p=dpkt.ip.IP_PROTO_TCP, data=tcp)
        ip.len = len(ip)
        eth = dpkt.ethernet.Ethernet(type=dpkt.ethernet.ETH_TYPE_IP, data=ip)
        writer.writepkt(eth.pack(), ts=1700000000 + port)
    return buffer.getvalue()


def test_pcap_analysis_flags_broad_syn_port_sweep():
    response = client.post("/api/v1/pcap/analyze", files={"file": ("scan.pcap", make_syn_scan_pcap(), "application/octet-stream")})
    assert response.status_code == 200
    finding = response.json()["findings"][0]
    assert finding["rule_id"] == "PCAP-SCAN-001"
    assert finding["distinct_destination_ports"] == 20


def test_destructive_clear_requires_separate_admin_key():
    main.ADMIN_API_KEY = "admin-key"
    operator_attempt = client.delete("/api/v1/data?confirm=true")
    assert operator_attempt.status_code == 403
    admin_client = TestClient(app, headers={"X-API-Key": "admin-key"})
    missing_confirmation = admin_client.delete("/api/v1/data")
    assert missing_confirmation.status_code == 400


def make_test_pcapng():
    buffer = BytesIO()
    writer = dpkt.pcapng.Writer(buffer)
    tcp = dpkt.tcp.TCP(sport=51515, dport=53, flags=dpkt.tcp.TH_SYN)
    ip = dpkt.ip.IP(src=b"\xcb\x00\x71\x0a", dst=b"\xcb\x00\x71\x14", p=dpkt.ip.IP_PROTO_TCP, data=tcp)
    ip.len = len(ip)
    eth = dpkt.ethernet.Ethernet(type=dpkt.ethernet.ETH_TYPE_IP, data=ip)
    writer.writepkt(eth.pack(), ts=1700000000)
    return buffer.getvalue()


def test_pcapng_analysis_accepts_ng_format():
    response = client.post("/api/v1/pcap/analyze", files={"file": ("lab.pcapng", make_test_pcapng(), "application/octet-stream")})
    assert response.status_code == 200
    assert response.json()["packet_count"] == 1


def test_dashboard_read_endpoints_remain_public_without_login():
    public_client = TestClient(app)
    assert public_client.get("/api/v1/alerts").status_code == 200
    assert public_client.get("/api/v1/events").status_code == 200
    assert public_client.get("/api/v1/incidents").status_code == 200
    assert public_client.get("/api/v1/metrics").status_code == 200
    assert public_client.get("/api/v1/rules").status_code == 200

def test_incident_evidence_export_includes_linked_alerts_and_events():
    now = datetime.now(timezone.utc)
    payload = [event_payload(event_id=f"evidence-{i}", timestamp=(now + timedelta(seconds=i)).isoformat()) for i in range(5)]
    alert = client.post("/api/v1/events", json=payload).json()[0]
    incident = client.post(f"/api/v1/alerts/{alert['alert_id']}/incident").json()
    response = client.get(f"/api/v1/incidents/{incident['incident_id']}/evidence")
    assert response.status_code == 200
    bundle = response.json()
    assert bundle["export_type"] == "blueteamx_incident_evidence"
    assert bundle["evidence_summary"]["linked_alert_count"] == 1
    assert bundle["evidence_summary"]["linked_event_count"] == 5


def test_incident_evidence_export_requires_operator_key():
    public_client = TestClient(app)
    response = public_client.get("/api/v1/incidents/INC-NOTREAL/evidence")
    assert response.status_code == 401


def test_alert_listing_is_public_but_alert_updates_are_protected():
    public_client = TestClient(app)
    assert public_client.get("/api/v1/alerts").status_code == 200
    assert public_client.patch("/api/v1/alerts/not-real", json={"status":"Closed"}).status_code == 401

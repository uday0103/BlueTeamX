"""Bounded PCAP/PCAPNG metadata analysis for authorized SOC lab captures."""
from collections import Counter, defaultdict
from io import BytesIO
import socket

import dpkt


def _ip_text(raw: bytes) -> str:
    try:
        return socket.inet_ntop(socket.AF_INET if len(raw) == 4 else socket.AF_INET6, raw)
    except (OSError, ValueError):
        return "unknown"


def analyze_capture(data: bytes) -> dict:
    if not data:
        raise ValueError("Capture is empty")
    readers = []
    for reader_type in (dpkt.pcap.Reader, dpkt.pcapng.Reader):
        try:
            reader = reader_type(BytesIO(data))
            # Force the reader to parse at least one record so malformed headers fail here.
            readers.append(reader)
            break
        except (dpkt.Error, ValueError, TypeError, EOFError):
            continue
    if not readers:
        raise ValueError("Unsupported or malformed PCAP/PCAPNG file")

    reader = readers[0]
    protocols = Counter()
    conversations = Counter()
    source_packets = Counter()
    scan_ports = defaultdict(set)
    dns_queries = []
    first_timestamp = None
    last_timestamp = None
    packet_count = 0

    try:
        for timestamp, frame in reader:
            packet_count += 1
            first_timestamp = timestamp if first_timestamp is None else min(first_timestamp, timestamp)
            last_timestamp = timestamp if last_timestamp is None else max(last_timestamp, timestamp)
            try:
                eth = dpkt.ethernet.Ethernet(frame)
                ip = eth.data
                if isinstance(ip, dpkt.ip.IP):
                    src, dst, proto = _ip_text(ip.src), _ip_text(ip.dst), ip.p
                    transport = ip.data
                elif isinstance(ip, dpkt.ip6.IP6):
                    src, dst, proto = _ip_text(ip.src), _ip_text(ip.dst), ip.nxt
                    transport = ip.data
                else:
                    protocols["other"] += 1
                    continue
                source_packets[src] += 1
                if isinstance(transport, dpkt.tcp.TCP):
                    protocols["tcp"] += 1
                    conversations[f"{src}:{transport.sport} -> {dst}:{transport.dport}/tcp"] += 1
                    if transport.flags & dpkt.tcp.TH_SYN and not (transport.flags & dpkt.tcp.TH_ACK):
                        scan_ports[src].add(transport.dport)
                elif isinstance(transport, dpkt.udp.UDP):
                    protocols["udp"] += 1
                    conversations[f"{src}:{transport.sport} -> {dst}:{transport.dport}/udp"] += 1
                    if transport.dport == 53 or transport.sport == 53:
                        try:
                            dns = dpkt.dns.DNS(transport.data)
                            for question in dns.qd:
                                name = question.name.decode("ascii", "replace") if isinstance(question.name, bytes) else str(question.name)
                                if name and len(dns_queries) < 100:
                                    dns_queries.append({"name": name, "source_ip": src, "destination_ip": dst})
                        except (dpkt.Error, ValueError, IndexError):
                            pass
                elif proto == dpkt.ip.IP_PROTO_ICMP:
                    protocols["icmp"] += 1
                else:
                    protocols["other"] += 1
            except (dpkt.Error, ValueError, TypeError, AttributeError):
                protocols["malformed_or_unsupported"] += 1
    except (dpkt.Error, ValueError, TypeError, EOFError) as exc:
        raise ValueError("Capture parsing failed; file may be truncated or malformed") from exc

    if packet_count == 0:
        raise ValueError("Capture contains no packets")
    findings = []
    for source, ports in scan_ports.items():
        if len(ports) >= 20:
            findings.append({
                "rule_id": "PCAP-SCAN-001",
                "severity": "Medium",
                "source_ip": source,
                "distinct_destination_ports": len(ports),
                "description": "One source sent SYN packets to at least 20 distinct destination ports; validate whether this is authorized scanning.",
            })
    return {
        "packet_count": packet_count,
        "protocol_counts": dict(protocols),
        "top_talkers": [{"ip": ip, "packets": count} for ip, count in source_packets.most_common(10)],
        "top_conversations": [{"flow": flow, "packets": count} for flow, count in conversations.most_common(10)],
        "dns_queries": dns_queries,
        "findings": findings,
        "capture_start": first_timestamp,
        "capture_end": last_timestamp,
        "analysis_note": "Metadata-only analysis. Encrypted payloads are not decrypted; findings are heuristics and require analyst validation.",
    }

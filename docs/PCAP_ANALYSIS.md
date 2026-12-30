# PCAP / PCAPNG Analysis Guide

## Purpose

BlueTeamX provides bounded, metadata-only inspection of authorized packet captures for SOC lab investigations. The endpoint does not execute payloads or decrypt encrypted sessions.

## Use the dashboard

1. Open the BlueTeamX dashboard and enter the configured operator API key.
2. Select **PCAP analysis**.
3. Choose a `.pcap`, `.pcapng`, or `.cap` file.
4. Review packet count, protocol distribution, top talkers, DNS questions, and potential findings.

## API

```http
POST /api/v1/pcap/analyze
X-API-Key: <operator-key>
Content-Type: multipart/form-data
```

Multipart field: `file`.

Supported extensions: `.pcap`, `.pcapng`, `.cap`. Maximum upload size: 20 MiB. Unsupported, empty, malformed, or truncated captures are rejected.

## Analysis output

- Packet count and observed protocol counts.
- Top source IP talkers and top conversations.
- Up to 100 DNS question names with source and destination IPs.
- A starter SYN-scan heuristic when one source sends SYN packets to 20 or more distinct destination ports.

## Limitations and safe handling

- Metadata-only: no TLS decryption, file extraction, payload reconstruction, or malware execution.
- The SYN-scan threshold is a heuristic, not proof of malicious activity.
- Capture timestamps are reported as Unix seconds.
- The analysis runs in memory and does not persist uploaded capture bytes.
- Use only captures from systems and networks you own or are authorized to investigate.
- Do not upload captures containing credentials, personal data, or confidential production traffic.
- Keep the API behind trusted access; the shared operator API key is not multi-user authentication.

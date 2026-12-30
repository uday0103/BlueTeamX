# Windows and Sysmon event collection

BlueTeamX includes a PowerShell collector at `collectors/windows_event_collector.ps1`.
It reads a bounded lookback window from the local Windows Security and Sysmon Operational logs,
normalizes supported records, and submits records individually to the authenticated ingestion API, skipping duplicate event IDs.

## Supported event coverage

| Source | Event IDs | Normalized event type |
|---|---:|---|
| Windows Security | 4625 | `authentication_failure` |
| Windows Security | 4624 | `authentication_success` |
| Windows Security | 4688 | `process_creation` |
| Windows Security | 4728, 4732, 4756 | `user_added_to_admin_group` |
| Sysmon | 1 | `process_creation` |
| Sysmon | 3 | `connection_attempt` |
| Sysmon | 22 | `dns_query` |

The collector includes provider, channel, event code, record ID and the original event data in
the event `details` object. Event IDs are derived from the machine, channel and Windows record ID
so repeated polling does not re-submit the same record.

## Run

1. Install and configure Sysmon with an appropriate configuration if Sysmon telemetry is required.
2. Ensure the account running PowerShell can read the Security and Sysmon event channels.
3. Set the API key in the current PowerShell process without placing it in the script or source control:

```powershell
$env:BLUETEAMX_API_KEY = Read-Host "BlueTeamX API key"
$env:BLUETEAMX_API_URL = "https://blueteamx-api.onrender.com"
$env:BLUETEAMX_LOOKBACK_MINUTES = "10"
.\collectors\windows_event_collector.ps1
```

Use a scheduled task to run the collector at a chosen interval. Set the lookback window slightly
longer than the schedule interval to tolerate missed runs; duplicate event IDs are rejected by the
API, so overlapping polling windows are safe; duplicate records are skipped by the collector. Run as an account with
least privilege and protect the scheduled task's environment and execution context.

## Scope and limitations

- The collector is read-only against local event logs and sends events to BlueTeamX.
- Sysmon must already be installed and configured; the collector does not install or configure it.
- Windows Security event field availability depends on audit policy and event version.
- The collector does not currently persist a local checkpoint or retry failed requests.
- This is a starter endpoint collector. Validate field mappings in your environment before relying
  on it for production monitoring.

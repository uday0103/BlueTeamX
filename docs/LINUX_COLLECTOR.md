# Linux Authentication Log Collector

## Supported telemetry

The Python standard-library collector reads a local Linux authentication log and normalizes:
- SSH failed password attempts as `authentication_failure`.
- Successful SSH password/public-key logins as `authentication_success`.
- sudo command execution as `privileged_command`.

Default log path is `/var/log/auth.log` (Debian/Ubuntu). For RHEL-family systems, set `BLUETEAMX_AUTH_LOG=/var/log/secure`.

## Run

Python 3.10+ is required. Run on a host you own or are authorized to monitor:

```bash
export BLUETEAMX_API_URL="https://blueteamx-api.onrender.com"
export BLUETEAMX_API_KEY="<operator-key>"
export BLUETEAMX_LOOKBACK_MINUTES="10"
python3 collectors/linux_auth_collector.py
```

Optional environment variables:
- `BLUETEAMX_AUTH_LOG`: path to the auth log.
- `BLUETEAMX_LOOKBACK_MINUTES`: lookback window from 1 to 1,440 minutes.
- `HOSTNAME`: host label used in normalized events.

## Operational notes

- The collector reads log records only; it does not change host configuration.
- Event IDs are deterministic hashes of the log path and line, allowing duplicate protection on repeat runs.
- A batch is capped at 1,000 events.
- The collector needs read permission for the selected log file and outbound HTTPS access to the API.
- It does not follow rotated logs or maintain a persistent checkpoint. Set a suitable lookback window and schedule it accordingly.
- Do not collect or transmit logs from systems without authorization.

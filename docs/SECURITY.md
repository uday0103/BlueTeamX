# Security Notes

## Current security posture

BlueTeamX is a portfolio and authorized-lab MVP. It is not approved for production or multi-tenant use.

### Current controls

- Event fields are validated with Pydantic models.
- Batch ingestion is limited to 1,000 events per request.
- Duplicate event IDs are rejected by the API.
- CORS is restricted to the configured origin list (defaults to the deployed dashboard).
- PostgreSQL credentials are read from the backend-only `DATABASE_URL` environment variable.
- Supabase Row Level Security is enabled on the event and alert tables. The backend connects directly to PostgreSQL using its database role; direct PostgreSQL connections are governed by database-role privileges rather than the Supabase Data API's RLS request context.

### Known gaps

- Dashboard API reads and writes require a Supabase Auth bearer session with an `app_metadata.role` of `analyst` or `admin`. The legacy operator key remains for trusted collector/service ingestion.
- Workspace clearing requires the verified Supabase `admin` role or the separately configured administrator service key. MFA and a dedicated analyst-action audit log are not yet configured.
- There is no tenant isolation, audit trail for analyst actions, or request-rate limiting.
- There is no dedicated secret-rotation workflow.
- No production telemetry privacy or retention policy has been implemented.
- Detection rules are starter heuristics and may produce false positives or miss activity.

## Deployment checklist

Before any non-lab exposure:

1. Configure Supabase Auth users and assign roles only through trusted `app_metadata`.
2. Enforce MFA, rate limits, session revocation checks, and an immutable analyst audit trail before production use.
3. Keep `BLUETEAMX_API_KEY` and `BLUETEAMX_ADMIN_API_KEY` private and rotate them separately. The clear-data endpoint requires the administrator key and explicit `confirm=true`.
4. Configure `CORS_ORIGINS` to exact trusted origins only.
5. Keep `DATABASE_URL` only in Render backend environment variables. Never put it in `VITE_*` variables, source code, screenshots, or Git history.
6. Rotate database credentials if they have ever been committed or shared.
7. Add rate limits, request-size limits, structured security logging, and alerting for API abuse.
8. Define data minimization, retention, deletion, backup, and restore procedures.
9. Review PostgreSQL role privileges and keep application credentials least-privileged.
10. Run dependency, SAST, and deployment security checks before release.

## Safe lab use

- Use synthetic or authorized lab events.
- Do not upload passwords, access tokens, personal data, or confidential production logs.
- Treat IOC matches and process-name detections as investigation leads, not proof of compromise.

## API key configuration

Set `SUPABASE_URL` and `SUPABASE_PUBLISHABLE_KEY` on the backend, and `VITE_SUPABASE_URL` plus `VITE_SUPABASE_PUBLISHABLE_KEY` on the frontend. The publishable key is designed for browser use; never expose a service-role or secret key. Dashboard users sign in with Supabase Auth and send bearer access tokens. The API validates the token with Supabase Auth and reads the role from trusted `app_metadata`. Keep the legacy `BLUETEAMX_API_KEY` and `BLUETEAMX_ADMIN_API_KEY` only for trusted service/collector compatibility.

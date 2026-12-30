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

- Read-only API endpoints remain public. Write endpoints require the shared `BLUETEAMX_API_KEY` configured server-side and passed as `X-API-Key` by the operator dashboard. This is not per-user authentication or role-based authorization.
- The clear-data endpoint requires a separate administrator API key, but there is no per-user identity, MFA, or auditable role assignment.
- There is no tenant isolation, audit trail for analyst actions, or request-rate limiting.
- There is no dedicated secret-rotation workflow.
- No production telemetry privacy or retention policy has been implemented.
- Detection rules are starter heuristics and may produce false positives or miss activity.

## Deployment checklist

Before any non-lab exposure:

1. Put the API behind an authentication gateway or implement a proper identity provider with server-side authorization.
2. Replace shared operator/admin API keys with an identity provider and per-user RBAC before production use.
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

Set `BLUETEAMX_API_KEY` and `BLUETEAMX_ADMIN_API_KEY` as separate secret environment variables on the Render backend service. Do not reuse the same value for both. Use a long, randomly generated value and do not commit it to GitHub or place it in a `VITE_*` variable. The dashboard has an operator-key field; the value is held only in page memory and sent in the `X-API-Key` header for write requests. If both server variables are absent, write endpoints fail closed with HTTP 503. Invalid or missing operator/admin keys receive HTTP 401. Destructive operations return HTTP 503 when the admin key is not configured and HTTP 403 when the caller is not an administrator. Read-only endpoints remain publicly accessible in this MVP.

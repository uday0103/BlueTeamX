# Architecture

## Components

- **Frontend:** React + TypeScript + Vite, deployed as a Render Static Site.
- **API:** FastAPI, deployed as a Render web service.
- **Persistence:** Supabase PostgreSQL, accessed by the backend with psycopg.
- **CI:** GitHub Actions runs Python tests and a frontend production build.

## Event lifecycle

1. An analyst submits one normalized event or imports a JSON batch.
2. FastAPI validates the event with the Pydantic `SecurityEvent` model.
3. The backend persists the event to `public.security_events`.
4. Detection functions evaluate the current event collection.
5. New alerts are inserted into `public.security_alerts`.
6. The dashboard refreshes event, alert, and metric views.
7. An analyst changes an alert status; the API updates its persisted status and JSON payload.

## Database tables

### `public.security_events`

- `event_id`: text primary key
- `timestamp`: timestamptz
- `source`: text
- `host`: text
- `payload`: jsonb containing the normalized event
- `created_at`: timestamptz

### `public.security_alerts`

- `alert_id`: text primary key
- `rule_id`: text
- `severity`: text
- `status`: text
- `created_at`: timestamptz
- `payload`: jsonb containing the alert

## Runtime notes

The backend loads persisted events and alerts during startup. PostgreSQL is the durable store when `DATABASE_URL` is configured. The in-process collections are used for current detection and response assembly, so the present implementation is designed for a single backend instance. Multiple concurrent instances would need database-backed querying and coordinated detection/idempotency rather than relying on process-local state.

## Trust boundaries

The browser is an untrusted client. The API is publicly reachable in the current MVP and does not implement user authentication. The database connection string must remain server-side. Do not use this deployment for confidential or production security telemetry until authentication, authorization, tenant isolation, rate limiting, and operational controls are implemented.

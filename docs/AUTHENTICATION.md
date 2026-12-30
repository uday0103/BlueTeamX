# BlueTeamX Authentication and Roles

## Identity provider

BlueTeamX uses Supabase Auth for dashboard sign-in. The React dashboard uses the Supabase publishable key; the backend validates each bearer access token against the Supabase Auth `/auth/v1/user` endpoint before accepting it.

Required environment variables:

### Backend (Render API)

- `SUPABASE_URL`: project URL, for this deployment `https://piiysuwuvpuawdzqxmxs.supabase.co`.
- `SUPABASE_PUBLISHABLE_KEY`: the project's public publishable key. This is not a service-role or secret key.

### Frontend (Render static site build environment)

- `VITE_SUPABASE_URL`: same project URL.
- `VITE_SUPABASE_PUBLISHABLE_KEY`: same public publishable key.

Never place a service-role key, secret API key, database password, or `BLUETEAMX_ADMIN_API_KEY` in frontend variables.

## Provision users and assign roles

Create/invite users from Supabase Dashboard → Authentication → Users. Public self-registration should remain disabled unless the deployment owner deliberately enables and governs it.

Assign the role in the user's **app_metadata** (not user_metadata):

```json
{"role":"analyst"}
```

or:

```json
{"role":"admin"}
```

Only an administrator with trusted Supabase project access should change app_metadata. Do not use user-editable user_metadata for authorization. Users should sign out and sign back in or refresh their session after a role change so their claims are current.

## Authorization model

- Unauthenticated users can access only the health endpoint and sign-in screen.
- Authenticated analyst and admin sessions can read events, alerts, incidents, metrics, and detection rules.
- Analysts and admins can ingest events, update alert status, create/update incidents, add notes, and analyze authorized PCAP captures.
- Only admins can clear the workspace.
- Backend role checks use the role returned in Supabase's authenticated user record. Client-side UI state is not trusted for authorization.

The legacy `BLUETEAMX_API_KEY` remains available for the Windows collector and trusted service-to-service ingestion. `BLUETEAMX_ADMIN_API_KEY` remains a compatibility path for administrator automation. These shared credentials are not intended for human dashboard accounts.

## Important limitations

- This is a single-workspace RBAC model (analyst/admin), not multi-tenant isolation.
- The backend currently validates access tokens with the Supabase Auth user endpoint on each API request. This adds a network dependency and should be paired with rate limiting and monitoring before broader production exposure.
- Analyst actions are not yet recorded in a dedicated immutable audit log.
- MFA enforcement and account lifecycle automation are not yet configured.

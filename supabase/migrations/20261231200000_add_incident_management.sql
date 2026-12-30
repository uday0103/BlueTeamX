CREATE TABLE IF NOT EXISTS public.security_incidents (
  incident_id text PRIMARY KEY,
  title text NOT NULL CHECK (char_length(title) BETWEEN 3 AND 200),
  description text NOT NULL DEFAULT '',
  severity text NOT NULL CHECK (severity IN ('Critical','High','Medium','Low')),
  status text NOT NULL DEFAULT 'Open' CHECK (status IN ('Open','Investigating','Contained','Resolved','Closed')),
  assignee text,
  alert_ids text[] NOT NULL DEFAULT '{}',
  event_ids text[] NOT NULL DEFAULT '{}',
  analyst_notes jsonb NOT NULL DEFAULT '[]'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  closed_at timestamptz
);
CREATE INDEX IF NOT EXISTS idx_security_incidents_status_created ON public.security_incidents (status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_security_incidents_severity ON public.security_incidents (severity);
ALTER TABLE public.security_incidents ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.security_incidents FROM anon, authenticated;
GRANT ALL ON TABLE public.security_incidents TO service_role;

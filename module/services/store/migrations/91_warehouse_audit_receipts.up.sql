CREATE TABLE public.warehouse_audit_receipts (
    event_id uuid PRIMARY KEY,
    digest bytea NOT NULL,
    UNIQUE (event_id, digest),
    category text,
    namespace text,
    event_json text,
    org_id uuid,
    actor_id uuid,
    available_at timestamptz NOT NULL DEFAULT now(),
    CHECK (octet_length(digest) = 32),
    CHECK (event_json IS NULL OR (
        event_json::jsonb->>'ID' IS NOT DISTINCT FROM event_id::text
        AND event_json::jsonb->>'OrgID' IS NOT DISTINCT FROM coalesce(org_id::text, '')
        AND (org_id IS NOT NULL OR actor_id IS NULL OR event_json::jsonb->>'ActorID' IS NOT DISTINCT FROM actor_id::text)
    ))
);
CREATE INDEX warehouse_audit_receipts_pending ON public.warehouse_audit_receipts (available_at, event_id) WHERE event_json IS NOT NULL;
ALTER TABLE public.warehouse_audit_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.warehouse_audit_receipts FORCE ROW LEVEL SECURITY;
CREATE POLICY warehouse_receipt_tenant_insert ON public.warehouse_audit_receipts
    FOR INSERT TO app_tenant WITH CHECK (
        (org_id IS NOT NULL AND org_id::text = COALESCE(NULLIF(current_setting('codefly.current_tenant_id', true), ''::text), current_setting('app.current_org_id', true)))
        OR (org_id IS NULL AND actor_id IS NOT NULL AND actor_id::text = COALESCE(NULLIF(current_setting('codefly.current_user_id', true), ''::text), current_setting('app.current_user_id', true)))
    );
CREATE POLICY warehouse_receipt_tenant_select ON public.warehouse_audit_receipts
    FOR SELECT TO app_tenant USING (
        (org_id IS NOT NULL AND org_id::text = COALESCE(NULLIF(current_setting('codefly.current_tenant_id', true), ''::text), current_setting('app.current_org_id', true)))
        OR (org_id IS NULL AND actor_id IS NOT NULL AND actor_id::text = COALESCE(NULLIF(current_setting('codefly.current_user_id', true), ''::text), current_setting('app.current_user_id', true)))
    );
CREATE POLICY app_control_plane_explicit_rows ON public.warehouse_audit_receipts
    TO app_control_plane USING (current_user = 'app_control_plane') WITH CHECK (current_user = 'app_control_plane');
GRANT SELECT (event_id, digest), INSERT ON public.warehouse_audit_receipts TO app_tenant;
GRANT SELECT, INSERT, UPDATE (category, namespace, event_json, available_at) ON public.warehouse_audit_receipts TO app_control_plane;

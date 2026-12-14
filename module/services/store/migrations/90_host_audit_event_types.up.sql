-- The event types a composed module declared through the audit interface
-- (codefly.dev/audit, host.audit.v1 DeclareEventTypes): each module's whole
-- set, which a declaration replaces, so a type left out is no longer emitted.
-- Emit reads it to refuse an undeclared type; the events themselves are rows
-- of audit_events like every other.
--
-- It is not audit_event_types: that registry is additive (a type may only
-- grow, and is never withdrawn) and bound per namespace by the operator, and
-- a row of it is what every reader, export and webhook resolves a type by.
-- A module's set here is replaced by the module alone and names types within
-- the module, so two modules may each declare "document.exported".
--
-- A declaration belongs to the deployment, as the module's composition does,
-- so the table is global: no organization, no row security, exact grants.
CREATE TABLE public.host_audit_event_types (
    module text NOT NULL,
    name text NOT NULL,
    description text DEFAULT ''::text NOT NULL,
    declared_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT host_audit_event_types_pkey PRIMARY KEY (module, name),
    CONSTRAINT host_audit_event_types_name_check CHECK ((name ~ '^[a-z0-9._-]{1,128}$'::text)),
    CONSTRAINT host_audit_event_types_description_check CHECK ((octet_length(description) <= 512))
);
GRANT SELECT,INSERT,UPDATE,DELETE ON TABLE public.host_audit_event_types TO app_control_plane;

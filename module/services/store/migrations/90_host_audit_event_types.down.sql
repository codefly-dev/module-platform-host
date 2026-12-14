SET LOCAL lock_timeout = '15s';
-- Dropping the table withdraws every module's declared event types: an image
-- rolled back below this migration does not serve the audit interface, and
-- the events already filed stay in audit_events.
DROP TABLE public.host_audit_event_types;

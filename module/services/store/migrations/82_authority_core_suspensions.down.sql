SET LOCAL lock_timeout = '15s';
-- Dropping the record lifts every standing suspension: an image rolled back
-- below this migration enforces none.
DROP TABLE public.authority_core_suspensions;

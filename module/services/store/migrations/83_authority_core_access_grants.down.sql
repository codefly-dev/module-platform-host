SET LOCAL lock_timeout = '15s';
-- Dropping the record ends every access grant: an image rolled back below
-- this migration serves no access interface.
DROP TABLE public.authority_core_access_revisions;
DROP TABLE public.authority_core_access_grants;

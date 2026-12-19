SET LOCAL lock_timeout = '15s';
-- Persist disclosure policy even if the operation is later removed.
ALTER TABLE public.datasource_operation_attempts
  ADD COLUMN protect_output boolean NOT NULL DEFAULT false;

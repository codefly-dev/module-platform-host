SET LOCAL lock_timeout = '15s';
-- Validate the whole table under the DDL lock. A SELECT by a managed
-- migrator is filtered by FORCE RLS and can miss every protected attempt.
ALTER TABLE public.datasource_operation_attempts
  ADD CONSTRAINT protected_source_attempts_remain CHECK (NOT protect_output);
ALTER TABLE public.datasource_operation_attempts DROP COLUMN protect_output;

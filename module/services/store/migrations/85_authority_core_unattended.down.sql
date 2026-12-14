SET LOCAL lock_timeout = '15s';
-- Dropping the records withdraws every synthetic identity and every agent's
-- tool declaration: an image rolled back below this migration mints no
-- synthetic identity and bounds no agent by its tools. The role grants made
-- to a synthetic identity are removed with it, as a removal removes them, so
-- none stands for an id nothing configures.
DELETE FROM public.authority_core_role_grants WHERE left(person_id, 10) = 'synthetic:';
DROP TABLE public.authority_core_agent_tools;
DROP TABLE public.authority_core_synthetic_identities;

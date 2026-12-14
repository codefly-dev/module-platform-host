SET LOCAL lock_timeout = '15s';
-- Dropping the mapping leaves every team as it stands: its members stop
-- following a group and are edited by hand again.
DROP TABLE public.identity_provider_group_teams;

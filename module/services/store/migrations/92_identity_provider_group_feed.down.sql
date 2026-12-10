SET LOCAL lock_timeout = '15s';
-- Dropping the record of the answers applied leaves every team as it stands.
-- An image rolled back below this migration applies a person's groups without
-- a version again, so a late answer can undo a newer one.
DROP INDEX public.identity_provider_group_teams_one_team_idx;
DROP TABLE public.authority_core_group_baselines;
DROP TABLE public.authority_core_group_answers;

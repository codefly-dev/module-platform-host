-- Never turn protected installations back into ordinary pages on downgrade.
SET LOCAL lock_timeout = '15s';
LOCK TABLE public.authority_core_app_policies IN ACCESS EXCLUSIVE MODE;
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM public.authority_core_app_policies) THEN
        RAISE EXCEPTION 'Uninstall protected installations before removing app policy storage';
    END IF;
END;
$$;

DROP TRIGGER authority_core_app_team_deleted ON public.teams;
DROP FUNCTION public.authority_core_app_team_deleted();
DROP TRIGGER authority_core_purge_apps ON public.authority_core_installations;
DROP FUNCTION public.authority_core_purge_apps();
DROP TRIGGER authority_core_keep_app_protection ON public.authority_core_app_policies;
DROP FUNCTION public.authority_core_keep_app_protection();
DROP TABLE public.authority_core_app_grants;
DROP TABLE public.authority_core_app_policies;
ALTER TABLE public.authority_core_installations
    DROP CONSTRAINT authority_core_installations_app_key,
    DROP COLUMN app_revision;

-- Reverts migration 86: a team membership row moves the organization's
-- authorization revision with the person's again, so one membership change
-- ends every capability minted in the organization. The revisions already
-- advanced are kept (a revision only ever advances), so nothing issued before
-- this runs is revived.

GRANT CREATE ON SCHEMA public TO app_control_plane;
SET LOCAL ROLE app_control_plane;
CREATE OR REPLACE FUNCTION public.authorization_revision_team_member_mutation() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
DECLARE
    target_org UUID;
BEGIN
    IF TG_OP IN ('UPDATE', 'DELETE') THEN
        SELECT org_id INTO target_org
        FROM public.teams
        WHERE id = OLD.team_id;
        PERFORM public.bump_principal_and_organization_authorization(target_org, OLD.user_id);
    END IF;
    IF TG_OP IN ('INSERT', 'UPDATE') THEN
        SELECT org_id INTO target_org
        FROM public.teams
        WHERE id = NEW.team_id;
        IF TG_OP <> 'UPDATE'
           OR NEW.team_id IS DISTINCT FROM OLD.team_id
           OR NEW.user_id IS DISTINCT FROM OLD.user_id
           OR NEW.role IS DISTINCT FROM OLD.role THEN
            PERFORM public.bump_principal_and_organization_authorization(target_org, NEW.user_id);
        END IF;
        RETURN NEW;
    END IF;
    RETURN OLD;
END
$$;
RESET ROLE;
REVOKE CREATE ON SCHEMA public FROM app_control_plane;

-- A team membership change ends the affected person's capabilities, and
-- nobody else's.
--
-- team_members_bump_authorization_revision has moved two revisions on every
-- membership row since the baseline: the person's, and the organization's
-- (bump_principal_and_organization_authorization). The organization's is
-- sealed into every capability minted in the organization, so one person
-- joining or leaving one team ended every capability of every member, to be
-- issued again. That is coarser than revocation needs to be, and it grows
-- with the organization: a directory sync that touches one row per person
-- refuses the whole organization once per row.
--
-- The person's revision alone covers what a membership gives, because every
-- capability whose authority can derive from a person's membership of a team
-- is sealed to that person:
--
--   * the authority core seals a capability to its owner's epoch, which sums
--     the owner's principal_authorization_revisions (coreTx.PersonEpoch), and
--     reads the owner's teams only when it decides for that owner (a root, a
--     cast, a role view, a hop on their chain, a delegation they gave);
--   * accounts' own Work Contexts are sealed to the greater of the
--     organization's revision and the owner's (EffectiveRevision,
--     WorkContextOwnerRevision). Both draw on one sequence
--     (authorization_revision_sequence), so the owner's revision moving alone
--     moves that number past every value sealed before;
--   * the readable-source cursor digests the greatest revision among its
--     subjects, and a subject's teams are read for that subject only.
--
-- What a team itself holds (a role grant, a scope grant, a share, the team's
-- existence) is not a membership row and keeps its own trigger: those still
-- move the organization's revision or the grant epochs of the team's members.
--
-- The organization is read from the row (team_members.org_id, held to the
-- team's by team_members_team_org_fkey) rather than looked up in teams: a row
-- removed by the cascade of its team's deletion no longer finds the team, and
-- the lookup then moved nothing for the person.
--
-- The trigger, its timing (BEFORE, in the row's own transaction), its owner
-- and its grants are unchanged: replacing the body preserves them.

GRANT CREATE ON SCHEMA public TO app_control_plane;
SET LOCAL ROLE app_control_plane;
CREATE OR REPLACE FUNCTION public.authorization_revision_team_member_mutation() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
BEGIN
    IF TG_OP IN ('UPDATE', 'DELETE') THEN
        PERFORM public.bump_principal_authorization_revision(OLD.org_id, OLD.user_id);
    END IF;
    IF TG_OP IN ('INSERT', 'UPDATE') THEN
        IF TG_OP <> 'UPDATE'
           OR NEW.team_id IS DISTINCT FROM OLD.team_id
           OR NEW.user_id IS DISTINCT FROM OLD.user_id
           OR NEW.role IS DISTINCT FROM OLD.role THEN
            PERFORM public.bump_principal_authorization_revision(NEW.org_id, NEW.user_id);
        END IF;
        RETURN NEW;
    END IF;
    RETURN OLD;
END
$$;
RESET ROLE;
REVOKE CREATE ON SCHEMA public FROM app_control_plane;

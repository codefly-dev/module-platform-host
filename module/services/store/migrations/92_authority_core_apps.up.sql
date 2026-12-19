-- The installation survives uninstall and keeps the last policy revision
-- even when the policy itself is gone. Authority assigns a new installation
-- revision to every policy change. Other changes can advance it independently.
SET LOCAL lock_timeout = '15s';

ALTER TABLE public.authority_core_installations
    ADD COLUMN app_revision bigint NOT NULL DEFAULT 0 CHECK (app_revision >= 0),
    ADD CONSTRAINT authority_core_installations_app_key UNIQUE (organization_id, id, target);

-- Like the other authority_core records these are control-plane only. The
-- composite foreign keys bind both ends of each grant to the same tenant.
CREATE TABLE public.authority_core_app_policies (
    organization_id uuid NOT NULL,
    installation_id text NOT NULL,
    target text NOT NULL,
    generation bigint NOT NULL CHECK (generation > 0),
    digest text NOT NULL CHECK (digest <> ''),
    apps jsonb NOT NULL CHECK (jsonb_typeof(apps) = 'array' AND jsonb_array_length(apps) > 0),
    suspended text[],
    PRIMARY KEY (organization_id, installation_id),
    FOREIGN KEY (organization_id, installation_id, target)
        REFERENCES public.authority_core_installations (organization_id, id, target) ON DELETE CASCADE
);

CREATE TABLE public.authority_core_app_grants (
    organization_id uuid NOT NULL,
    installation_id text NOT NULL,
    app text NOT NULL CHECK (app <> ''),
    team_id uuid NOT NULL,
    role text NOT NULL CHECK (role IN ('user', 'admin')),
    position bigint NOT NULL,
    PRIMARY KEY (organization_id, installation_id, app, team_id, role),
    FOREIGN KEY (organization_id, installation_id)
        REFERENCES public.authority_core_app_policies (organization_id, installation_id) ON DELETE CASCADE,
    FOREIGN KEY (team_id, organization_id)
        REFERENCES public.teams (id, org_id) ON DELETE CASCADE
);
CREATE INDEX authority_core_app_grants_team_idx ON public.authority_core_app_grants (team_id, organization_id);

GRANT SELECT,INSERT,UPDATE,DELETE ON TABLE public.authority_core_app_policies TO app_control_plane;
GRANT SELECT,INSERT,DELETE ON TABLE public.authority_core_app_grants TO app_control_plane;

-- Uninstall is a status update. Even a writer that only revokes the
-- installation must leave nothing that could attach to its next incarnation.
CREATE FUNCTION public.authority_core_purge_apps() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM public.authority_core_app_policies
     WHERE organization_id = OLD.organization_id AND installation_id = OLD.id;
    RETURN NEW;
END;
$$;
CREATE TRIGGER authority_core_purge_apps BEFORE UPDATE OF status ON public.authority_core_installations
    FOR EACH ROW WHEN (NEW.status = 'revoked')
    EXECUTE FUNCTION public.authority_core_purge_apps();
REVOKE ALL ON FUNCTION public.authority_core_purge_apps() FROM PUBLIC;

-- The issuer removes the policy before it revokes the installation in
-- the same transaction. A deletion on its own must never reopen a page.
CREATE FUNCTION public.authority_core_keep_app_protection() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM public.authority_core_installations i
               WHERE i.organization_id = OLD.organization_id AND i.id = OLD.installation_id
                 AND i.status <> 'revoked')
       AND NOT EXISTS (SELECT 1 FROM public.authority_core_app_policies p
                       WHERE p.organization_id = OLD.organization_id AND p.installation_id = OLD.installation_id)
    THEN
        RAISE EXCEPTION 'Uninstall before removing app protection' USING ERRCODE = '23514';
    END IF;
    RETURN NULL;
END;
$$;
CREATE CONSTRAINT TRIGGER authority_core_keep_app_protection
    AFTER DELETE ON public.authority_core_app_policies DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION public.authority_core_keep_app_protection();
REVOKE ALL ON FUNCTION public.authority_core_keep_app_protection() FROM PUBLIC;

-- A tenant can delete a team but cannot touch the control-plane records.
-- Move each affected installation's seal and policy once before the FK
-- removes the grants, including when the team holds both roles.
CREATE FUNCTION public.authority_core_app_team_deleted() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
    UPDATE public.authority_core_installations i
       SET revision = i.revision + 1, app_revision = i.revision + 1
      FROM public.authority_core_app_grants g
     WHERE g.team_id = OLD.id AND g.organization_id = OLD.org_id
       AND i.organization_id = g.organization_id AND i.id = g.installation_id;
    RETURN OLD;
END;
$$;
CREATE TRIGGER authority_core_app_team_deleted BEFORE DELETE ON public.teams
    FOR EACH ROW EXECUTE FUNCTION public.authority_core_app_team_deleted();
REVOKE ALL ON FUNCTION public.authority_core_app_team_deleted() FROM PUBLIC;
GRANT CREATE ON SCHEMA public TO app_control_plane;
ALTER FUNCTION public.authority_core_app_team_deleted() OWNER TO app_control_plane;
REVOKE CREATE ON SCHEMA public FROM app_control_plane;

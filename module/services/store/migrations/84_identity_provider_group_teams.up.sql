-- A team fed by an identity-provider group: the members of a team mapped here
-- are the people of the organization the provider asserts in that group, and
-- nobody edits them by hand. The host applies a person's verified groups to
-- these teams in one transaction (business.ApplyIdentityProviderGroups): a
-- team_members row added or removed there moves the person's authorization
-- revision in the same transaction (team_members_bump_authorization_revision),
-- so what the team's roles gave ends, or starts, on the next check.
--
-- A group names teams of its own organization alone: team_id and org_id are
-- one composite reference to public.teams, so a mapping can never name another
-- organization's team. A team that is deleted takes its mappings with it.
CREATE TABLE public.identity_provider_group_teams (
    org_id uuid NOT NULL,
    group_name text NOT NULL,
    team_id uuid NOT NULL,
    created_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
    CONSTRAINT identity_provider_group_teams_pkey PRIMARY KEY (org_id, group_name, team_id),
    CONSTRAINT identity_provider_group_teams_group_name_check CHECK (((length(group_name) >= 1) AND (length(group_name) <= 256) AND (group_name = btrim(group_name)))),
    CONSTRAINT identity_provider_group_teams_org_id_fkey FOREIGN KEY (org_id) REFERENCES public.organizations(id) ON DELETE CASCADE,
    CONSTRAINT identity_provider_group_teams_team_fkey FOREIGN KEY (team_id, org_id) REFERENCES public.teams(id, org_id) ON DELETE CASCADE
);

CREATE INDEX identity_provider_group_teams_team_idx ON public.identity_provider_group_teams (team_id);

ALTER TABLE public.identity_provider_group_teams ENABLE ROW LEVEL SECURITY;
ALTER TABLE ONLY public.identity_provider_group_teams FORCE ROW LEVEL SECURITY;

CREATE POLICY identity_provider_group_teams_tenant ON public.identity_provider_group_teams
    USING (((org_id)::text = COALESCE(NULLIF(current_setting('codefly.current_tenant_id'::text, true), ''::text), current_setting('app.current_org_id'::text, true))))
    WITH CHECK (((org_id)::text = COALESCE(NULLIF(current_setting('codefly.current_tenant_id'::text, true), ''::text), current_setting('app.current_org_id'::text, true))));

CREATE POLICY app_control_plane_explicit_rows ON public.identity_provider_group_teams
    TO app_control_plane
    USING ((CURRENT_USER = 'app_control_plane'::name))
    WITH CHECK ((CURRENT_USER = 'app_control_plane'::name));

GRANT SELECT,INSERT,DELETE ON TABLE public.identity_provider_group_teams TO app_tenant;
GRANT SELECT,INSERT,DELETE ON TABLE public.identity_provider_group_teams TO app_control_plane;

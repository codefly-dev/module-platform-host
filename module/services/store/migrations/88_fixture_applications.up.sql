-- What a selected fixture has already applied to this store.
--
-- A host started with a fixture applies it at every start, and until now it
-- applied all of it again each time: every person, membership and team was
-- written over, which moved the organization's authorization revision (so a
-- restart ended every capability issued before it), and every grant and team
-- seat a fixture installation makes was made again, so a role an
-- administrator had revoked, or a person they had taken off a team, came back
-- at the next start.
--
-- A start now records each part of the fixture it applied: the people,
-- organizations, teams, roles and collections as one part ("identity"), and
-- each role-gated installation the fixture declares as a part of its own.
-- digest is the digest of that part as the fixture states it, and detail what
-- a later start needs of it without writing anything (the ids the identity
-- part resolved to). A later start that reads the same digest leaves the part
-- as it stands; an edited fixture has another digest and is applied again.
--
-- It is configuration of the host's own start and the control plane's alone:
-- request traffic has no access. No deployment that selects no fixture ever
-- writes a row.
CREATE TABLE public.fixture_applications (
    fixture text NOT NULL,
    part text NOT NULL,
    digest text NOT NULL,
    detail jsonb DEFAULT '{}'::jsonb NOT NULL,
    applied_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT fixture_applications_pkey PRIMARY KEY (fixture, part),
    CONSTRAINT fixture_applications_named_check CHECK (((fixture <> ''::text) AND (part <> ''::text) AND (digest <> ''::text)))
);

GRANT SELECT,INSERT,UPDATE,DELETE ON TABLE public.fixture_applications TO app_control_plane;

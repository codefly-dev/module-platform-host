-- Access grants (codefly.dev/access): actions one subject (a person, a team or
-- an installation) holds on one collection, one document or one exact
-- version of it, beyond what a role on an installation reaches. The record is
-- the shared access core's (access.Tx): this host writes and answers every
-- grant, and the module serving the kind stores none.
--
-- The natural key is one grant per organization, reference (kind, id and
-- version; an empty version follows every version) and subject. The core
-- names an organization, a resource and a subject by the ids it was handed,
-- so the columns are text and carry no foreign key: a grant to a subject that
-- is gone decides nothing, because the core reads who a viewer is live.
CREATE TABLE public.authority_core_access_grants (
    organization_id text NOT NULL,
    resource_kind text NOT NULL,
    resource_id text NOT NULL,
    version text DEFAULT ''::text NOT NULL,
    subject_kind text NOT NULL,
    subject_id text NOT NULL,
    id text NOT NULL,
    actions jsonb NOT NULL,
    expires_at timestamp with time zone,
    granted_by text DEFAULT ''::text NOT NULL,
    created_at timestamp with time zone NOT NULL,
    sources jsonb DEFAULT '[]'::jsonb NOT NULL,
    CONSTRAINT authority_core_access_grants_pkey PRIMARY KEY (organization_id, resource_kind, resource_id, version, subject_kind, subject_id),
    CONSTRAINT authority_core_access_grants_subject_kind_check CHECK ((subject_kind = ANY (ARRAY['person'::text, 'team'::text, 'installation'::text])))
);
-- What a viewer's listing and an uninstall read: the grants one subject holds.
CREATE INDEX authority_core_access_grants_subject_idx ON public.authority_core_access_grants (organization_id, subject_kind, subject_id);

-- An organization's count of the changes made to its grants: it moves on
-- every put and on every delete that removed one, and never goes back. A
-- page of a viewer's grants binds it.
CREATE TABLE public.authority_core_access_revisions (
    organization_id text NOT NULL,
    revision bigint NOT NULL,
    CONSTRAINT authority_core_access_revisions_pkey PRIMARY KEY (organization_id),
    CONSTRAINT authority_core_access_revisions_revision_check CHECK ((revision > 0))
);

GRANT SELECT,INSERT,UPDATE,DELETE ON TABLE public.authority_core_access_grants TO app_control_plane;
GRANT SELECT,INSERT,UPDATE ON TABLE public.authority_core_access_revisions TO app_control_plane;

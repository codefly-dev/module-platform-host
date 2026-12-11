-- Teams fed by identity-provider groups go through the authority core's
-- versioned group feed (authority.ApplyVerifiedGroups). The core decides a
-- person's teams from one answer of the provider and has the host's directory
-- record them with the answer applied, in the transaction that ends what the
-- person was issued. These two relations are that record.
--
-- authority_core_group_answers is the answer last applied to one person in
-- one organization: its version, the digest of the groups it named, and the
-- baseline it was given under. An answer older than the one recorded is
-- refused, and so is one at the same version that names other groups. A row
-- outlives the membership it was applied to, so a person who leaves an
-- organization and returns is not handed an answer older than the last one.
--
-- authority_core_group_baselines is the run of the provider's counter an
-- organization is at; no row is the first run (zero). Moving it forward makes
-- every answer recorded under an earlier run void: they are read by baseline.
--
-- Both are the core's own records, as the other authority_core relations are:
-- ids are text, written by the control plane alone inside the core's
-- transaction, and never deleted.
CREATE TABLE public.authority_core_group_answers (
    organization_id text NOT NULL,
    person_id text NOT NULL,
    baseline bigint DEFAULT 0 NOT NULL,
    version bigint NOT NULL,
    digest text NOT NULL,
    applied_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
    CONSTRAINT authority_core_group_answers_pkey PRIMARY KEY (organization_id, person_id),
    CONSTRAINT authority_core_group_answers_version_check CHECK ((version > 0)),
    CONSTRAINT authority_core_group_answers_baseline_check CHECK ((baseline >= 0))
);
GRANT SELECT,INSERT,UPDATE ON TABLE public.authority_core_group_answers TO app_control_plane;

CREATE TABLE public.authority_core_group_baselines (
    organization_id text NOT NULL,
    baseline bigint NOT NULL,
    moved_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
    CONSTRAINT authority_core_group_baselines_pkey PRIMARY KEY (organization_id),
    CONSTRAINT authority_core_group_baselines_baseline_check CHECK ((baseline > 0))
);
GRANT SELECT,INSERT,UPDATE ON TABLE public.authority_core_group_baselines TO app_control_plane;

-- One group feeds one team (the core's group → team map). Migration 84 keyed
-- a mapping by (organization, group, team), which let one group name several
-- teams; nothing has written such a pair, and from here the store refuses it.
CREATE UNIQUE INDEX identity_provider_group_teams_one_team_idx ON public.identity_provider_group_teams (org_id, group_name);

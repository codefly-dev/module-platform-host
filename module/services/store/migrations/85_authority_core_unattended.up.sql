-- Work nobody is present for, as the authority core decides it
-- (authority.Config.SyntheticIdentities, authority.Config.AgentTools): the
-- synthetic identities this host's operator configured, and what each agent's
-- tools declare. Both are configuration the core reads live, at every issue
-- and every check, and both are the control plane's: request traffic has no
-- access.
--
-- A synthetic identity is an unattended test identity with no person behind
-- it, tied to one organization and minted only by the workloads of the
-- modules it names. Its id opens with "synthetic:", the one namespace no
-- person's id is admitted in (a person's is a uuid), so the two kinds of id
-- are disjoint for good. The organization is text and carries no foreign
-- key, as the core names it: an identity tied to an organization this host
-- no longer holds is minted nothing. Removing an identity deletes its row,
-- in the transaction that removes every role granted to it.
CREATE TABLE public.authority_core_synthetic_identities (
    id text NOT NULL,
    organization_id text NOT NULL,
    minters jsonb NOT NULL,
    CONSTRAINT authority_core_synthetic_identities_pkey PRIMARY KEY (id),
    CONSTRAINT authority_core_synthetic_identities_id_check CHECK (((left(id, 10) = 'synthetic:'::text) AND (length(id) > 10))),
    CONSTRAINT authority_core_synthetic_identities_organization_check CHECK ((organization_id <> ''::text)),
    CONSTRAINT authority_core_synthetic_identities_minters_check CHECK (((jsonb_typeof(minters) = 'array'::text) AND (jsonb_array_length(minters) > 0)))
);

-- What the tools of one agent declare: the agent is an organization's
-- installation of the solution target, and tools is its whole declaration
-- (each tool's name, the audience it is held at, and the kinds and actions it
-- names there). A row whose tools are an empty array is a declaration of
-- nothing: the agent is issued nothing. No row is no declaration.
CREATE TABLE public.authority_core_agent_tools (
    organization_id text NOT NULL,
    target text NOT NULL,
    tools jsonb NOT NULL,
    CONSTRAINT authority_core_agent_tools_pkey PRIMARY KEY (organization_id, target),
    CONSTRAINT authority_core_agent_tools_named_check CHECK (((organization_id <> ''::text) AND (target <> ''::text))),
    CONSTRAINT authority_core_agent_tools_tools_check CHECK ((jsonb_typeof(tools) = 'array'::text))
);

GRANT SELECT,INSERT,UPDATE,DELETE ON TABLE public.authority_core_synthetic_identities TO app_control_plane;
GRANT SELECT,INSERT,UPDATE,DELETE ON TABLE public.authority_core_agent_tools TO app_control_plane;

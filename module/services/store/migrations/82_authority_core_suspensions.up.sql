-- A suspension is one use of a kill switch and, once lifted, its history: who
-- stopped what (a person, an organization, an agent or an installation),
-- where, when and why, and who lifted it. The record is the authority
-- core's (authority.SuspensionTx): every issuance and every check reads the
-- standing ones in the snapshot it decides in. A row is written when the
-- suspension is placed and once more when it is lifted, and never deleted:
-- suspending the same subject again is another row.
--
-- organization_id is text and empty for a suspension the host's operator
-- places for every organization, so it carries no foreign key; an
-- organization's own rows end with nothing but its lift. placed_seq is the
-- order suspensions were placed in, which two placed in one instant keep.
CREATE TABLE public.authority_core_suspensions (
    id text NOT NULL,
    placed_seq bigint GENERATED ALWAYS AS IDENTITY,
    kind text NOT NULL,
    subject text NOT NULL,
    organization_id text DEFAULT ''::text NOT NULL,
    generation bigint DEFAULT 0 NOT NULL,
    reason text DEFAULT ''::text NOT NULL,
    suspended_by text DEFAULT ''::text NOT NULL,
    by_host boolean DEFAULT false NOT NULL,
    suspended_at timestamp with time zone NOT NULL,
    resumed_by text DEFAULT ''::text NOT NULL,
    resumed_by_host boolean DEFAULT false NOT NULL,
    resumed_at timestamp with time zone,
    resume_reason text DEFAULT ''::text NOT NULL,
    CONSTRAINT authority_core_suspensions_pkey PRIMARY KEY (id),
    CONSTRAINT authority_core_suspensions_kind_check CHECK ((kind = ANY (ARRAY['person'::text, 'organization'::text, 'agent'::text, 'installation'::text]))),
    CONSTRAINT authority_core_suspensions_generation_check CHECK ((generation >= 0))
);
-- What every issuance and every check reads: the standing suspensions of one
-- organization and those placed for every organization.
CREATE INDEX authority_core_suspensions_standing_idx ON public.authority_core_suspensions (organization_id, placed_seq) WHERE resumed_at IS NULL;
CREATE INDEX authority_core_suspensions_placed_idx ON public.authority_core_suspensions (placed_seq);
-- No DELETE: a suspension is lifted, never removed.
GRANT SELECT,INSERT,UPDATE ON TABLE public.authority_core_suspensions TO app_control_plane;

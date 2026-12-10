-- The Work Context signing keys, as a ring (the production host profile's key
-- rule: authority.Keyring in the authority core).
--
-- Until this migration accounts signed every Work Context with the one key
-- its key service delivers at start, and published that key alone. A ring is
-- that key through a rotation: at most one key published as next, which
-- signs nothing yet; exactly one current, which signs; the previous ones,
-- still published while what they signed may live; and every key the ring
-- stopped publishing, kept as retired so that its id is never published
-- again.
--
-- A row, not process memory: accounts runs several replicas behind one Keys
-- read, and a rotation taken through one of them is every replica's. Each
-- reads the published keys here at every verification, so a withdrawn key
-- verifies nothing from the next check on any of them, and `since` is the
-- database's clock, never a replica's.
--
-- private_key_sealed is the key's Ed25519 seed sealed by the key service
-- (the envelope accounts seals every stored credential in), for a key the
-- rotation procedure created. It is NULL for the key the key service itself
-- delivers at start (the host's signing key, the ring's first), which is
-- never copied here, and for a retired key: retiring one destroys its
-- private half.
CREATE TABLE public.work_context_signing_keys (
    key_id text NOT NULL,
    state text NOT NULL,
    algorithm text NOT NULL,
    public_key bytea NOT NULL,
    private_key_sealed text,
    -- When the key entered its state.
    since timestamp with time zone NOT NULL,
    created_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
    CONSTRAINT work_context_signing_keys_pkey PRIMARY KEY (key_id),
    CONSTRAINT work_context_signing_keys_key_id_check CHECK ((key_id <> ''::text)),
    CONSTRAINT work_context_signing_keys_state_check CHECK ((state = ANY (ARRAY['next'::text, 'current'::text, 'previous'::text, 'retired'::text]))),
    CONSTRAINT work_context_signing_keys_public_key_check CHECK ((octet_length(public_key) > 0)),
    CONSTRAINT work_context_signing_keys_retired_check CHECK (((state <> 'retired'::text) OR (private_key_sealed IS NULL)))
);

-- One key signs, and at most one is published to sign next.
CREATE UNIQUE INDEX work_context_signing_keys_one_current ON public.work_context_signing_keys USING btree (state) WHERE (state = 'current'::text);
CREATE UNIQUE INDEX work_context_signing_keys_one_next ON public.work_context_signing_keys USING btree (state) WHERE (state = 'next'::text);

-- Control-plane only, like every other platform relation: no tenant column,
-- no row-level security, and request traffic has no access. No DELETE: a key
-- id names one key for ever, so a row is retired and never removed.
GRANT SELECT,INSERT,UPDATE ON TABLE public.work_context_signing_keys TO app_control_plane;

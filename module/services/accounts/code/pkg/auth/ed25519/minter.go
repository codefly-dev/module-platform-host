// Package ed25519minter implements auth.JWTMinter backed by an Ed25519
// keypair and a pluggable SessionStore.
//
// Security properties enforced here:
//
//   - alg is locked to EdDSA. Tokens presenting any other alg (including
//     "none") are rejected at parse time.
//   - Issuer, audience, exp, nbf are validated on every verify.
//   - Access tokens carry a jti (random 128 bits) for replay correlation.
//   - Refresh tokens are opaque 256-bit tokens, SHA-256 hashed at rest,
//     compared constant-time via crypto/subtle.
//   - Refresh consumption and successor insertion are one atomic store
//     operation. Reuse commits revocation of every active session for the
//     affected user before auth.ErrRefreshReuse is returned.
//   - Clock skew tolerance is configurable, default 60s.
//
// This package does NOT own key management. Callers pass a keypair that
// typically came from Vault. Rotation swaps in a Minter built from the new
// key; to verify tokens still signed by the outgoing key during the overlap
// window, pass that key's public half in Config.AdditionalVerificationKeys —
// VerifyAccess then selects the key by the token's kid. Downstream services that
// verify without a Minter can instead hold multiple Verifier instances (separate
// type).
//
// The kid is derived from the signing public key, so each service that signs
// with its own key gets a distinct, deterministic kid: the JWT is the service's
// workload identity.
package ed25519minter

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"

	"accounts/pkg/auth"
	"accounts/pkg/business"
)

// Config controls Minter behaviour. Zero values are safe defaults.
type Config struct {
	// Issuer is set as `iss` on every access token. A deployment that publishes
	// RFC 8414 metadata sets it to the same https URL the metadata names, which
	// is what lets a client that discovered the metadata verify the token.
	Issuer string
	// AdditionalAcceptedIssuers are `iss` values VerifyAccess accepts besides
	// Issuer. It exists for exactly one migration: a deployment moving from the
	// pre-metadata literal issuer to its https URL keeps accepting the literal
	// while tokens minted under it are still in flight, so the change does not
	// sign out every live session at deploy.
	AdditionalAcceptedIssuers []string
	// Audience is set as `aud` on every access token.
	Audience string
	// AccessTokenTTL is the lifetime of an access token. Default 3 min — kept
	// short so a revoked token's un-checked window (the sidecar's local
	// revocation-cache TTL) is bounded even if the revocation list is briefly
	// unavailable. Refresh rotation still bounds the session independently.
	AccessTokenTTL time.Duration
	// ImpersonationTokenTTL caps the lifetime of access tokens minted
	// for impersonation sessions (acting claim non-empty). Default 5 min.
	// Falls back to AccessTokenTTL when zero. Belt-and-suspenders against
	// admin "view-as" sessions left open in a forgotten tab.
	ImpersonationTokenTTL time.Duration
	// SessionPolicy controls absolute, idle, and active-device limits.
	SessionPolicy auth.SessionPolicy
	// ClockSkew is the tolerance allowed when validating exp/nbf. Default 60s.
	ClockSkew time.Duration
	// AdditionalVerificationKeys are public keys VerifyAccess will accept in
	// addition to the signing key, selected by the token's kid. During a
	// zero-downtime signing-key rotation the operator supplies the outgoing key
	// here so access tokens already in flight keep verifying until they expire.
	// The verification set is fixed at construction — there is no mutate-after-
	// serve setter to race with VerifyAccess.
	AdditionalVerificationKeys []ed25519.PublicKey
	// RevocationFailOpen selects what VerifyAccess does when the revocation list
	// cannot be consulted (backing store unreachable). The zero value is
	// fail-CLOSED: a possibly-revoked token is denied (ErrRevocationUnavailable).
	// Set true to admit it instead — the operator accepting a revoked token's
	// remaining-TTL exposure to keep serving through a store outage. Every
	// request's bearer is verified here, so this governs all of them. Mirrors
	// the sidecar's SIDECAR_REVOCATION_FAIL_OPEN knob.
	RevocationFailOpen bool
}

func (c *Config) withDefaults() error {
	if c.Issuer == "" {
		c.Issuer = "saas-starter"
	}
	if c.Audience == "" {
		c.Audience = "saas-starter"
	}
	if c.AccessTokenTTL == 0 {
		c.AccessTokenTTL = 3 * time.Minute
	}
	if c.ImpersonationTokenTTL == 0 {
		c.ImpersonationTokenTTL = 5 * time.Minute
	}
	if c.ClockSkew == 0 {
		c.ClockSkew = 60 * time.Second
	}
	c.SessionPolicy = c.SessionPolicy.WithDefaults()
	return c.SessionPolicy.Validate()
}

// accessClaims is the exact claim shape of our access token. Field names use
// short JSON keys to keep tokens compact; they are NOT part of any external
// API surface.
type accessClaims struct {
	jwt.RegisteredClaims
	OrgID                string              `json:"org,omitempty"`
	OrgRole              string              `json:"or,omitempty"`
	PlatformRole         string              `json:"pr,omitempty"`
	ScopedRoles          map[string][]string `json:"sr,omitempty"`
	ScopedRolesTruncated bool                `json:"srt,omitempty"`
	SessionID            string              `json:"sid"`
	// FamilyID is the refresh family this access token was minted under, and it
	// is STABLE across rotation where `sid` is not: every refresh mints a new
	// session id and keeps the family. A sign-out revokes the family, so without
	// this claim the revocation had nothing to match an access token minted
	// before the last refresh — one stolen then stayed usable until it expired,
	// through a completed logout.
	FamilyID string `json:"fid,omitempty"`
	// AuthorizedParty is the registered client the token was issued to (OIDC
	// `azp`). Absent on the host's own web session, so a consumer reads "no azp"
	// as a first-party web session rather than as a missing value.
	AuthorizedParty string `json:"azp,omitempty"`
	// Email and Name are presentational identity for the client to render the
	// signed-in person. They are never consulted for authorization; the sidecar
	// authorizes on sub/org/roles alone.
	Email          string `json:"email,omitempty"`
	Name           string `json:"name,omitempty"`
	ActingAsUserID string `json:"acting,omitempty"`
	// Act carries the RFC 8693 on-behalf-of delegation chain. sub stays the end
	// user; act names the service (or admin) acting for them, nesting outward.
	// Bounded by auth.MaxActorChainDepth at both mint and verify.
	Act                   *auth.Actor      `json:"act,omitempty"`
	AuthenticationMethods []string         `json:"amr,omitempty"`
	AuthenticationTime    *jwt.NumericDate `json:"auth_time,omitempty"`
	AssuranceLevel        string           `json:"acr,omitempty"`
	MFAVerifiedAt         *jwt.NumericDate `json:"mfa_at,omitempty"`
	// MFASatisfied marks tokens minted after a successful MFA challenge
	// (or by users who haven't enrolled MFA — the gate is "no enrolled
	// device" OR "satisfied this session", not "always satisfied"). When
	// false, requireMFA(ctx) blocks sensitive operations.
	MFASatisfied bool `json:"mfa,omitempty"`
}

// Minter is the concrete JWTMinter. Construct via New.
type Minter struct {
	cfg        Config
	privateKey ed25519.PrivateKey
	publicKey  ed25519.PublicKey
	keyID      string
	// verifyKeys maps kid → public key for VerifyAccess. It holds the signing
	// key's own kid plus any Config.AdditionalVerificationKeys, so tokens minted
	// under a rotated-out signing key still verify during the overlap window. It
	// is built once in New and never mutated, so VerifyAccess reads it lock-free.
	verifyKeys map[string]ed25519.PublicKey
	store      auth.SessionStore
	revoker    auth.TokenRevoker
	now        func() time.Time // injectable clock for tests
	configErr  error
}

// New constructs a Minter. The priv key is used for signing and the pub key
// for verifying locally-minted tokens (Mint → VerifyAccess roundtrip). The
// sidecar runs its own verifier with a different lifecycle.
//
// revoker may be nil — falls back to NoopTokenRevoker (TTL-only revocation,
// matching the pre-Redis behaviour). Wire it in production for real
// access-token revocation on logout.
func New(cfg Config, priv ed25519.PrivateKey, store auth.SessionStore) *Minter {
	configErr := cfg.withDefaults()
	pub := priv.Public().(ed25519.PublicKey)
	keyID := publicKeyID(pub)
	verifyKeys := map[string]ed25519.PublicKey{keyID: pub}
	for _, extra := range cfg.AdditionalVerificationKeys {
		if len(extra) == 0 {
			continue
		}
		verifyKeys[publicKeyID(extra)] = extra
	}
	return &Minter{
		cfg:        cfg,
		privateKey: priv,
		publicKey:  pub,
		keyID:      keyID,
		verifyKeys: verifyKeys,
		store:      store,
		revoker:    auth.NoopTokenRevoker{},
		now:        time.Now,
		configErr:  configErr,
	}
}

// publicKeyID derives the deterministic kid for an Ed25519 public key. Two
// minters holding the same key agree on its kid without coordination, which is
// what lets a rotated-out key be accepted for verification by its kid.
func publicKeyID(pub ed25519.PublicKey) string {
	h := sha256.Sum256(pub)
	return base64.RawURLEncoding.EncodeToString(h[:8])
}

// SetRevoker wires an access-token revocation list. Required for real
// logout (otherwise old access tokens stay valid until natural expiry).
// Pass auth.NoopTokenRevoker (the default) to opt out.
func (m *Minter) SetRevoker(r auth.TokenRevoker) {
	if r != nil {
		m.revoker = r
	}
}

// AccessRevocationEnabled implements auth.JWTMinter. The no-op revoker is the
// default, and it accepts every Revoke while reporting nothing as revoked, so
// "the revoke returned nil" is not evidence a token died. Callers that report a
// kill to an operator or an audit record ask this first.
func (m *Minter) AccessRevocationEnabled() bool {
	_, noop := m.revoker.(auth.NoopTokenRevoker)
	return m.revoker != nil && !noop
}

// KeyID returns the deterministic kid header. Sidecar caches verifiers by this
// value to support key rotation.
func (m *Minter) KeyID() string { return m.keyID }

// PublicKey exposes the Ed25519 public key for out-of-band distribution
// (e.g. writing a JWKS file for the sidecar).
func (m *Minter) PublicKey() ed25519.PublicKey { return m.publicKey }

// JWKS returns a JSON Web Key Set containing every public key this minter
// accepts — the current signing key plus any rotated-out keys from
// Config.AdditionalVerificationKeys. Publishing the prior keys (selected by
// kid) is what lets a callee verify an in-flight access token or Work Context
// signed by the outgoing key during a rotation overlap; omitting them would
// reject those still-valid, unexpired tokens at the edge. The current signing
// key is listed first; the rest follow in a stable kid order.
func (m *Minter) JWKS() (string, error) {
	jwk := func(kid string, pub ed25519.PublicKey) map[string]any {
		return map[string]any{
			"kty": "OKP",
			"crv": "Ed25519",
			"alg": "EdDSA",
			"use": "sig",
			"kid": kid,
			"x":   base64.RawURLEncoding.EncodeToString(pub),
		}
	}
	entries := []map[string]any{jwk(m.keyID, m.publicKey)}
	rotated := make([]string, 0, len(m.verifyKeys))
	for kid := range m.verifyKeys {
		if kid != m.keyID {
			rotated = append(rotated, kid)
		}
	}
	slices.Sort(rotated)
	for _, kid := range rotated {
		entries = append(entries, jwk(kid, m.verifyKeys[kid]))
	}
	buf, err := json.Marshal(map[string]any{"keys": entries})
	if err != nil {
		return "", err
	}
	return string(buf), nil
}

// Mint implements auth.JWTMinter.Mint. It issues a fresh access token and
// refresh token, persisting the session row with a new family_id. An identity
// naming an impersonated user gets the access half only — see prepareMint.
//
// For refresh rotation (issuing a new refresh within an existing family),
// callers go through VerifyRefresh first, which mints a rotated token.
func (m *Minter) Mint(ctx context.Context, identity *auth.Identity) (*auth.TokenPair, error) {
	if m.configErr != nil {
		return nil, fmt.Errorf("ed25519minter: invalid session policy: %w", m.configErr)
	}
	return m.mint(ctx, identity, uuid.UUID{} /* new family */)
}

// mint is the shared implementation for both initial Mint and rotation.
// familyID == zero means "start a new family".
func (m *Minter) mint(ctx context.Context, identity *auth.Identity, familyID uuid.UUID) (*auth.TokenPair, error) {
	pair, rec, err := m.prepareMint(identity, familyID)
	if err != nil {
		return nil, err
	}
	if err := m.store.Insert(ctx, rec); err != nil {
		return nil, fmt.Errorf("ed25519minter: insert session: %w", err)
	}
	return pair, nil
}

// prepareMint performs the cryptographic half of token issuance without
// writing session state. Initial login persists the returned record through
// Insert; refresh passes it to SessionStore.RotateRefresh so consumption and
// successor insertion share one database transaction.
func (m *Minter) prepareMint(identity *auth.Identity, familyID uuid.UUID) (*auth.TokenPair, *auth.SessionRecord, error) {
	if identity == nil || identity.UserID == uuid.Nil {
		return nil, nil, fmt.Errorf("ed25519minter: identity missing user id")
	}
	if identity.AssuranceLevel == "" {
		identity.AssuranceLevel = auth.AssuranceLevelAAL1
	}

	now := m.now()
	sessionID := identity.SessionID
	if sessionID == uuid.Nil {
		sessionID = business.NewID()
	}
	if familyID == uuid.Nil {
		familyID = business.NewID()
	}

	// Access token
	access, accessExpiresAt, err := m.signAccess(identity, sessionID, familyID, now)
	if err != nil {
		return nil, nil, fmt.Errorf("ed25519minter: sign access: %w", err)
	}

	// An impersonation window is access-only. Generating a refresh token for it
	// would persist a live rotatable credential nobody holds the plaintext of,
	// sized to a session policy that does not apply — and would defeat the point
	// of capping the impersonation token separately. Branching here rather than
	// at the ImpersonateUser call site makes it an invariant of minting: no
	// caller can produce a refreshable impersonation session.
	var (
		plain             string
		hash              []byte
		idleExpiresAt     time.Time
		absoluteExpiresAt time.Time
	)
	if identity.ActingAsUserID != uuid.Nil || identity.AccessOnly {
		// The row's lifetime is the token's acceptance window, extended past exp
		// by the verifier leeway for the same reason RevokeAccess extends a
		// revocation marker: the token is admitted until exp+ClockSkew, so a row
		// retired at exp would drop out of the open-window queries while its
		// token still authenticates — the window would be live and undiscoverable.
		absoluteExpiresAt = accessExpiresAt.Add(m.cfg.ClockSkew)
		idleExpiresAt = absoluteExpiresAt
	} else {
		plain, hash, err = newRefreshToken()
		if err != nil {
			return nil, nil, fmt.Errorf("ed25519minter: generate refresh: %w", err)
		}
		idleExpiresAt = now.Add(m.cfg.SessionPolicy.IdleTimeout)
		absoluteExpiresAt = now.Add(m.cfg.SessionPolicy.AbsoluteLifetime)
		if idleExpiresAt.After(absoluteExpiresAt) {
			idleExpiresAt = absoluteExpiresAt
		}
	}
	rec := &auth.SessionRecord{
		// The sid claim and persisted session primary key must identify the
		// same session for audit, revocation, and user-facing device lists.
		ID:                    sessionID,
		UserID:                identity.UserID,
		OrgID:                 identity.OrgID,
		OrgRole:               identity.OrgRole,
		PlatformRole:          identity.PlatformRole,
		Email:                 identity.Email,
		DisplayName:           identity.DisplayName,
		MFASatisfied:          identity.MFASatisfied,
		AuthenticationMethods: identity.AuthenticationMethods,
		AuthenticatedAt:       identity.AuthenticatedAt,
		AssuranceLevel:        identity.AssuranceLevel,
		MFAVerifiedAt:         identity.MFAVerifiedAt,
		DeviceInfo:            maps.Clone(identity.DeviceInfo),
		IPAddress:             identity.IPAddress,
		FamilyID:              familyID,
		ClientID:              identity.ClientID,
		Resource:              identity.Resource,
		ActingAsUserID:        identity.ActingAsUserID,
		AccessOnly:            identity.AccessOnly,
		RefreshHash:           hash,
		IssuedAt:              now,
		LastActiveAt:          now,
		IdleExpiresAt:         idleExpiresAt,
		ExpiresAt:             absoluteExpiresAt,
	}
	return &auth.TokenPair{
		AccessToken:          access,
		RefreshToken:         plain,
		AccessTokenExpiresAt: accessExpiresAt,
	}, rec, nil
}

// VerifyRefresh implements auth.JWTMinter.VerifyRefresh with OWASP rotation.
//
// Behaviour:
//   - Valid unexpired active refresh → rotate: revoke this row, mint a new
//     row in the same family, return fresh (access, refresh) pair.
//   - Submitted hash maps to a row consumed by rotation → reuse. Revoke every
//     active session for the user and return ErrRefreshReuse.
//   - Submitted hash maps to a row revoked by logout or an authorization
//     mutation → return ErrRefreshRevoked without triggering replay handling.
//   - Expired or authorization-rejected sessions are terminally revoked;
//     unknown tokens return the same ErrRefreshRevoked sentinel to avoid an
//     existence oracle.
func (m *Minter) VerifyRefresh(ctx context.Context, refreshToken string) (*auth.TokenPair, error) {
	return m.rotateRefresh(ctx, refreshToken, "", "")
}

// VerifyClientRefresh implements auth.JWTMinter.VerifyClientRefresh. Both
// checks happen inside the locked rotation, on the stored row, so neither can
// be raced by a concurrent rotation that changes which session the hash
// resolves to. Neither is a terminal rejection: the token is a legitimate one
// held by its own client, and revoking its family because a different client —
// or the same client naming a different resource — presented it would make one
// request able to sign a session out.
func (m *Minter) VerifyClientRefresh(
	ctx context.Context,
	refreshToken, clientID, requiredResource string,
) (*auth.TokenPair, error) {
	if clientID == "" {
		return nil, errors.New("ed25519minter: client refresh names no client")
	}
	return m.rotateRefresh(ctx, refreshToken, clientID, requiredResource)
}

func (m *Minter) rotateRefresh(
	ctx context.Context,
	refreshToken, requiredClientID, requiredResource string,
) (*auth.TokenPair, error) {
	if m.configErr != nil {
		return nil, fmt.Errorf("ed25519minter: invalid session policy: %w", m.configErr)
	}
	hash := hashRefresh(refreshToken)
	var pair *auth.TokenPair
	err := m.store.RotateRefresh(ctx, hash, func(
		rec *auth.SessionRecord,
		authorization auth.RefreshAuthorization,
	) (*auth.SessionRecord, error) {
		// Constant-time equality remains defence in depth for alternative stores
		// whose lookup implementation is not the indexed Postgres operation.
		if subtle.ConstantTimeCompare(rec.RefreshHash, hash) != 1 {
			return nil, auth.RejectRefresh(auth.RefreshRejectionHashMismatch)
		}
		if requiredClientID != "" && rec.ClientID != requiredClientID {
			return nil, auth.ErrRefreshRevoked
		}
		// RFC 8707 §2.2 lets a token request repeat `resource`, and it must be
		// one the authorization granted. Checked here, on the locked row and
		// before consumption, so naming the wrong one costs the client nothing
		// but the refusal — it still holds the token it was legitimately issued.
		if requiredResource != "" && rec.Resource != requiredResource {
			return nil, auth.ErrRefreshResourceMismatch
		}
		now := m.now()
		if !now.Before(rec.ExpiresAt) {
			return nil, auth.RejectRefresh(auth.RefreshRejectionAbsoluteLifetime)
		}
		if !now.Before(rec.IdleExpiresAt) {
			return nil, auth.RejectRefresh(auth.RefreshRejectionIdleTimeout)
		}

		identity, err := identityFromCurrentAuthorization(rec, authorization, now, business.NewID())
		if err != nil {
			return nil, err
		}
		identity.NotAfter = rec.ExpiresAt

		var next *auth.SessionRecord
		pair, next, err = m.prepareMint(identity, rec.FamilyID)
		if next != nil {
			// Rotation advances activity but never slides the device family's
			// creation time or absolute expiry.
			next.IssuedAt = rec.IssuedAt
			next.LastActiveAt = now
			next.ExpiresAt = rec.ExpiresAt
			next.IdleExpiresAt = now.Add(m.cfg.SessionPolicy.IdleTimeout)
			if next.IdleExpiresAt.After(rec.ExpiresAt) {
				next.IdleExpiresAt = rec.ExpiresAt
			}
		}
		return next, err
	})
	if err != nil {
		// A replayed refresh token revoked every session of the user. That
		// ends refreshing; the access tokens those sessions issued — the
		// thief's among them — are refused only from a marker, so one is
		// written per revoked session and family. Best-effort, like every
		// other access-marker write: the committed revocation is the
		// authority, and a store outage bounds exposure to the access TTL.
		var reuse *auth.RefreshReuseError
		if errors.As(err, &reuse) {
			seen := make(map[string]bool, len(reuse.RevokedSessionKeys))
			for _, key := range reuse.RevokedSessionKeys {
				if seen[key] {
					continue
				}
				seen[key] = true
				_ = m.RevokeSessionAccess(ctx, key)
			}
			return nil, auth.ErrRefreshReuse
		}
		if errors.Is(err, auth.ErrRefreshRevoked) || errors.Is(err, auth.ErrRefreshReuse) ||
			errors.Is(err, auth.ErrRefreshResourceMismatch) {
			return nil, err
		}
		return nil, fmt.Errorf("ed25519minter: rotate refresh: %w", err)
	}
	if pair == nil {
		return nil, errors.New("ed25519minter: refresh rotation returned no token pair")
	}
	return pair, nil
}

// SwitchOrganization issues a new access-token projection for an existing
// active device session. It deliberately does not consume or replace the
// refresh token: organization selection is serialized on the session row and
// cannot be mistaken for refresh-token replay when it races a background
// refresh in another browser task.
func (m *Minter) SwitchOrganization(
	ctx context.Context,
	userID uuid.UUID,
	sessionID uuid.UUID,
	organizationID uuid.UUID,
) (string, time.Time, error) {
	if m.configErr != nil {
		return "", time.Time{}, fmt.Errorf("ed25519minter: invalid session policy: %w", m.configErr)
	}
	if userID == uuid.Nil || sessionID == uuid.Nil || organizationID == uuid.Nil {
		return "", time.Time{}, auth.ErrSessionUnavailable
	}

	var accessToken string
	var accessExpiresAt time.Time
	err := m.store.ExchangeOrganization(ctx, userID, sessionID, organizationID, func(
		current *auth.SessionRecord,
		authorization auth.RefreshAuthorization,
	) error {
		now := m.now()
		identity, err := identityFromCurrentAuthorization(current, authorization, now, current.ID)
		if err != nil {
			return err
		}
		identity.NotAfter = current.ExpiresAt
		accessToken, accessExpiresAt, err = m.signAccess(identity, current.ID, current.FamilyID, now)
		return err
	})
	if err != nil {
		if errors.Is(err, auth.ErrSessionUnavailable) || errors.Is(err, auth.ErrOrganizationAccessDenied) {
			return "", time.Time{}, err
		}
		return "", time.Time{}, fmt.Errorf("ed25519minter: switch organization: %w", err)
	}
	if accessToken == "" {
		return "", time.Time{}, errors.New("ed25519minter: organization exchange returned no access token")
	}
	return accessToken, accessExpiresAt, nil
}

func identityFromCurrentAuthorization(
	rec *auth.SessionRecord,
	authorization auth.RefreshAuthorization,
	now time.Time,
	sessionID uuid.UUID,
) (*auth.Identity, error) {
	assurance := auth.Assurance{
		AuthenticationMethods: rec.AuthenticationMethods,
		AuthenticatedAt:       rec.AuthenticatedAt,
		Level:                 rec.AssuranceLevel,
		MFAVerifiedAt:         rec.MFAVerifiedAt,
	}
	if authorization.MFAEnrolled &&
		(!rec.MFASatisfied || !assurance.HasMFAEvidence() || rec.MFAVerifiedAt.After(now.Add(time.Minute))) {
		return nil, auth.RejectRefresh(auth.RefreshRejectionMFAReauthentication)
	}

	authenticationMethods := slices.Clone(rec.AuthenticationMethods)
	assuranceLevel := rec.AssuranceLevel
	mfaVerifiedAt := rec.MFAVerifiedAt
	mfaSatisfied := rec.MFASatisfied
	developmentFixtureAssurance :=
		slices.Contains(rec.AuthenticationMethods, auth.AuthenticationMethodFixture) &&
			rec.MFASatisfied &&
			assurance.HasMFAEvidence() &&
			!rec.MFAVerifiedAt.After(now.Add(time.Minute))
	if !authorization.MFAEnrolled && !developmentFixtureAssurance {
		authenticationMethods = slices.DeleteFunc(authenticationMethods, isMFAMethod)
		assuranceLevel = auth.AssuranceLevelAAL1
		mfaVerifiedAt = time.Time{}
		mfaSatisfied = true
	}

	return &auth.Identity{
		UserID:                rec.UserID,
		OrgID:                 authorization.OrgID,
		OrgRole:               authorization.OrgRole,
		PlatformRole:          authorization.PlatformRole,
		ScopedRoles:           authorization.ScopedRoles,
		ScopedRolesTruncated:  authorization.ScopedRolesTruncated,
		SessionID:             sessionID,
		ClientID:              rec.ClientID,
		Resource:              rec.Resource,
		Email:                 rec.Email,
		DisplayName:           rec.DisplayName,
		MFASatisfied:          mfaSatisfied,
		AuthenticationMethods: authenticationMethods,
		AuthenticatedAt:       rec.AuthenticatedAt,
		AssuranceLevel:        assuranceLevel,
		MFAVerifiedAt:         mfaVerifiedAt,
		DeviceInfo:            maps.Clone(rec.DeviceInfo),
		IPAddress:             rec.IPAddress,
	}, nil
}

func isMFAMethod(method string) bool {
	return method == auth.AuthenticationMethodOTP ||
		method == auth.AuthenticationMethodRecovery ||
		method == auth.AuthenticationMethodWebAuthn
}

// familyAccessClaim renders the family id for the access token, and renders
// NOTHING for the zero value. An access-only window (impersonation) has no
// refresh family, and stamping the zero UUID would put one shared id on every
// such token — a single marker would then revoke all of them at once, across
// tenants.
func familyAccessClaim(familyID uuid.UUID) string {
	if familyID == uuid.Nil {
		return ""
	}
	return familyID.String()
}

// RefreshSession implements auth.JWTMinter.RefreshSession: the row the token's
// hash is stored on, read and nothing else.
func (m *Minter) RefreshSession(ctx context.Context, refreshToken string) (auth.RefreshSession, error) {
	rec, err := m.store.FindByRefreshHash(ctx, hashRefresh(refreshToken))
	if err != nil {
		if errors.Is(err, auth.ErrRefreshRevoked) {
			return auth.RefreshSession{}, err
		}
		return auth.RefreshSession{}, fmt.Errorf("ed25519minter: refresh session lookup: %w", err)
	}
	return auth.RefreshSession{ID: rec.ID, UserID: rec.UserID, OrgID: rec.OrgID}, nil
}

// Revoke implements auth.JWTMinter.Revoke by revoking the family backing the
// given refresh token. Safe to call with an already-revoked token.
func (m *Minter) Revoke(ctx context.Context, refreshToken string) error {
	hash := hashRefresh(refreshToken)
	rec, err := m.store.FindByRefreshHash(ctx, hash)
	if err != nil {
		if errors.Is(err, auth.ErrRefreshRevoked) {
			return nil // idempotent: already gone
		}
		return fmt.Errorf("ed25519minter: revoke lookup: %w", err)
	}
	// The durable half: nothing in this family can be refreshed again.
	if err := m.store.RevokeFamily(ctx, rec.FamilyID, "logout"); err != nil {
		return err
	}
	// The access half, for the WHOLE family rather than one session of it.
	//
	// RevokeSessionAccess on the presented `sid` covers only the rotation the
	// caller is holding. Every refresh mints a new session id, so a token minted
	// before the last refresh carried a different one and matched no marker — a
	// token stolen before a refresh survived the sign-out that followed it, until
	// its natural expiry. The family id is on every access token in the chain
	// (accessClaims.FamilyID), so one marker reaches all of them.
	//
	// Best-effort, exactly like the other access-marker writes: the durable
	// revocation above is the authority, and a store outage bounds exposure to
	// the access TTL. The caller is told, because Logout collects that.
	return m.RevokeSessionAccess(ctx, rec.FamilyID.String())
}

// VerifyAccess parses and validates an access token minted by this Minter.
// Used by tests and the backend's own refresh endpoint. The sidecar has its
// own verifier that doesn't depend on Minter.
//
// alg is locked to EdDSA. iss/aud/exp/nbf are validated. Clock skew tolerated.
func (m *Minter) VerifyAccess(tokenString string) (*auth.Identity, error) {
	// The issuer is checked below rather than by the parser: jwt.WithIssuer takes
	// one value, and a deployment mid-migration must accept two — what it mints
	// now and what it minted before. Dropping the parser option without
	// replacing the check would accept ANY issuer, so the explicit comparison
	// is the whole of it and runs before any claim is read.
	parser := jwt.NewParser(
		jwt.WithValidMethods([]string{"EdDSA"}),
		jwt.WithAudience(m.cfg.Audience),
		jwt.WithExpirationRequired(),
		jwt.WithLeeway(m.cfg.ClockSkew),
	)
	claims := &accessClaims{}
	token, err := parser.ParseWithClaims(tokenString, claims, func(t *jwt.Token) (any, error) {
		if t.Method.Alg() != "EdDSA" {
			return nil, auth.ErrTokenAlgForbidden
		}
		// Select the verification key by the token's kid so a rotated-out key
		// registered via AddVerificationKey still verifies its in-flight tokens.
		// A token whose kid we don't recognise falls back to the current signing
		// key, preserving the pre-rotation single-key behaviour.
		if kid, ok := t.Header["kid"].(string); ok {
			if key, known := m.verifyKeys[kid]; known {
				return key, nil
			}
		}
		return m.publicKey, nil
	})
	if err != nil {
		switch {
		case errors.Is(err, jwt.ErrTokenExpired):
			return nil, auth.ErrTokenExpired
		case errors.Is(err, jwt.ErrTokenInvalidIssuer):
			return nil, auth.ErrTokenWrongIssuer
		case errors.Is(err, jwt.ErrTokenInvalidAudience):
			return nil, auth.ErrTokenWrongAudience
		case errors.Is(err, jwt.ErrTokenSignatureInvalid):
			return nil, auth.ErrTokenSignature
		case errors.Is(err, auth.ErrTokenAlgForbidden):
			return nil, auth.ErrTokenAlgForbidden
		default:
			return nil, fmt.Errorf("%w: %v", auth.ErrTokenMalformed, err)
		}
	}
	if !token.Valid {
		return nil, auth.ErrTokenMalformed
	}
	if !m.acceptsIssuer(claims.Issuer) {
		return nil, auth.ErrTokenWrongIssuer
	}

	userID, err := uuid.Parse(claims.Subject)
	if err != nil {
		return nil, fmt.Errorf("%w: sub: %v", auth.ErrTokenMalformed, err)
	}
	sessionID, err := uuid.Parse(claims.SessionID)
	if err != nil {
		return nil, fmt.Errorf("%w: sid: %v", auth.ErrTokenMalformed, err)
	}
	var orgID uuid.UUID
	if claims.OrgID != "" {
		orgID, err = uuid.Parse(claims.OrgID)
		if err != nil {
			return nil, fmt.Errorf("%w: org: %v", auth.ErrTokenMalformed, err)
		}
	}
	var actingAs uuid.UUID
	if claims.ActingAsUserID != "" {
		actingAs, err = uuid.Parse(claims.ActingAsUserID)
		if err != nil {
			return nil, fmt.Errorf("%w: acting: %v", auth.ErrTokenMalformed, err)
		}
	}
	// A signer we trust never mints an over-deep or blank-subject chain, but a
	// rotated-out or foreign key could; reject rather than surface it as a
	// verified actor.
	if err := auth.ValidateActorChain(claims.Act); err != nil {
		return nil, fmt.Errorf("%w: act: %v", auth.ErrTokenMalformed, err)
	}

	// Access-token revocation (logout / explicit kill). Checked AFTER
	// signature + claim validation so an unsigned/expired token still
	// fails fast without a backing-store call. NoopTokenRevoker returns
	// (false, nil) so the dev path is unchanged. A store error fails closed by
	// default (deny a possibly-revoked token); Config.RevocationFailOpen flips
	// that to admit-and-continue, matching the sidecar's configurable stance.
	if claims.ID != "" {
		revoked, err := m.revoker.IsRevoked(context.Background(), claims.ID)
		switch {
		case err != nil && !m.cfg.RevocationFailOpen:
			return nil, fmt.Errorf("%w: %v", auth.ErrRevocationUnavailable, err)
		case err != nil:
			// fail-open: admit the token despite an unreadable revocation list.
		case revoked:
			return nil, auth.ErrTokenRevoked
		}
	}

	// Session- and family-scoped revocation. A single marker invalidates every
	// access token it covers at once: the path where the killer never held the
	// victim's token (admin session-kill), and the path where the token predates
	// the last refresh (sign-out).
	//
	// Both keys are checked, because they answer different questions and the
	// session one alone left a hole: `sid` changes on every refresh, so a
	// sign-out that revoked the CURRENT session left an access token minted
	// before it unmatched. The family does not change, so one marker covers the
	// whole chain. They share the session-marker namespace — both are ids this
	// host mints, and neither can collide with the other — so this needs no
	// second store and no second TTL.
	for _, key := range []string{claims.SessionID, claims.FamilyID} {
		if key == "" {
			continue
		}
		revoked, err := m.revoker.IsSessionRevoked(context.Background(), key)
		switch {
		case err != nil && !m.cfg.RevocationFailOpen:
			return nil, fmt.Errorf("%w: %v", auth.ErrRevocationUnavailable, err)
		case err != nil:
			// fail-open: admit the token despite an unreadable revocation list.
		case revoked:
			return nil, auth.ErrTokenRevoked
		}
	}

	// Refused rather than projected: a token whose audience set names no single
	// valid resource has no scope this host can state, and every caller
	// downstream reads Identity.Resource as that scope.
	resource, err := resourceAudienceOf(claims.Audience, m.cfg.Audience)
	if err != nil {
		return nil, err
	}

	return &auth.Identity{
		UserID:                userID,
		OrgID:                 orgID,
		OrgRole:               claims.OrgRole,
		PlatformRole:          claims.PlatformRole,
		ScopedRoles:           claims.ScopedRoles,
		ScopedRolesTruncated:  claims.ScopedRolesTruncated,
		SessionID:             sessionID,
		ClientID:              claims.AuthorizedParty,
		Resource:              resource,
		Email:                 claims.Email,
		DisplayName:           claims.Name,
		ActingAsUserID:        actingAs,
		Actor:                 claims.Act,
		MFASatisfied:          claims.MFASatisfied,
		AuthenticationMethods: claims.AuthenticationMethods,
		AuthenticatedAt:       numericDateTime(claims.AuthenticationTime),
		AssuranceLevel:        claims.AssuranceLevel,
		MFAVerifiedAt:         numericDateTime(claims.MFAVerifiedAt),
	}, nil
}

// acceptsIssuer reports whether an `iss` is one this minter trusts: the one it
// signs with, or one explicitly declared for a migration window. An empty
// candidate is never accepted, so a token carrying no issuer at all is refused
// rather than matching an unset slot.
func (m *Minter) acceptsIssuer(candidate string) bool {
	if candidate == "" {
		return false
	}
	if candidate == m.cfg.Issuer {
		return true
	}
	return slices.Contains(m.cfg.AdditionalAcceptedIssuers, candidate)
}

// RevokeAccess parses the given access token (signature + claim
// validation included) and adds its jti to the revocation list with
// TTL = remaining lifetime. Returns nil for tokens that are already
// expired or otherwise unparseable — logout is best-effort, never
// fails the request because the access half couldn't be revoked.
func (m *Minter) RevokeAccess(ctx context.Context, accessToken string) error {
	identity, err := m.VerifyAccess(accessToken)
	if err != nil {
		// Swallowing is load-bearing, not just best-effort: VerifyAccess now
		// consults the revocation store, so during a store outage it returns
		// ErrRevocationUnavailable here. Propagating that would make logout fail
		// exactly when the store is down — the same outage that already prevents
		// writing the marker below — so a revoke could never make progress. The
		// refresh family is revoked separately in the DB regardless.
		return nil //nolint:nilerr // best-effort revocation
	}
	_ = identity // identity is built but not needed here

	// Re-parse just to grab jti + exp without re-verifying signature.
	// VerifyAccess above already validated; this parse is unverified
	// but safe — claim values are advisory at this point.
	parser := jwt.NewParser(jwt.WithoutClaimsValidation())
	claims := &accessClaims{}
	if _, _, perr := parser.ParseUnverified(accessToken, claims); perr != nil {
		return nil //nolint:nilerr // already validated; fall through silently
	}
	if claims.ID == "" || claims.ExpiresAt == nil {
		return nil
	}
	// Extend the marker past exp by the verifier clock-skew leeway: a token is
	// accepted until exp+ClockSkew (here and at the sidecar), so a marker that
	// expired at exp would leave a revoked token usable for the leeway window.
	ttl := time.Until(claims.ExpiresAt.Time) + m.cfg.ClockSkew
	if ttl <= 0 {
		return nil
	}
	return m.revoker.Revoke(ctx, claims.ID, ttl)
}

// RevokeSessionAccess writes a session-scoped revocation marker for sessionID
// with TTL = AccessTokenTTL. Any access token carrying that `sid` claim is
// denied on the next VerifyAccess / sidecar check. Best-effort like
// RevokeAccess: the durable authority is the DB refresh-family revocation, so a
// store outage bounds exposure to the natural AccessTokenTTL rather than
// failing the kill.
func (m *Minter) RevokeSessionAccess(ctx context.Context, sessionID string) error {
	if sessionID == "" {
		return nil
	}
	// AccessTokenTTL + ClockSkew: the last token issued for this session is
	// accepted until issue+AccessTokenTTL+leeway, so the marker must outlive
	// that window (see RevokeAccess).
	return m.revoker.RevokeSession(ctx, sessionID, m.cfg.AccessTokenTTL+m.cfg.ClockSkew)
}

// accessTTL is the lifetime of an access token minted for identity.
//
// Impersonation sessions are capped at min(ImpersonationTokenTTL,
// AccessTokenTTL) so an admin walking away from a "viewing as customer"
// session can't leave a long-lived token behind even if normal-session TTL is
// raised. The impersonation banner makes the state visible; this is
// belt-and-suspenders.
func (m *Minter) accessTTL(identity *auth.Identity) time.Duration {
	ttl := m.cfg.AccessTokenTTL
	if identity.ActingAsUserID != uuid.Nil || identity.AccessOnly {
		if impTTL := m.cfg.ImpersonationTokenTTL; impTTL > 0 && impTTL < ttl {
			ttl = impTTL
		}
	}
	return ttl
}

func (m *Minter) signAccess(
	identity *auth.Identity,
	sessionID uuid.UUID,
	familyID uuid.UUID,
	now time.Time,
) (string, time.Time, error) {
	jti, err := randHex(16)
	if err != nil {
		return "", time.Time{}, err
	}
	expiresAt := now.Add(m.accessTTL(identity))
	// No bearer outlives its session: a token is never signed past the moment
	// the session it belongs to ends on its own.
	if !identity.NotAfter.IsZero() && expiresAt.After(identity.NotAfter) {
		expiresAt = identity.NotAfter
	}
	// The host's own audience is always present, and a resource-bound token
	// carries the RFC 8707 indicator beside it. Both, not one: the token is
	// genuinely for two audiences — the named resource, and the host's own API
	// that the resource resolves the caller's authority against — and dropping
	// the host audience would make a verifier that validates it (the gateway's
	// parser, this minter's own VerifyAccess) refuse a token it minted.
	//
	// What makes the indicator load-bearing is the gateway's check: a request
	// to a solution's surface whose token carries a resource must carry THIS
	// solution's resource. So the extra audience narrows rather than widens.
	audience := jwt.ClaimStrings{m.cfg.Audience}
	if identity.Resource != "" {
		audience = append(audience, identity.Resource)
	}
	claims := accessClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    m.cfg.Issuer,
			Subject:   identity.UserID.String(),
			Audience:  audience,
			IssuedAt:  jwt.NewNumericDate(now),
			NotBefore: jwt.NewNumericDate(now.Add(-1 * time.Second)),
			ExpiresAt: jwt.NewNumericDate(expiresAt),
			ID:        jti,
		},
		SessionID:       sessionID.String(),
		FamilyID:        familyAccessClaim(familyID),
		AuthorizedParty: identity.ClientID,
		Email:           identity.Email,
		Name:            identity.DisplayName,
	}
	if identity.OrgID != uuid.Nil {
		claims.OrgID = identity.OrgID.String()
		claims.OrgRole = identity.OrgRole
		if len(identity.ScopedRoles) > 0 {
			claims.ScopedRoles = identity.ScopedRoles
		}
		claims.ScopedRolesTruncated = identity.ScopedRolesTruncated
	}
	claims.PlatformRole = identity.PlatformRole
	if identity.ActingAsUserID != uuid.Nil {
		claims.ActingAsUserID = identity.ActingAsUserID.String()
	}
	if err := auth.ValidateActorChain(identity.Actor); err != nil {
		return "", time.Time{}, err
	}
	claims.Act = identity.Actor
	claims.MFASatisfied = identity.MFASatisfied
	claims.AuthenticationMethods = identity.AuthenticationMethods
	if !identity.AuthenticatedAt.IsZero() {
		claims.AuthenticationTime = jwt.NewNumericDate(identity.AuthenticatedAt)
	}
	claims.AssuranceLevel = identity.AssuranceLevel
	if !identity.MFAVerifiedAt.IsZero() {
		claims.MFAVerifiedAt = jwt.NewNumericDate(identity.MFAVerifiedAt)
	}

	token := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims)
	token.Header["kid"] = m.keyID
	signed, err := token.SignedString(m.privateKey)
	if err != nil {
		return "", time.Time{}, err
	}
	return signed, expiresAt, nil
}

// resourceAudienceOf projects the resource a verified token is bound to, and
// refuses an audience set that names no single valid one.
//
// Three outcomes, not two. An empty resource means "bound to nothing" — an
// ordinary session credential — so it cannot also stand for "I could not read
// this", which would make an unreadable binding indistinguishable from the
// classification that is accepted most widely. Two resource audiences, or one
// that is not a resource identifier this host issues, are refused here.
//
// The shape question is answered by auth.ParseResourceIndicator, the same
// function the authorization endpoint uses when it ISSUES one, so the verifier
// cannot drift looser than the issuer. The gateway holds the identical rule on
// its own side of the module boundary (classifyResourceAudience), which it must
// spell separately because nothing may be imported across that boundary.
func resourceAudienceOf(audience jwt.ClaimStrings, hostAudience string) (string, error) {
	var resources []string
	for _, value := range audience {
		if value == hostAudience {
			continue
		}
		resources = append(resources, value)
	}
	switch len(resources) {
	case 0:
		return "", nil
	case 1:
		if _, err := auth.ParseResourceIndicator(resources[0]); err != nil {
			return "", auth.ErrInvalidResourceAudience
		}
		return resources[0], nil
	default:
		return "", auth.ErrInvalidResourceAudience
	}
}

func numericDateTime(value *jwt.NumericDate) time.Time {
	if value == nil {
		return time.Time{}
	}
	return value.Time
}

// newRefreshToken generates a cryptographically random opaque refresh token
// and returns (base64url plaintext, SHA-256 hash).
func newRefreshToken() (plaintext string, hash []byte, err error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", nil, err
	}
	plaintext = base64.RawURLEncoding.EncodeToString(raw)
	h := sha256.Sum256([]byte(plaintext))
	return plaintext, h[:], nil
}

// hashRefresh returns the SHA-256 hash of a refresh token plaintext.
func hashRefresh(plaintext string) []byte {
	h := sha256.Sum256([]byte(plaintext))
	return h[:]
}

func randHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// GenerateKey returns a fresh Ed25519 keypair. Use in tests and in local dev
// when no Vault is available.
func GenerateKey() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return ed25519.GenerateKey(rand.Reader)
}

// MintRoleView implements auth.JWTMinter.MintRoleView: the session the authority
// core recorded a role view for, minted from the host session it was opened from
// (resolved and locked by the store, as a client's is). It is access-only: no
// refresh token, so no rotation can give the session a successor the view does
// not name, and it carries no platform role. Its id is its family's, and the
// caller's, so the view the core keyed to it is the session's for its whole life.
func (m *Minter) MintRoleView(ctx context.Context, userID, parentSessionID, viewSessionID uuid.UUID) (*auth.TokenPair, error) {
	if m.configErr != nil {
		return nil, fmt.Errorf("ed25519minter: invalid session policy: %w", m.configErr)
	}
	if viewSessionID == uuid.Nil {
		return nil, errors.New("ed25519minter: a role view names the session it fixes")
	}
	var pair *auth.TokenPair
	err := m.store.AuthorizeClientSession(ctx, userID, parentSessionID, func(
		current *auth.SessionRecord,
		authorization auth.RefreshAuthorization,
	) (*auth.SessionRecord, error) {
		identity, err := identityFromCurrentAuthorization(current, authorization, m.now(), viewSessionID)
		if err != nil {
			return nil, err
		}
		identity.AccessOnly, identity.PlatformRole = true, ""
		// A role view or a cast ends no later than the session it was opened from.
		identity.NotAfter = current.ExpiresAt
		var next *auth.SessionRecord
		pair, next, err = m.prepareMint(identity, viewSessionID)
		return next, err
	})
	if err != nil {
		return nil, err
	}
	if pair == nil {
		return nil, errors.New("ed25519minter: role view returned no token pair")
	}
	return pair, nil
}

// Compile-time assertion that Minter satisfies the interface.
var _ auth.JWTMinter = (*Minter)(nil)

// MintForClient implements auth.JWTMinter.MintForClient. The authorizing host
// session is resolved and locked by the store, which also decides whether it is
// still entitled to hand a client anything; this method owns only the
// cryptographic half and the shape of the session the client gets.
func (m *Minter) MintForClient(
	ctx context.Context,
	userID, authorizingSessionID uuid.UUID,
	clientID, resource string,
) (*auth.TokenPair, error) {
	if m.configErr != nil {
		return nil, fmt.Errorf("ed25519minter: invalid session policy: %w", m.configErr)
	}
	if clientID == "" {
		return nil, errors.New("ed25519minter: client session names no client")
	}
	var pair *auth.TokenPair
	err := m.store.AuthorizeClientSession(ctx, userID, authorizingSessionID, func(
		current *auth.SessionRecord,
		authorization auth.RefreshAuthorization,
	) (*auth.SessionRecord, error) {
		if current.AccessOnly {
			// A role view narrows its person; a client's session would not.
			return nil, auth.ErrSessionUnavailable
		}
		identity, err := identityFromCurrentAuthorization(current, authorization, m.now(), business.NewID())
		if err != nil {
			return nil, err
		}
		identity.ClientID = clientID
		identity.Resource = resource
		// The browser's device description belongs to the browser. A client runs
		// somewhere else entirely, so carrying it over would label the new
		// session with a device that is not the one holding its token.
		identity.DeviceInfo = nil
		identity.IPAddress = ""

		var next *auth.SessionRecord
		pair, next, err = m.prepareMint(identity, uuid.UUID{} /* new family */)
		return next, err
	})
	if err != nil {
		return nil, err
	}
	if pair == nil {
		return nil, errors.New("ed25519minter: client authorization returned no token pair")
	}
	return pair, nil
}

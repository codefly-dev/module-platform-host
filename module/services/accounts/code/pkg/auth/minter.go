package auth

import (
	"context"
	"time"

	"github.com/google/uuid"
)

// TokenPair is the output of a successful login/signup/refresh.
//
// AccessToken is a short-lived (3 min by default) signed JWT carrying the
// Identity as claims. Clients send it on every request and the sidecar
// validates it.
//
// RefreshToken is a long-lived (7 days) opaque token whose hash is stored in
// sessions.refresh_token_hash. Clients send it only to /auth/refresh. Each
// refresh rotates the token — the previous refresh becomes invalid, and
// reuse triggers family revocation.
//
// AccessTokenExpiresAt is the `exp` this particular access token was signed
// with. The lifetime is configurable and additionally capped for impersonation,
// and a response is built some time after the token is signed, so the instant —
// rather than the lifetime — is what lets a caller report the time actually
// remaining instead of the time originally granted.
type TokenPair struct {
	AccessToken          string
	RefreshToken         string
	AccessTokenExpiresAt time.Time
}

// JWTMinter owns the creation and verification of our own access + refresh
// tokens. One implementation backed by an Ed25519 keypair loaded from Vault
// (pkg/auth/ed25519). Any second implementation is a test fake.
//
// The sidecar uses a separate, simpler validator (just signature + exp check)
// and does NOT depend on JWTMinter — this interface lives in the backend and
// deals with session state, key rotation, and replay protection.
type JWTMinter interface {
	// Mint issues a fresh access+refresh pair for an Identity, inserting the
	// refresh hash into sessions inside the provided context.
	//
	// On refresh rotation, the previous refresh's sessions row is marked
	// revoked and a new row inserted with the same family_id.
	Mint(ctx context.Context, identity *Identity) (*TokenPair, error)

	// VerifyAccess parses and validates a previously-minted access token,
	// returning the embedded Identity (UserID, OrgID, OrgRole, PlatformRole,
	// SessionID, ActingAsUserID). Every transport's admission calls it on the
	// `Authorization: Bearer …` a request presents: it is the only way a
	// session becomes a signed-in caller, with or without a gateway in front.
	VerifyAccess(tokenString string) (*Identity, error)

	// VerifyRefresh accepts an opaque refresh token, looks it up in sessions
	// by hash (constant-time compare), enforces not-revoked/not-expired, and
	// rotates the token: revokes the submitted refresh and mints a new
	// access+refresh pair in the same family. The returned TokenPair is
	// what /auth/refresh hands back to the client.
	//
	// If the submitted token hashes to a row consumed by a prior rotation, the
	// store commits revocation of every active session for that user before
	// ErrRefreshReuse is returned — strict OWASP refresh-token reuse handling.
	// Tokens revoked by logout or an authorization mutation return
	// ErrRefreshRevoked without being misclassified as an attacker replay.
	VerifyRefresh(ctx context.Context, refreshToken string) (*TokenPair, error)

	// VerifyClientRefresh rotates a refresh token that must belong to clientID
	// and, when requiredResource is non-empty, to that resource. Both are read
	// from the locked session row rather than from the caller, so one client
	// presenting another's token is refused exactly as a token that never
	// existed is — and a mismatch aborts BEFORE the token is consumed, so a
	// client that names the wrong resource is told so without losing the session
	// it legitimately holds.
	VerifyClientRefresh(ctx context.Context, refreshToken, clientID, requiredResource string) (*TokenPair, error)

	// MintForClient issues the first token pair for a registered client, from
	// the host session that authorized it. The client's session is independent:
	// its own family, its own refresh token, and an `azp` claim naming clientID
	// so audit and downstream services read "this person, via this client".
	//
	// resource is the RFC 8707 indicator the person consented to, or empty. It
	// is persisted on the session and reissued on every rotation, so the
	// audience a client holds is the one the authorization bound, not one the
	// client can ask to change at refresh time.
	MintForClient(ctx context.Context, userID, authorizingSessionID uuid.UUID, clientID, resource string) (*TokenPair, error)

	// MintRoleView issues the access-only session of a role view the authority
	// core recorded for viewSessionID, from the host session parentSessionID
	// the person opened it from. It refuses a parent that is revoked, timed out,
	// impersonating or a client's, as MintForClient does.
	MintRoleView(ctx context.Context, userID, parentSessionID, viewSessionID uuid.UUID) (*TokenPair, error)

	// SwitchOrganization issues a fresh access token for a current membership
	// while preserving the refresh token, session row, device family, and both
	// lifetime boundaries. userID and sessionID must come from verified request
	// identity, never directly from the request body. The returned instant is
	// the `exp` that token was signed with.
	SwitchOrganization(ctx context.Context, userID, sessionID, organizationID uuid.UUID) (string, time.Time, error)

	// RefreshSession names the session a refresh token was issued to, whether
	// or not that session still stands, and consumes nothing: the token is not
	// rotated and no reuse is recorded. It is how a sign-out that presents only
	// its refresh credential names the session to end. ErrRefreshRevoked when
	// the token belongs to no session, exactly as an unknown token refreshes.
	RefreshSession(ctx context.Context, refreshToken string) (RefreshSession, error)

	// Revoke marks all sessions in a family as revoked. Called by /auth/logout.
	Revoke(ctx context.Context, refreshToken string) error

	// RevokeAccess adds the given access token's jti to the revocation
	// list with TTL = remaining lifetime. Pairs with Revoke() on logout
	// to invalidate BOTH halves of the pair — without this, the old
	// access token stays valid until natural expiry (3 min default).
	// No-op when the token cannot be parsed (already invalid).
	RevokeAccess(ctx context.Context, accessToken string) error

	// RevokeSessionAccess adds a session-scoped revocation marker keyed by the
	// `sid` claim with TTL = AccessTokenTTL, invalidating any outstanding access
	// token for that session on every path. Unlike RevokeAccess it needs no
	// token in hand — admin session-kill has the session id, not the victim's
	// bearer. Pairs with the DB refresh-family revocation to close both halves.
	RevokeSessionAccess(ctx context.Context, sessionID string) error

	// AccessRevocationEnabled reports whether a revocation list is actually
	// wired. Without one the revoke calls above succeed and revoke nothing —
	// the no-op fallback accepts every write and reports nothing as revoked —
	// so an outstanding access token necessarily lives to its natural expiry.
	// A caller that tells an operator, or an audit record, that a token was
	// killed must be able to tell the difference.
	AccessRevocationEnabled() bool

	// JWKS returns the public portion of the signing key as a JSON Web Key
	// Set for external tooling. The sidecar loads its key from Vault
	// directly; this endpoint is non-authoritative.
	JWKS() (string, error)
}

// RefreshSession is the session a refresh token was issued to: its row, the
// person it is of, and the organization it selected (zero when it named none).
type RefreshSession struct {
	ID     uuid.UUID
	UserID uuid.UUID
	OrgID  uuid.UUID
}

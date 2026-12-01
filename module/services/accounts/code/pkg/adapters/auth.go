package adapters

// Authorization helpers shared by every gRPC handler in this package.
//
// Before this file existed, each handler either duplicated the
// `wool.Get(ctx).UserAuthID()` dance or — worse — forgot to do it and
// shipped an endpoint with no auth at all (the security audit flagged
// 15+ such CRITICAL holes in list/get endpoints across User, Org, Team,
// APIKey, Audit). These helpers centralize the pattern so new handlers
// stay secure by default.
//
// Usage:
//
//	actorID, err := requireAuth(ctx)
//	if err != nil {
//	    return nil, err
//	}
//	if err := requireOrgMember(ctx, actorID, orgID); err != nil {
//	    return nil, err
//	}
//
// The Service facade exposes indexed membership lookups / GetPlatformRole so
// these helpers never need to fetch a tenant roster to answer one decision.

import (
	"context"
	"errors"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/codefly-dev/core/wool"

	"accounts/pkg/auth"
	"accounts/pkg/business"
	gen "accounts/pkg/gen/saas/accounts/v1"
	"accounts/pkg/membership"
	"accounts/pkg/redisstate"
)

// orgMembershipCache is wired from work.go when the cache dependency is.
// Nil means "no cache" — all auth helpers fall back to a direct DB call
// with no behavior change. The stack degrades a Redis failure to the
// store itself; the DB is always truth.
var orgMembershipCache *membership.Cache

// rateLimiter is the shared per-key request-budget tracker. Wired in
// work.go (or stays nil when no Redis is configured, in which case
// the rate-limit interceptor falls through to allow-all).
var rateLimiter *redisstate.RateLimiter

var recentStepUpMaxAge = auth.DefaultRecentStepUpMaxAge

// WithRateLimiter installs the rate limiter. Idempotent — pass nil
// to disable. Only safe to call before the gRPC + Connect servers
// register their interceptors (which the work.go boot order does).
func WithRateLimiter(r *redisstate.RateLimiter) { rateLimiter = r }

// SetRecentStepUpMaxAge installs the operator-selected freshness window.
// Startup validates the Codefly-provided duration before calling this setter.
func SetRecentStepUpMaxAge(maxAge time.Duration) {
	if maxAge > 0 {
		recentStepUpMaxAge = maxAge
	}
}

// WithOrgMembershipCache lets the main() wire a cache after the service
// is constructed. Separate from WithService so caching is opt-in: a
// dev running without Redis just doesn't call this.
func WithOrgMembershipCache(c *membership.Cache) {
	orgMembershipCache = c
}

// lookupMembership reads through the membership cache when one is wired,
// and straight from the DB otherwise. Returns (role, err) where role == ""
// + err == nil means "verified not-a-member" (cached as a negative entry).
//
// The Store read goes through service-postgres in production. It derives
// tenant/user from the verified request principal, checks these artifact IDs
// match, then executes through a read-only database role with RLS scope.
func lookupMembership(ctx context.Context, orgID, userID string) (string, error) {
	// A cache is an optimization, not an authority. Validate the requested
	// tuple against the private identity installed by the trusted auth
	// interceptor before any cache layer is consulted. service-postgres
	// repeats this invariant on cache miss before it opens a DB transaction.
	if err := auth.RequireVerifiedDatabaseScope(ctx, orgID, userID); err != nil {
		return "", err
	}
	if orgMembershipCache != nil {
		return orgMembershipCache.Role(ctx, orgID, userID)
	}
	found, err := service.Store().GetOrgMembership(ctx, orgID, userID)
	if err != nil {
		return "", err
	}
	if found == nil {
		return "", nil
	}
	return found.Role.String(), nil
}

func membershipLookupStatus(message string, err error) error {
	switch {
	case errors.Is(err, auth.ErrVerifiedDatabaseIdentityRequired):
		return status.Error(codes.Unauthenticated, "verified authentication context required")
	case errors.Is(err, auth.ErrVerifiedDatabaseScopeMismatch):
		return status.Error(codes.PermissionDenied, "requested organization is outside the authenticated scope")
	default:
		return status.Errorf(codes.Internal, "%s: %v", message, err)
	}
}

// CacheInvalidator adapts the package-level orgMembershipCache to the
// business.MembershipInvalidator interface. Inject into Service via
// service.SetMembershipInvalidator(NewCacheInvalidator()) in main().
type CacheInvalidator struct{}

// NewCacheInvalidator returns an invalidator that wires through to the
// package-level cache. Safe to construct even when no cache is wired —
// the call will just be a no-op.
func NewCacheInvalidator() *CacheInvalidator { return &CacheInvalidator{} }

func (*CacheInvalidator) InvalidateMembership(ctx context.Context, orgID, userID string) error {
	if orgMembershipCache == nil {
		return nil
	}
	return orgMembershipCache.Invalidate(ctx, orgID, userID)
}

// requireAuth extracts and validates the caller's user id from gRPC
// metadata (populated by the auth sidecar). Returns codes.Unauthenticated
// if the caller is anonymous.
func requireAuth(ctx context.Context) (string, error) {
	if identity, ok := auth.VerifiedRequestIdentity(ctx); ok {
		return identity.EffectiveSubjectID(), nil
	}
	w := wool.Get(ctx)
	w.GRPC().Inject()
	// The interceptors stamp the verified subject on the context as user.id
	// and user.auth.id (stampRequestIdentity) and remove every identity field
	// from the request metadata, so what wool finds here is the verified
	// subject or nothing. Never treat an empty context value as authenticated.
	actorID, found := w.UserID()
	if !found || actorID == "" {
		actorID, found = w.UserAuthID()
	}
	if !found || actorID == "" {
		return "", status.Error(codes.Unauthenticated, "authentication required")
	}
	return actorID, nil
}

// platformRole resolves the platform role an authorization decision may use.
// An impersonated request, or a role view, has none. The effective subject's platform grants are
// not the actor's to borrow, and the actor's own grants are deliberately left
// behind when they step into someone else's session — so both directions of
// that leak close here, at the one lookup every platform gate shares.
func platformRole(ctx context.Context, actorID string) (string, error) {
	if auth.ImpersonatedRequest(ctx) {
		return "", nil
	}
	// A role view carries no platform role either: the token says so, but this
	// lookup reads the store, so the view is closed here, at the same one place.
	view, err := roleViewOf(ctx)
	if err != nil {
		return "", err
	}
	if narrows(view) {
		return "", nil
	}
	return service.Store().GetPlatformRole(ctx, actorID)
}

// requireOrgMember verifies that actorID is a member of orgID. Returns
// codes.PermissionDenied otherwise. Uses the org-membership cache if
// configured (30s TTL + mutation-driven invalidation) to collapse the
// per-request indexed membership lookup into a single Redis GET.
func requireOrgMember(ctx context.Context, actorID, orgID string) error {
	if orgID == "" {
		return status.Error(codes.InvalidArgument, "org_id required")
	}
	role, err := lookupMembership(ctx, orgID, actorID)
	if err != nil {
		return membershipLookupStatus("cannot verify membership", err)
	}
	if role == "" {
		return status.Error(codes.PermissionDenied, "not a member of this organization")
	}
	return nil
}

// requireOrgPermission is the one rule for "holds resource:action in this
// organization": the caller must be a current member, and either an
// administrator or owner of it (the vocabulary gives every permission to the
// administrator), or hold the permission through the default member role
// (business.IsMemberPermission: what membership alone carries) or through a
// role assigned to them or to one of their teams. Admission calls it for every
// permission a method declares (enforceCentralPolicy), and the handlers that
// decide a permission themselves call it too. API-key scopes remain a separate
// ceiling.
func requireOrgPermission(ctx context.Context, actorID, orgID, resource, action string) error {
	if err := refuseInRoleView(ctx); err != nil {
		return err
	}
	if orgID == "" {
		return status.Error(codes.InvalidArgument, "org_id required")
	}
	role, err := lookupMembership(ctx, orgID, actorID)
	if err != nil {
		return membershipLookupStatus("cannot verify membership", err)
	}
	if role == "" {
		return status.Error(codes.PermissionDenied, "not a member of this organization")
	}
	if role == gen.OrgRole_ORG_ROLE_ADMIN.String() || role == gen.OrgRole_ORG_ROLE_OWNER.String() {
		return nil
	}
	if business.IsMemberPermission(resource, action) {
		return nil
	}
	decision, err := service.CheckPermission(ctx, &gen.CheckPermissionRequest{
		SubjectId:   actorID,
		SubjectKind: gen.SubjectKind_SUBJECT_KIND_PRINCIPAL,
		Resource:    resource,
		Action:      action,
		OrgId:       orgID,
	})
	if err != nil {
		return status.Errorf(codes.Internal, "cannot verify %s:%s permission: %v", resource, action, err)
	}
	if !decision.Allowed {
		return status.Errorf(codes.PermissionDenied, "requires %s:%s permission", resource, action)
	}
	return nil
}

// requireOrgAdmin verifies that actorID has admin-or-owner role in orgID. A
// platform role confers nothing here: a platform operator who must administer an
// organization is a member of it, which the organization can see and withdraw.
// Cache-backed same as above.
func requireOrgAdmin(ctx context.Context, actorID, orgID string) error {
	if err := refuseInRoleView(ctx); err != nil {
		return err
	}
	if orgID == "" {
		return status.Error(codes.InvalidArgument, "org_id required")
	}
	role, err := lookupMembership(ctx, orgID, actorID)
	if err != nil {
		return membershipLookupStatus("cannot verify membership", err)
	}
	if role == "" {
		return status.Error(codes.PermissionDenied, "not a member of this organization")
	}
	// Role is the enum's String() form, e.g. "ORG_ROLE_ADMIN".
	if role == gen.OrgRole_ORG_ROLE_ADMIN.String() || role == gen.OrgRole_ORG_ROLE_OWNER.String() {
		return nil
	}
	return status.Errorf(codes.PermissionDenied, "requires an administrator of organization %q (an owner also qualifies)", orgID)
}

// subjectOutsideOrg is the one answer every way a subject can fail to belong
// to the organization gets: an administrator learns their own tenant's roster
// from the surfaces that list it, never by probing this one.
const subjectOutsideOrg = "subject does not belong to this organization"

// requireSubjectInOrg verifies that the subject an administrator is asking
// about belongs to orgID, so an organization-scoped read about another subject
// can never become an oracle about a principal or a team in another tenant. A
// human principal belongs through organization_members; a service or agent
// principal is not a member but carries its organization on its own row
// (principals_org_scope); a team belongs through the organization that owns it.
//
// It screens tenancy and nothing else. A revoked principal that still holds a
// membership row passes here, because the decision point it guards also ignores
// revocation — role_assignments outlive it — and an explanation that refused to
// answer would disagree with the access the subject actually has. The principal
// branch denies a revoked non-member only because there is no other way to
// learn which organization that row belonged to.
//
// The membership read runs under the control plane for the same reason
// Service.requireTenantMember's does: organization_members is RLS-scoped and
// the pair being checked is not the caller's own, which is exactly what
// lookupMembership refuses to answer.
func requireSubjectInOrg(ctx context.Context, orgID, subjectID string, kind gen.SubjectKind) error {
	switch kind {
	case gen.SubjectKind_SUBJECT_KIND_PRINCIPAL:
		var member bool
		if err := service.Store().WithControlPlane(ctx, func(ctx context.Context) error {
			var e error
			member, e = service.Store().OrgMemberExists(ctx, orgID, subjectID)
			return e
		}); err != nil {
			return status.Errorf(codes.Internal, "cannot verify subject membership: %v", err)
		}
		if member {
			return nil
		}
		principal, err := service.GetPrincipal(ctx, subjectID)
		if err != nil {
			var storeErr *business.StoreError
			if errors.As(err, &storeErr) && storeErr.StoreErrorType == business.ErrTypeNotFound {
				return status.Error(codes.PermissionDenied, subjectOutsideOrg)
			}
			return status.Errorf(codes.Internal, "cannot resolve subject principal: %v", err)
		}
		if principal.OrgID != orgID {
			return status.Error(codes.PermissionDenied, subjectOutsideOrg)
		}
		return nil
	case gen.SubjectKind_SUBJECT_KIND_TEAM:
		var teamOrgID string
		if err := service.Store().WithControlPlane(ctx, func(ctx context.Context) error {
			o, err := service.Store().GetTeamOrgID(ctx, subjectID)
			teamOrgID = o
			return err
		}); err != nil {
			return status.Errorf(codes.Internal, "cannot verify subject team organization: %v", err)
		}
		if teamOrgID != orgID {
			return status.Error(codes.PermissionDenied, subjectOutsideOrg)
		}
		return nil
	default:
		return status.Error(codes.InvalidArgument, "subject_kind must name a principal or a team")
	}
}

// requireBillingAdmin authorizes money-moving organization operations. Owners
// and organization admins retain their expected access; a member can also be
// delegated the narrower billing:write permission through a custom role.
func requireBillingAdmin(ctx context.Context, actorID, orgID string) error {
	if err := refuseInRoleView(ctx); err != nil {
		return err
	}
	if orgID == "" {
		return status.Error(codes.InvalidArgument, "org_id required")
	}

	role, err := lookupMembership(ctx, orgID, actorID)
	if err != nil {
		return membershipLookupStatus("cannot verify billing membership", err)
	}
	if role == "" {
		return status.Error(codes.PermissionDenied, "not a member of this organization")
	}
	if role == gen.OrgRole_ORG_ROLE_ADMIN.String() || role == gen.OrgRole_ORG_ROLE_OWNER.String() {
		return nil
	}

	decision, err := service.CheckPermission(ctx, &gen.CheckPermissionRequest{
		SubjectId:   actorID,
		SubjectKind: gen.SubjectKind_SUBJECT_KIND_PRINCIPAL,
		Resource:    "billing",
		Action:      "write",
		OrgId:       orgID,
	})
	if err != nil {
		return status.Errorf(codes.Internal, "cannot verify billing permission: %v", err)
	}
	if decision.Allowed {
		return nil
	}
	return status.Error(codes.PermissionDenied, "requires billing:write permission")
}

// requireTeamAdmin verifies actorID has admin-or-owner role within
// the team. A platform role confers nothing. team_members is RLS-
// protected (Phase 2C) and the policy JOINs to teams (also RLS), so
// the lookup has to enter WithOrgTx scoped to the team's owning
// org. We resolve team→org under WithControlPlane first since the auth
// helper is the entry point and doesn't yet have an org context.
//
// On success returns the resolved orgID; rpcs.go handlers stamp
// that onto ctx via business.WithCachedTeamOrgID so downstream
// Service methods (AddTeamMember etc.) skip a redundant WithControlPlane
// → 3 transactions per request instead of 4.
func requireTeamAdmin(ctx context.Context, actorID, teamID string) (string, error) {
	if err := refuseInRoleView(ctx); err != nil {
		return "", err
	}
	if teamID == "" {
		return "", status.Error(codes.InvalidArgument, "team_id required")
	}
	var orgID string
	if err := service.Store().WithControlPlane(ctx, func(ctx context.Context) error {
		o, err := service.Store().GetTeamOrgID(ctx, teamID)
		orgID = o
		return err
	}); err != nil {
		return "", status.Errorf(codes.Internal, "cannot resolve team org: %v", err)
	}
	if orgID == "" {
		return "", status.Error(codes.PermissionDenied, "not a member of this team")
	}
	// An org admin/owner administers every team in their org — without this, a
	// freshly created team (zero members) is a bootstrap deadlock: nobody
	// could ever add the FIRST member. (Found by a
	// consumer's live provisioning flow.)
	role, err := lookupMembership(ctx, orgID, actorID)
	if err != nil {
		return "", membershipLookupStatus("cannot verify team organization membership", err)
	}
	if role == gen.OrgRole_ORG_ROLE_ADMIN.String() || role == gen.OrgRole_ORG_ROLE_OWNER.String() {
		return orgID, nil
	}
	// An empty role is a verified answer — "not a member of this organization" —
	// not a missing one. Team authority is derived from organization membership,
	// so a nonmember is denied here rather than being tested against a team row
	// that should no longer exist. That keeps a legacy orphan inert instead of
	// making it sufficient on its own.
	if role == "" {
		return "", status.Error(codes.PermissionDenied, "not a member of this organization")
	}
	membership, err := service.Store().GetTeamMembership(ctx, orgID, teamID, actorID)
	if err != nil {
		return "", status.Errorf(codes.Internal, "cannot verify team membership: %v", err)
	}
	if membership != nil {
		if membership.Role == gen.TeamRole_TEAM_ROLE_ADMIN || membership.Role == gen.TeamRole_TEAM_ROLE_OWNER {
			return orgID, nil
		}
		return "", status.Error(codes.PermissionDenied, "requires team admin or owner role")
	}
	return "", status.Error(codes.PermissionDenied, "not a member of this team")
}

// requireTeamMember resolves the owning organization and requires the caller
// to be a member of that organization. Team rosters are tenant-visible, while
// mutations remain restricted to team/org admins by requireTeamAdmin.
func requireTeamMember(ctx context.Context, actorID, teamID string) (string, error) {
	if teamID == "" {
		return "", status.Error(codes.InvalidArgument, "team_id required")
	}
	var orgID string
	if err := service.Store().WithControlPlane(ctx, func(ctx context.Context) error {
		o, err := service.Store().GetTeamOrgID(ctx, teamID)
		orgID = o
		return err
	}); err != nil {
		return "", status.Errorf(codes.Internal, "cannot resolve team org: %v", err)
	}
	if orgID == "" {
		return "", status.Error(codes.PermissionDenied, "team not found or inaccessible")
	}
	if err := requireOrgMember(ctx, actorID, orgID); err != nil {
		return "", err
	}
	return orgID, nil
}

// requirePlatformAdmin verifies actorID has some platform role (support,
// billing, or super_admin). Used for endpoints that should only be
// reachable from the admin console.
func requirePlatformAdmin(ctx context.Context, actorID string) error {
	role, err := platformRole(ctx, actorID)
	if err != nil {
		return status.Errorf(codes.Internal, "cannot resolve platform role: %v", err)
	}
	if role == "" {
		return status.Error(codes.PermissionDenied, "requires platform admin role")
	}
	return nil
}

// requirePlatformRole is the handler-layer counterpart to the business
// requirePlatformRole check: it verifies actorID holds at least minRole in the
// platform hierarchy (support < billing < super_admin). Handlers gate with the
// same minimum their business method enforces, so dropping the business check
// alone cannot re-expose an endpoint.
func requirePlatformRole(ctx context.Context, actorID, minRole string) error {
	role, err := platformRole(ctx, actorID)
	if err != nil {
		return status.Errorf(codes.Internal, "cannot resolve platform role: %v", err)
	}
	if role == "" {
		return status.Error(codes.PermissionDenied, "requires platform admin role")
	}
	if business.PlatformRoleRank(role) < business.PlatformRoleRank(minRole) {
		return status.Errorf(codes.PermissionDenied, "requires platform %s role", minRole)
	}
	return nil
}

// internalToken is the shared secret the auth-gateway (and other
// trusted internal callers) carry to hit privileged-internal RPCs
// like CheckPermission. Set at startup from CODEFLY_INTERNAL_TOKEN.
// Empty = unset, and internal calls fail closed. It admits a service to
// the internal tier and names no user: those procedures are told their
// subject in the request, never by a header.
//
// Why a shared secret rather than mTLS: the codefly mesh today
// terminates network identity at the host level; per-process certs
// would require a substantial codefly-side change. A shared secret
// lets us draw a "auth-gateway can call CheckPermission, anonymous
// cannot" line without that overhaul. mTLS is the eventual fix.
var (
	internalToken string
	// rotationInternalTokens are additional secrets accepted alongside
	// internalToken during an overlapping rotation window. A caller presenting
	// either the current or a still-valid previous token is admitted, so the
	// token can be rolled out and retired without a flag-day cutover.
	rotationInternalTokens []string
	gatewayToken           string
	// previousGatewayToken is accepted alongside gatewayToken while a rotation
	// rolls the gateway onto a new credential, so what the pods still stamping
	// the old one vouch for is not dropped. It is accepted only
	// before previousGatewayTokenExpiresAt. The zero time never accepts it, so a
	// previous credential installed without an expiry proves nothing.
	previousGatewayToken          string
	previousGatewayTokenExpiresAt time.Time
)

// SetInternalToken installs the primary shared secret. Called once from
// work.go after reading CODEFLY_INTERNAL_TOKEN. Idempotent.
func SetInternalToken(token string) { internalToken = token }

// SetInternalTokenRotation installs additional internal service credentials
// that stay valid alongside the primary for zero-downtime rotation. Empty
// entries are dropped; calling with no non-empty token clears the set. Call
// before the servers register their interceptors.
func SetInternalTokenRotation(tokens ...string) {
	filtered := make([]string, 0, len(tokens))
	for _, t := range tokens {
		if t != "" {
			filtered = append(filtered, t)
		}
	}
	rotationInternalTokens = filtered
}

// SetGatewayToken installs the credential auth-gateway stamps on the requests
// it forwards. It proves the provenance of what only the gateway knows: the
// public origin, the installation it admitted a resource-confined credential
// under, and the workload that presented a module mint. It never grants access
// to internal-only RPCs and never establishes who is calling: no identity
// header is believed beside it (authenticatePresentedCredential).
func SetGatewayToken(token string) { gatewayToken = token }

// SetPreviousGatewayToken installs the outgoing gateway credential for the
// length of a rotation. The order is: accounts takes the new value as current
// and the old one here, with the instant it expires; auth-gateway rolls onto
// the new value; this slot is then emptied. The old credential stops proving
// anything when the slot is emptied or its expiry passes, whichever comes
// first. Empty clears it.
func SetPreviousGatewayToken(token string) { previousGatewayToken = token }

// SetPreviousGatewayTokenExpiresAt installs the instant the previous gateway
// credential stops being accepted, so a rotated-out credential loses its
// authority by itself even when nobody empties the slot. The zero time closes
// the slot. Startup (configuredGatewayTrust in work.go) bounds the value.
func SetPreviousGatewayTokenExpiresAt(expiresAt time.Time) {
	previousGatewayTokenExpiresAt = expiresAt
}

// requireInternalCredential gates the EXPOSURE_INTERNAL authority oracles
// (CheckPermission, CheckAccess, Decide, ResolveIdentity, ValidateAPIKey,
// GetPrincipal, GetAgentPrincipal) and ConsumeUsage. Only a valid internal
// service token passes: these methods accept authority questions about
// arbitrary principals, so a bare tenant JWT must never turn them into an
// authorization oracle.
func requireInternalCredential(ctx context.Context) error {
	md, ok := metadata.FromIncomingContext(ctx)
	if ok {
		for _, value := range md.Get("x-codefly-internal-token") {
			if validInternalToken(value) {
				return nil
			}
		}
	}
	return status.Error(codes.Unauthenticated, "internal service credential required")
}

// scopesCtxKey holds the scope list of the API key the caller presented,
// read from the key's own record when this service validated it. Empty
// when the caller presented an access token (interactive session), whose
// authority is gated by RBAC helpers (requireOrgAdmin etc.), not scopes.
type scopesCtxKeyType struct{}

var scopesCtxKey = scopesCtxKeyType{}

// withScopes stamps a validated API key's scope set on the context
// (authenticatePresentedAPIKey).
func withScopes(ctx context.Context, scopes []string) context.Context {
	if len(scopes) == 0 {
		return ctx
	}
	return context.WithValue(ctx, scopesCtxKey, scopes)
}

// scopesFromContext returns the parsed scope list, or nil when the
// caller did not authenticate with an API key.
func scopesFromContext(ctx context.Context) []string {
	v, _ := ctx.Value(scopesCtxKey).([]string)
	return v
}

// Credential kinds. They name the credential a request actually presented,
// which only the code that verified it knows (authenticatePresentedCredential):
// a handler sees the resulting identity, never the credential behind it.
const (
	credentialKindSession = "session"
	credentialKindAPIKey  = "api_key"
)

// credentialKindCtxKey holds the kind of credential this service verified for
// the request: `session` for an access token, `api_key` for an API key it
// looked up. It is never read from a header.
//
// It is deliberately NOT derived from the scope set: scopes are an API key's
// authorization ceiling, and a key created with none — which CreateAPIKey
// permits — carries no scopes at all, so scope presence answers "was this
// constrained", never "was this a machine credential".
type credentialKindCtxKeyType struct{}

var credentialKindCtxKey = credentialKindCtxKeyType{}

// withCredentialKind stamps the authenticated credential kind on the context.
// An unrecognized or empty value is not stamped, so a consumer sees "unknown"
// rather than a wrong-but-plausible kind.
func withCredentialKind(ctx context.Context, kind string) context.Context {
	switch kind {
	case credentialKindSession, credentialKindAPIKey:
		return context.WithValue(ctx, credentialKindCtxKey, kind)
	default:
		return ctx
	}
}

// credentialKindFromContext returns the authenticated credential kind, or ""
// when the perimeter did not report one. Callers that record the kind must
// treat "" as unattributable rather than assuming a default — see
// verifiedActor.
func credentialKindFromContext(ctx context.Context) string {
	kind, _ := ctx.Value(credentialKindCtxKey).(string)
	return kind
}

// scopedRolesCtxKey holds the caller's per-scope role grants, forwarded by the
// auth-gateway as the JSON `X-Scoped-Roles` header (or read from the `sr` claim
// on the direct-JWT path). It lets a handler authorize a scoped operation from
// the request context alone, without a callback to the authorization service.
type scopedRolesCtxKeyType struct{}

var scopedRolesCtxKey = scopedRolesCtxKeyType{}

// withScopedRoles stamps the caller's scope->roles map on the context.
func withScopedRoles(ctx context.Context, scoped map[string][]string) context.Context {
	if len(scoped) == 0 {
		return ctx
	}
	return context.WithValue(ctx, scopedRolesCtxKey, scoped)
}

// ScopedRolesFromContext returns the caller's scope->roles grants, or nil when
// the caller holds none. The map is authoritative as of the token's mint time;
// role edits revoke the session (see migration 91), so a live token's scoped
// roles are never staler than one refresh cycle.
func ScopedRolesFromContext(ctx context.Context) map[string][]string {
	v, _ := ctx.Value(scopedRolesCtxKey).(map[string][]string)
	return v
}

// scopedRolesTruncatedCtxKey records that the caller's scope->roles map was
// bounded by MaxScopedRoleAssignments and is therefore incomplete.
type scopedRolesTruncatedCtxKeyType struct{}

var scopedRolesTruncatedCtxKey = scopedRolesTruncatedCtxKeyType{}

// withScopedRolesTruncated marks the context's scoped-role grants as incomplete.
func withScopedRolesTruncated(ctx context.Context, truncated bool) context.Context {
	if !truncated {
		return ctx
	}
	return context.WithValue(ctx, scopedRolesTruncatedCtxKey, true)
}

// ScopedRolesTruncatedFromContext reports whether the scope->roles grants on ctx
// were truncated to fit the claim bound. When true, an absent grant is NOT a
// denial — the caller holds more scoped roles than the header carries, so a
// service must consult CheckPermission for an authoritative answer.
func ScopedRolesTruncatedFromContext(ctx context.Context) bool {
	v, _ := ctx.Value(scopedRolesTruncatedCtxKey).(bool)
	return v
}

// HasScopedRole reports whether the caller holds role within scope per the
// header grants on ctx, and whether that answer is conclusive. It is the
// header-only authorization primitive: no database call, no callback to
// accounts.
//
// The two-value return exists so a miss cannot be silently read as a denial.
// conclusive is false only when the grant was not found AND the grants were
// truncated to fit the claim bound (ScopedRolesTruncatedFromContext) — the
// caller genuinely holds more scoped roles than the header carries. On
// (false, false) the caller MUST consult CheckPermission rather than deny; on
// (false, true) the caller may deny (the header is complete and lacks it).
func HasScopedRole(ctx context.Context, scope, role string) (granted, conclusive bool) {
	for _, r := range ScopedRolesFromContext(ctx)[scope] {
		if r == role {
			return true, true
		}
	}
	return false, !ScopedRolesTruncatedFromContext(ctx)
}

// requireScope enforces that an API-key caller has the required scope.
// Interactive sessions bypass — their authorization comes from RBAC, not
// scope strings — unless they carry a scope list, which only ever narrows.
// An API key is held to its scopes even when it carries none: a key created
// without scopes has no authority, never its owner's.
//
// Scope syntax: `resource:action`, e.g. `users:write`, `orgs:read`,
// `webhooks:write`, `*:*` (root). Wildcard `*` matches anything in
// either segment: `users:*` matches `users:read` and `users:write`,
// `*:read` matches read-only access across resources.
//
// The interceptors already refuse an API key an RPC's declared scopes do not
// admit (enforceAPIKeyScopePolicy); a handler calling this states the same
// ceiling where the work happens. Returns codes.PermissionDenied with reason
// "missing_scope" so callers can branch.
func requireScope(ctx context.Context, required string) error {
	if !scopeBound(ctx) {
		return nil
	}
	if grantsScope(scopesFromContext(ctx), required) {
		return nil
	}
	return status.Errorf(codes.PermissionDenied, "missing_scope: %s", required)
}

// scopeBound reports whether the caller's authority is its scope list: every
// API key, and a session that presented one.
func scopeBound(ctx context.Context) bool {
	return credentialKindFromContext(ctx) == credentialKindAPIKey || len(scopesFromContext(ctx)) > 0
}

// grantsScope reports whether any granted scope covers required.
func grantsScope(granted []string, required string) bool {
	for _, s := range granted {
		if scopeMatches(s, required) {
			return true
		}
	}
	return false
}

// requireExactScope admits a scope-bound caller only when the scope it names
// is LITERALLY in the caller's granted list. requireScope would accept any
// granted scope that covers it, wildcards included, so `*:*` — a scope real
// automation keys hold — satisfies every scope there is. That is the right
// rule for an ordinary permission and the wrong one for a scope whose whole
// purpose is to be the only thing a credential may do: a ceiling write
// admitted on `*:*` is admitted on a credential nobody minted for it, and
// without the second factor the session path requires.
func requireExactScope(ctx context.Context, required string) error {
	if !scopeBound(ctx) {
		return nil
	}
	for _, granted := range scopesFromContext(ctx) {
		if granted == required {
			return nil
		}
	}
	return status.Errorf(codes.PermissionDenied,
		"missing_scope: %s must be granted by name; a wildcard scope does not carry it", required)
}

// requireInteractiveSession admits only a caller the perimeter reported as an
// interactive session. CreateAPIKey calls it first: an API key must never mint
// another, because accounts cannot see the calling key's expiry and a key that
// could mint would copy itself with none. CreateAPIKey declares no API-key scope,
// so enforceAPIKeyScopePolicy already refuses every key before the handler; this
// holds the rule where the credential is minted too. A caller whose credential
// kind the perimeter did not report is refused as well: minting is not decided
// on a guess.
func requireInteractiveSession(ctx context.Context) error {
	switch credentialKindFromContext(ctx) {
	case credentialKindSession:
		return nil
	case credentialKindAPIKey:
		return status.Error(codes.PermissionDenied, "an API key cannot create API keys: sign in and create the key from an interactive session")
	default:
		return status.Error(codes.PermissionDenied, "only an interactive session can create API keys, and the auth perimeter reported no credential kind")
	}
}

// requireScopesWithinCaller refuses to mint a credential broader than the
// scope-bound caller minting it: each requested scope must be covered by one of
// the caller's own, wildcards included, so `users:*` may mint `users:read` but
// `users:read` may not mint `users:*`. API keys never reach it on CreateAPIKey
// (requireInteractiveSession), so the caller it bounds there is a session that
// presented a scope list. A session's ceiling is otherwise RBAC, which the
// handler checks separately.
//
// Every requested scope must first be one scope (business.CheckScopeShape),
// whoever the caller: the ceiling compares the joined `resource:action`, so
// users / read,*:* would pass under users:* and be re-read downstream as the
// root *:*.
func requireScopesWithinCaller(ctx context.Context, requested []*gen.Permission) error {
	for _, permission := range requested {
		if err := business.CheckScopeShape(permission); err != nil {
			return err
		}
	}
	if !scopeBound(ctx) {
		return nil
	}
	granted := scopesFromContext(ctx)
	for _, permission := range requested {
		scope := permission.GetResource() + ":" + permission.GetAction()
		if !grantsScope(granted, scope) {
			return status.Errorf(codes.PermissionDenied, "cannot grant scope %s: it exceeds the calling credential's scopes", scope)
		}
	}
	return nil
}

// scopeMatches reports whether `granted` (a scope string from the
// caller's API key) covers `required` (the scope the handler asked
// for). Wildcards in granted are honored: `*:*` covers everything,
// `users:*` covers `users:read`/`users:write`, `*:read` covers any
// read across resources. Required is matched literally.
func scopeMatches(granted, required string) bool {
	if granted == required {
		return true
	}
	gParts := splitScope(granted)
	rParts := splitScope(required)
	if len(gParts) != 2 || len(rParts) != 2 {
		return false
	}
	if gParts[0] != "*" && gParts[0] != rParts[0] {
		return false
	}
	if gParts[1] != "*" && gParts[1] != rParts[1] {
		return false
	}
	return true
}

func splitScope(s string) []string {
	for i := 0; i < len(s); i++ {
		if s[i] == ':' {
			return []string{s[:i], s[i+1:]}
		}
	}
	return []string{s}
}

// requireMFA gates sensitive operations behind a satisfied MFA challenge.
// Returns codes.FailedPrecondition with the canonical "mfa_required" reason so
// frontends can branch on it without parsing strings.
//
// Apply to: anything that, if hijacked, would let an attacker pivot to
// admin scope, exfiltrate data, or move money. Concretely: billing
// checkout/portal, role grants, GDPR delete, impersonation, API key
// creation with broad scopes.
//
// There are two populations, and the difference is what enrolment means for each.
//
// For a PRIVILEGED actor — any platform role, or ownership of the organization
// the request names — not being enrolled is not a pass. A privileged actor without
// recent AAL2 evidence is refused, which is what makes "a privileged principal
// holds a second factor" enforceable at all: for these operations the alternative
// to enrolling is not reaching them. The principal whose compromise is the whole
// platform or the whole tenant is the one that must not be able to opt out.
//
// For every other member the gate stays opt-in per user: enrolled means a recent
// factor is required, unenrolled means the operation proceeds and the audit row
// records mfa_satisfied=false. Making it unconditional there is an operator's
// policy decision about their whole roster, not a property of the host.
//
// Refresh does not update MFAVerifiedAt. An enrolled user must therefore
// have explicit AAL2 evidence no older than DefaultRecentStepUpMaxAge;
// otherwise the frontend asks them to authenticate again.
func requireMFA(ctx context.Context, actorID string) error {
	if auth.AssuranceFromContext(ctx).HasRecentMFA(time.Now(), recentStepUpMaxAge) {
		return nil
	}
	privileged, err := actorHoldsPrivilegedRole(ctx, actorID)
	if err != nil {
		return err
	}
	if privileged {
		return status.Error(codes.FailedPrecondition, "mfa_required")
	}
	// mfa_devices is RLS-protected by user_id (Phase 2G); wrap in
	// the actor's WithUserTx so the count query sees their devices.
	var enrolled bool
	if err := service.Store().WithUserTx(ctx, actorID, func(ctx context.Context) error {
		e, err := service.Store().HasVerifiedMFA(ctx, actorID)
		enrolled = e
		return err
	}); err != nil {
		// Fail closed when the lookup itself fails — better to block a
		// sensitive op than to default-allow.
		return status.Errorf(codes.Internal, "cannot verify MFA status: %v", err)
	}
	if !enrolled {
		return nil
	}
	return status.Error(codes.FailedPrecondition, "mfa_required")
}

// actorHoldsPrivilegedRole reports whether this actor is one whose sensitive
// operations must sit behind a second factor whatever they have enrolled: a
// platform administrator of any grade, or an owner of the organization the
// request names.
//
// Org ADMIN is deliberately not included. Owner is the role that cannot be
// removed by anyone else in the tenant and that carries the tenant's own
// lifecycle; admin is a delegated role an owner grants and withdraws, and
// sweeping it in here would change the gate for a population an operator did not
// choose. An operator who wants admins covered says so through org policy.
//
// A failure to resolve either role refuses: this runs only on the path to a
// sensitive operation, where not knowing is not a reason to proceed.
func actorHoldsPrivilegedRole(ctx context.Context, actorID string) (bool, error) {
	role, err := platformRole(ctx, actorID)
	if err != nil {
		return false, status.Errorf(codes.Internal, "cannot resolve platform role: %v", err)
	}
	if role != "" {
		return true, nil
	}
	// The organization comes from the verified identity the auth interceptor
	// installed, not from the request message or a log field: it is the same
	// tenant the membership read is scoped to, so the two cannot disagree. A
	// request with no tenant has no owner role to hold.
	orgID, _, ok := auth.VerifiedDatabaseIdentity(ctx)
	if !ok || orgID == "" {
		return false, nil
	}
	orgRole, err := lookupMembership(ctx, orgID, actorID)
	if err != nil {
		return false, membershipLookupStatus("cannot verify membership", err)
	}
	return orgRole == gen.OrgRole_ORG_ROLE_OWNER.String(), nil
}

// requireRecentMFA is the strict step-up gate for money-moving operations.
// Unlike the general opt-in requireMFA helper, lack of enrollment does not
// bypass this check: billing administrators must establish fresh AAL2 evidence.
func requireRecentMFA(ctx context.Context) error {
	if auth.AssuranceFromContext(ctx).HasRecentMFA(time.Now(), recentStepUpMaxAge) {
		return nil
	}
	return status.Error(codes.FailedPrecondition, "mfa_required")
}

// errPermissionDenied is the canonical error shape callers can check.
var errPermissionDenied = errors.New("permission denied")

// IsPermissionDenied reports whether err is a gRPC PermissionDenied or
// the sentinel above. Useful in aggregated handlers that need to decide
// between 403 and 500.
func IsPermissionDenied(err error) bool {
	if errors.Is(err, errPermissionDenied) {
		return true
	}
	if s, ok := status.FromError(err); ok {
		return s.Code() == codes.PermissionDenied
	}
	return false
}

// requireAuditRead decides audit:read for the audit reads, which admission
// leaves to their handlers (business.PermissionDecidedByHandler): with an
// organization named, the caller holds audit:read there; with none, the read
// is platform-wide and a platform role's. It returns the organization the read
// is scoped to, empty for the platform-wide one.
//
// ownOrganizationByDefault is the query's convenience: a caller who names no
// organization and holds no platform role reads their own verified
// organization, under the same permission as if they had named it.
func requireAuditRead(ctx context.Context, actorID, orgID string, ownOrganizationByDefault bool) (string, error) {
	if orgID == "" {
		platformErr := requirePlatformAdmin(ctx, actorID)
		if platformErr == nil {
			return "", nil
		}
		if !ownOrganizationByDefault {
			return "", platformErr
		}
		own, ok := wool.Get(ctx).OrgID()
		if !ok || own == "" {
			return "", platformErr
		}
		orgID = own
	}
	if err := requireOrgPermission(ctx, actorID, orgID, "audit", "read"); err != nil {
		return "", err
	}
	return orgID, nil
}

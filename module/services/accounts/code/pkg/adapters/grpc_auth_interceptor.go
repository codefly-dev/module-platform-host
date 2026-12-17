package adapters

import (
	"context"
	"crypto/subtle"
	"errors"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"accounts/pkg/auth"
	"accounts/pkg/business"
	policyv1 "accounts/pkg/gen/saas/policy/v1"

	"github.com/codefly-dev/core/wool"
)

// stripForwardedIdentity removes every identity field from the metadata, wool's
// own keys and the forwarder-written headers alike. It runs on every request:
// identity is read from the verified credential, never from metadata. The
// authorization and internal-credential fields are retained for verification.
func stripForwardedIdentity(ctx context.Context) context.Context {
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return ctx
	}
	md = md.Copy()
	for _, key := range wool.ContextKeys {
		md.Delete(string(key))
	}
	for _, header := range forwardedIdentityHeaders {
		md.Delete(strings.ToLower(header))
	}
	return metadata.NewIncomingContext(ctx, md)
}

type grpcPolicyAuthorizer struct {
	getMinter func() auth.JWTMinter
	exposure  rpcExposure
}

type rpcExposure uint8

const (
	rpcExposureTenant rpcExposure = iota
	rpcExposureInternal
	// rpcExposureModule is the named module authority endpoint: the internal
	// tier narrowed to business.ModuleAuthorityProcedures, for composed modules.
	rpcExposureModule
)

func newGRPCPolicyAuthorizer(getMinter func() auth.JWTMinter, exposure rpcExposure) *grpcPolicyAuthorizer {
	return &grpcPolicyAuthorizer{
		getMinter: getMinter,
		exposure:  exposure,
	}
}

func grpcAuthInterceptor(getMinter func() auth.JWTMinter, exposure rpcExposure) grpc.UnaryServerInterceptor {
	authorizer := newGRPCPolicyAuthorizer(getMinter, exposure)
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		ctx, err := authorizer.authorize(ctx, info.FullMethod)
		if err != nil {
			return nil, recordPolicyDenial(ctx, info.FullMethod, denialReasonAdmission, err)
		}
		if err := enforceImpersonationPolicy(ctx, info.FullMethod, req); err != nil {
			return nil, recordPolicyDenial(ctx, info.FullMethod, denialReasonImpersonation, err)
		}
		if err := enforceAPIKeyScopePolicy(ctx, info.FullMethod); err != nil {
			return nil, recordPolicyDenial(ctx, info.FullMethod, denialReasonAPIKeyScope, err)
		}
		if err := enforceCentralPolicy(ctx, info.FullMethod); err != nil {
			return nil, recordPolicyDenial(ctx, info.FullMethod, denialReasonCentral, err)
		}
		shadowPolicyCoverage(ctx, info.FullMethod)
		response, err := handler(business.WithModuleEnvelopeRevisionMemo(ctx), req)
		return response, recordPolicyDenial(ctx, info.FullMethod, denialReasonHandler, err)
	}
}

func grpcStreamAuthInterceptor(getMinter func() auth.JWTMinter, exposure rpcExposure) grpc.StreamServerInterceptor {
	authorizer := newGRPCPolicyAuthorizer(getMinter, exposure)
	return func(srv any, stream grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		ctx, err := authorizer.authorize(stream.Context(), info.FullMethod)
		if err != nil {
			return recordPolicyDenial(ctx, info.FullMethod, denialReasonAdmission, err)
		}
		if err := enforceImpersonationPolicy(ctx, info.FullMethod, nil); err != nil {
			return recordPolicyDenial(ctx, info.FullMethod, denialReasonImpersonation, err)
		}
		if err := enforceAPIKeyScopePolicy(ctx, info.FullMethod); err != nil {
			return recordPolicyDenial(ctx, info.FullMethod, denialReasonAPIKeyScope, err)
		}
		if err := enforceCentralPolicy(ctx, info.FullMethod); err != nil {
			return recordPolicyDenial(ctx, info.FullMethod, denialReasonCentral, err)
		}
		shadowPolicyCoverage(ctx, info.FullMethod)
		return recordPolicyDenial(ctx, info.FullMethod, denialReasonHandler,
			handler(srv, &contextServerStream{ServerStream: stream, ctx: ctx}))
	}
}

var (
	coverageCounterOnce sync.Once
	coverageCounter     metric.Int64Counter
	denialCounterOnce   sync.Once
	denialCounter       metric.Int64Counter
)

// The reasons rpcPolicyDeniedCounter is labelled with. A closed set of
// constants, never an error message: the message carries the organization and
// the permission, which would make the label set unbounded and put tenant
// identifiers in a metrics backend. What a denial was is the reason; who it was
// about is the audit log's and the request log's.
const (
	// denialReasonAdmission: authorize refused before any policy gate — an
	// unclassified method, a forwarder-written field named twice, a missing
	// internal/module credential, a missing, invalid or expired bearer.
	denialReasonAdmission = "admission"
	// denialReasonImpersonation: the method is withheld from a session acting
	// as another user.
	denialReasonImpersonation = "impersonation_restricted"
	// denialReasonAPIKeyScope: an API key was presented to a method that
	// accepts none, or whose declared scopes the key does not cover.
	denialReasonAPIKeyScope = "api_key_scope"
	// denialReasonCentral: central admission denied the method's declared
	// org-tenant floor. This is the count that says what flipping
	// RBAC_CENTRAL_ENFORCEMENT to enforce actually refuses.
	denialReasonCentral = "central_admission"
	// denialReasonHandler: the handler's own require* site refused, after
	// admission admitted the call.
	denialReasonHandler = "handler"
)

// isPolicyRefusal reports whether err is a refusal, in either representation
// the same gate produces: a gRPC status on the gRPC path, a connect.Error on
// the Connect path, where some gates are translated before this sees them and
// some (the admission gate) refuse as connect errors in the first place.
// Checking only one of the two would count a refusal on one transport and
// silently drop the identical refusal on the other, which is the failure a
// metric meant for alerting can least afford.
func isPolicyRefusal(err error) bool {
	switch status.Code(err) {
	case codes.PermissionDenied, codes.Unauthenticated:
		return true
	}
	var connectErr *connect.Error
	if errors.As(err, &connectErr) {
		switch connectErr.Code() {
		case connect.CodePermissionDenied, connect.CodeUnauthenticated:
			return true
		}
	}
	return false
}

// rpcPolicyDeniedCounter lazily binds the denial counter, on first use and for
// the same reason as rpcPolicyCoverageCounter: startup installs the real meter
// provider after this package is linked, so an instrument created at init would
// be a permanent no-op. A creation error leaves it nil and recording is skipped
// rather than failing a request — a metric must never be the reason a refusal
// does not reach its caller.
func rpcPolicyDeniedCounter() metric.Int64Counter {
	denialCounterOnce.Do(func() {
		counter, err := otel.Meter("github.com/codefly-dev/module-platform-host/accounts").Int64Counter(
			"saas.accounts.rpc_policy.denied",
			metric.WithDescription("Authorization refusals per RPC, by the gate that refused."),
		)
		if err != nil {
			return
		}
		denialCounter = counter
	})
	return denialCounter
}

// recordPolicyDenial counts err as an authorization refusal attributed to
// reason, and returns err unchanged so a call site stays a one-line wrap of the
// error it already returned. A nil error, and an error that is not a refusal,
// are not counted: the interceptor sees every handler error pass through, and
// counting an Internal or an InvalidArgument here would make the metric a
// general error rate under an authorization name.
//
// Unauthenticated is counted alongside PermissionDenied because the central
// floor returns it for a call carrying no verified database scope, which is a
// refusal of exactly the kind this metric exists to make alertable; leaving it
// out would silently drop that branch.
func recordPolicyDenial(ctx context.Context, fullMethod, reason string, err error) error {
	if err == nil || !isPolicyRefusal(err) {
		return err
	}
	if counter := rpcPolicyDeniedCounter(); counter != nil {
		counter.Add(ctx, 1, metric.WithAttributes(
			attribute.String("method", fullMethod),
			attribute.String("reason", reason),
		))
	}
	return err
}

// rpcPolicyCoverageCounter lazily binds the shadow-coverage counter. It is
// created on first use — after startup has installed the real meter provider —
// so the instrument is not a permanent no-op. A creation error leaves the
// counter nil and shadowPolicyCoverage skips recording rather than failing a
// request.
func rpcPolicyCoverageCounter() metric.Int64Counter {
	coverageCounterOnce.Do(func() {
		counter, err := otel.Meter("github.com/codefly-dev/module-platform-host/accounts").Int64Counter(
			"saas.accounts.rpc_policy.coverage",
			metric.WithDescription("Central authorization coverage classification per admitted RPC call."),
		)
		if err != nil {
			return
		}
		coverageCounter = counter
	})
	return coverageCounter
}

// shadowPolicyCoverage classifies how completely the central interceptor could
// enforce the method's declared policy floor and records the outcome on a
// counter for every admitted call. It changes no admission decision: it is the
// measurement half, and it keeps running now that enforcement is the default,
// because what it measures is the part central admission still cannot reach.
// Every outcome — including ok — is recorded, so a deployment reporting no
// gap/unsupported is provably serving no such traffic rather than running a
// silent instrument. Refusals are counted separately, by
// rpcPolicyDeniedCounter.
//
// Classification is static: it reads only the declared policy and never touches
// the store. An owned-resource method whose org the interceptor can resolve
// (a resolver is registered) classifies as gap rather than unsupported; the
// resolver itself is exercised at the enforce stage, not on this measurement
// path, so a shadowed request stays pure-CPU and the unsupported signal reflects
// only a structurally unresolvable declaration, never a bad input or a store
// blip.
func shadowPolicyCoverage(ctx context.Context, fullMethod string) {
	policy, ok := business.LookupRPCPolicy(fullMethod)
	if !ok {
		return
	}
	counter := rpcPolicyCoverageCounter()
	if counter == nil {
		return
	}
	coverage := business.ClassifyCentralCoverage(policy)
	counter.Add(ctx, 1, metric.WithAttributes(
		attribute.String("method", fullMethod),
		attribute.String("coverage", string(coverage)),
	))
}

// centralEnforcement selects request-time RBAC admission. When true — the
// default — the interceptors deny a call whose declared org-tenant floor the
// caller does not satisfy, as well as recording coverage. When false (shadow
// mode, which a deployment reaches only by naming it in
// RBAC_CENTRAL_ENFORCEMENT) they record coverage and change no admission
// decision. Set once at startup before the servers register their interceptors.
//
// It is initialized to the enforcing value rather than to Go's zero value so
// that the package default and the configured default are the same reading. A
// zero value meaning shadow is what made every test in this package — and every
// caller that reaches an interceptor without going through startup — exercise
// the weaker of the two admissions while the configuration claimed the stricter.
var centralEnforcement = true

// SetCentralEnforcementMode turns request-time central RBAC enforcement on or
// off. Enforce (true) is the default and denies at admission; shadow (false) is
// the explicit opt-out. Call before the gRPC and Connect servers register their
// interceptors.
func SetCentralEnforcementMode(enforce bool) { centralEnforcement = enforce }

// enforceCentralPolicy denies a call whose declared permission the caller does
// not hold, or whose declared org-member/admin tenant they do not satisfy,
// reusing the same helpers the handlers do against the caller's verified
// organization.
//
// Every permission a method declares is enforced here
// (business.CentralPermissionEnforcement), save the few whose handler rule is
// named in business.PermissionDecidedByHandler. The tenant floor is enforced
// only on the subset business.CentralTenantEnforcement admits — methods
// declaring no finer permission, platform-role, MFA, team binding, or
// owned-resource binding — so on that dimension it is never stricter than the
// handler require* site that still runs after it. Everything it does not
// resolve stays with those handler sites. A no-op unless enforce mode is on. Returns a gRPC status error;
// the Connect path translates it.
//
// The equivalence is load-bearing on an invariant enforced elsewhere: this
// function checks the caller's verified (token) organization and never reads the
// request body, yet the handler require* sites gate on req.OrgId. Those two
// agree only because auth.RequireVerifiedDatabaseScope (reached through
// lookupMembership) rejects any request whose org differs from the verified one,
// pinning req.OrgId to the verified org. If that pin is ever removed, checking
// the verified org here stops being equivalent to the handler's req.OrgId check.
// TestScopePinPinsRequestOrgToVerifiedOrg guards the pin.
func enforceCentralPolicy(ctx context.Context, fullMethod string) error {
	if !centralEnforcement {
		return nil
	}
	policy, ok := business.LookupRPCPolicy(fullMethod)
	if !ok {
		return nil
	}
	tenant, enforceTenant := business.CentralTenantEnforcement(policy)
	permissions, enforcePermissions := business.CentralPermissionEnforcement(policy)
	if !enforceTenant && !enforcePermissions {
		return nil
	}
	actorID, err := requireAuth(ctx)
	if err != nil {
		return err
	}
	orgID, _, ok := auth.VerifiedDatabaseIdentity(ctx)
	if !ok {
		// No verified database scope. Surface the exact status the handler
		// require* sites produce for this condition (RequireVerifiedDatabaseScope
		// → ErrVerifiedDatabaseIdentityRequired → Unauthenticated) so enforce mode
		// never returns a different code than the handler would for the same call.
		return membershipLookupStatus("verify central org scope", auth.ErrVerifiedDatabaseIdentityRequired)
	}
	// A declared permission is held in the caller's verified organization or
	// the call is refused: membership alone never stands in for it. The
	// method's tenant, MFA and resource requirements stay with its handler.
	for _, permission := range permissions {
		resource, action, ok := strings.Cut(permission, ":")
		if !ok {
			return status.Errorf(codes.PermissionDenied, "declared permission %q is not resource:action", permission)
		}
		if err := requireOrgPermission(ctx, actorID, orgID, resource, action); err != nil {
			return err
		}
	}
	if !enforceTenant {
		return nil
	}
	if tenant == policyv1.TenantRequirement_TENANT_REQUIREMENT_ORG_ADMIN {
		return requireOrgAdmin(ctx, actorID, orgID)
	}
	return requireOrgMember(ctx, actorID, orgID)
}

// enforceImpersonationPolicy denies a method the descriptor withholds from a
// session acting as another user. It reads auth.ImpersonatedRequest — the one
// predicate the audit stamp and both platform-authority gates already share —
// so "this request is impersonated" has a single answer across the service.
//
// Unlike the central tenant floor this is never shadowed: it only ever narrows
// admission, and it runs at the interceptor so a restricted method is refused
// before its handler can mutate anything. The option defaults open, but the
// lookup does not — an impersonated call whose policy will not resolve is
// denied here rather than left to the caller's ordering against authorize.
//
// req is the request message of a unary call, nil for a stream; only the role
// view gate reads it (enforceRoleViewPolicy).
func enforceImpersonationPolicy(ctx context.Context, fullMethod string, req any) error {
	if !auth.ImpersonatedRequest(ctx) {
		return enforceRoleViewPolicy(ctx, fullMethod, req)
	}
	policy, ok := business.LookupRPCPolicy(fullMethod)
	if !ok {
		return status.Error(codes.PermissionDenied, "RPC is not classified by the authorization policy")
	}
	if business.ImpersonationForbidden(policy) {
		return status.Error(codes.PermissionDenied, "this operation is unavailable to an impersonated session")
	}
	return nil
}

// enforceAPIKeyScopePolicy holds an API key to the scopes the RPC declares.
// The declaration is the method policy's `scopes` list — the API-key ceilings
// the method accepts (METHOD_POLICY.md) — and a key is admitted when one of its
// scopes covers one of them. The rules, all fail-closed:
//
//   - an RPC that declares no scope has not been opened to API keys and
//     refuses every key, whatever it carries, but the host interface's Issue,
//     which holds the key to its scopes in what it issues;
//   - a key with no scopes has no authority anywhere;
//   - an RPC whose policy will not resolve refuses the key.
//
// A session is untouched: its authority is RBAC, which the handlers and the
// central tenant floor enforce. Like the impersonation gate this is never
// shadowed and runs before any handler, so a handler that forgets requireScope
// no longer hands a key its owner's whole authority. Whether the caller is a
// key is the credential kind the perimeter reported, which forwarded admission
// requires on every trusted assertion.
func enforceAPIKeyScopePolicy(ctx context.Context, fullMethod string) error {
	if credentialKindFromContext(ctx) != credentialKindAPIKey {
		return nil
	}
	policy, ok := business.LookupRPCPolicy(fullMethod)
	if !ok {
		return status.Error(codes.PermissionDenied, "RPC is not classified by the authorization policy")
	}
	granted := scopesFromContext(ctx)
	if fullMethod == business.HostIssueMethod {
		// The one operation that holds a key to its scopes itself: what is
		// issued carries the key's scopes within what its owner holds at the
		// solution, and a key whose scopes hold nothing there is refused
		// (issueForStatedCredential). No fixed scope names that, so any
		// scope reaches the handler; a key with none still has no authority.
		if len(granted) == 0 {
			return status.Error(codes.PermissionDenied, "missing_scope: the key carries no scopes")
		}
		return nil
	}
	if len(policy.Scopes) == 0 {
		return status.Error(codes.PermissionDenied, "this operation does not accept API keys")
	}
	for _, required := range policy.Scopes {
		if grantsScope(granted, required) {
			return nil
		}
	}
	return status.Errorf(codes.PermissionDenied, "missing_scope: %s", strings.Join(policy.Scopes, " or "))
}

type contextServerStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (stream *contextServerStream) Context() context.Context { return stream.ctx }

func (i *grpcPolicyAuthorizer) authorize(ctx context.Context, fullMethod string) (context.Context, error) {
	md, _ := metadata.FromIncomingContext(ctx)
	// What the gateway credential vouches for is the gateway's own knowledge
	// (the public origin, the workload that presented a module mint, the
	// installation its entitlement check admitted) and never who is calling:
	// see the Connect half, which this mirrors.
	trustedForwarded := singleValidGatewayToken(md.Get("x-codefly-gateway-token"))
	// The same unprovable claim over gRPC metadata, refused in the same place
	// and for the same reasons as the Connect half (see
	// errSolutionAttestationNotDelivered and the comment beside the Connect
	// refusal).
	if trustedForwarded && solutionIdentityAssertedMD(md) {
		return ctx, status.Error(codes.PermissionDenied, errSolutionAttestationNotDelivered.Error())
	}
	if trustedForwarded && forwardedIdentityAmbiguous(md.Get) {
		return ctx, status.Error(codes.PermissionDenied, "forwarded identity is ambiguous")
	}
	forwardedPublicOrigin := firstMetadataValue(md, "x-codefly-public-origin")
	presenter, admittedInstallation := "", ""
	if trustedForwarded {
		presenter = firstMetadataValue(md, "x-codefly-workload-presenter")
		admittedInstallation = firstMetadataValue(md, strings.ToLower(installationHeader))
	}
	// Every identity field goes, whoever sent it and on every exposure: none
	// is read below, and a handler reading metadata must not find one either.
	ctx = stripForwardedIdentity(ctx)
	md, _ = metadata.FromIncomingContext(ctx)
	if trustedForwarded && forwardedPublicOrigin != "" {
		var err error
		ctx, err = auth.WithVerifiedPublicOrigin(ctx, forwardedPublicOrigin)
		if err != nil {
			// The reason names the forwarded and configured origins; the caller
			// keeps the generic answer.
			wool.Get(ctx).In("grpcPolicyInterceptor").Warn("trusted public origin refused", wool.ErrField(err))
			return ctx, status.Error(codes.PermissionDenied, "invalid trusted public origin")
		}
	}
	if presenter != "" {
		if _, err := business.ParseKubernetesSPIFFEID(presenter); err != nil {
			return ctx, status.Error(codes.PermissionDenied, "invalid trusted workload presenter")
		}
		ctx = business.WithVerifiedWorkloadPresenter(ctx, presenter)
	}
	// Gateway credentials prove trust at this adapter boundary; application
	// handlers must not receive or reuse the raw capabilities.
	md = md.Copy()
	md.Delete("x-codefly-gateway-token")
	md.Delete("x-codefly-public-origin")
	ctx = metadata.NewIncomingContext(ctx, md)
	policy, classified := business.LookupRPCPolicy(fullMethod)
	if !classified {
		return ctx, status.Error(codes.PermissionDenied, "RPC is not classified by the authorization policy")
	}
	if i.exposure == rpcExposureModule {
		if policy.Tier != business.RPCPolicyInternal || !business.IsModuleAuthorityProcedure(fullMethod) {
			return ctx, status.Error(codes.PermissionDenied, "RPC is not exposed on the module authority endpoint")
		}
		// Default deny: every method served here requires the calling module's
		// own Work Context, verified before any handler runs, so a method that
		// forgets to identify its caller is still never served open. The one
		// exception is the explicit allowlist of workload mints, which prove the
		// module from the workload credential the request carries. The handler
		// then holds the module to its grant. No shared perimeter credential is
		// asked: a token every workload holds names no module.
		if business.ModuleAuthorityAuthenticatesInRequest(fullMethod) {
			return ctx, nil
		}
		if _, err := moduleCaller(ctx); err != nil {
			st := status.Convert(err)
			return ctx, status.Errorf(st.Code(), "the module authority endpoint answers only an authenticated module: %s", st.Message())
		}
		return ctx, nil
	}
	if i.exposure == rpcExposureInternal {
		if policy.Tier != business.RPCPolicyInternal {
			return ctx, status.Error(codes.PermissionDenied, "tenant RPC is not exposed on the internal listener")
		}
		// The internal credential admits a service to the internal tier. It
		// names no user: the identity fields were removed above, and each of
		// these procedures is told its subject in the request it is sent.
		if !validInternalToken(firstMetadataValue(md, "x-codefly-internal-token")) {
			return ctx, status.Error(codes.PermissionDenied, "internal service credential required")
		}
		return ctx, nil
	}

	if policy.Tier == business.RPCPolicyInternal {
		return ctx, status.Error(codes.PermissionDenied, "internal RPC is not exposed on the tenant listener")
	}
	if policy.Tier == business.RPCPolicyPublic {
		return ctx, nil
	}
	if business.ShapeAuthenticated(fullMethod) && len(md.Get("authorization")) == 0 {
		// A call carrying no credential at all: the request's shape
		// authenticates (business.ShapeAuthenticated). A bearer is verified as
		// on every other method.
		return ctx, nil
	}

	var minter auth.JWTMinter
	if i.getMinter != nil {
		minter = i.getMinter()
	}
	var token string
	if values := md.Get("authorization"); len(values) > 0 {
		token, _ = strings.CutPrefix(values[0], "Bearer ")
	}
	ctx, err := authenticatePresentedCredential(ctx, minter, token, fullMethod, "grpcPolicyInterceptor")
	if err != nil {
		return ctx, err
	}
	return auth.WithVerifiedInstallation(ctx, admittedInstallation), nil
}

func firstMetadataValue(md metadata.MD, key string) string {
	if values := md.Get(key); len(values) > 0 {
		return values[0]
	}
	return ""
}

// solutionIdentityAssertedMD is the gRPC-metadata half of
// solutionIdentityAsserted. Metadata keys are lowercase on the wire.
func solutionIdentityAssertedMD(md metadata.MD) bool {
	return firstMetadataValue(md, strings.ToLower(solutionIdentityHeader)) != "" ||
		firstMetadataValue(md, strings.ToLower(solutionPublisherHeader)) != ""
}

// stampRequestIdentity is the single projection every transport shares. The
// effective subject — not the real actor — becomes the wool principal and the
// verified database scope, so tenant membership, scoped roles and RLS all
// resolve for the user the request is acting as. The real actor travels with
// the typed identity for audit and for the platform-authority gates.
func stampRequestIdentity(ctx context.Context, identity auth.RequestIdentity, assurance auth.Assurance) context.Context {
	subject := identity.EffectiveSubjectID()
	orgID := identity.OrgID.String()
	// WithVerifiedDatabaseIdentity binds wool's organization as well as the
	// database scope, so every verified door carries it — a delegated read, a
	// module parent and the work-context authority all install a verified
	// identity without passing through this transport.
	//
	// The user id is still stamped HERE, unconditionally, because the two have
	// different availability: database scope needs BOTH uuids and that function
	// binds nothing without them, while a verified user who has not selected an
	// organization yet is an ordinary request whose logs and rate-limit key
	// should still name them.
	ctx = auth.WithVerifiedDatabaseIdentity(ctx, subject, orgID)
	ctx = context.WithValue(ctx, wool.UserIDKey, subject)
	ctx = context.WithValue(ctx, wool.UserAuthIDKey, subject)
	ctx = auth.WithVerifiedRequestIdentity(ctx, identity)
	ctx = auth.WithVerifiedActor(ctx, identity.Delegation)
	ctx = auth.WithVerifiedSessionID(ctx, identity.SessionID)
	return auth.WithAssurance(ctx, assurance)
}

// stampVerifiedIdentity projects an ordinary, non-impersonated principal, where
// the real actor and the effective subject are the same user.
func stampVerifiedIdentity(ctx context.Context, userID, orgID string, assurance auth.Assurance) context.Context {
	return stampRequestIdentity(ctx, auth.OrdinaryRequestIdentity(userID, orgID), assurance)
}

func validInternalToken(candidate string) bool {
	if candidate == "" {
		return false
	}
	if constantTimeTokenMatch(candidate, internalToken) {
		return true
	}
	for _, token := range rotationInternalTokens {
		if constantTimeTokenMatch(candidate, token) {
			return true
		}
	}
	return false
}

// validGatewayToken reports whether candidate is the current or, during a
// rotation, the previous gateway credential, as of now.
func validGatewayToken(candidate string) bool {
	return validGatewayTokenAt(candidate, time.Now())
}

// validGatewayTokenAt is validGatewayToken at the instant now. Both comparisons
// always run, each in constant time over the token's content; an unset slot
// never matches. The previous credential matches only while now is before its
// expiry; that test does not read the candidate, so it adds no timing signal
// about the token's content.
func validGatewayTokenAt(candidate string, now time.Time) bool {
	if candidate == "" {
		return false
	}
	current := constantTimeTokenMatch(candidate, gatewayToken)
	previous := constantTimeTokenMatch(candidate, previousGatewayToken)
	previousOpen := now.Before(previousGatewayTokenExpiresAt)
	return current || (previous && previousOpen)
}

// constantTimeTokenMatch reports whether candidate equals expected without a
// content-dependent timing signal. An unset (empty) expected never matches.
func constantTimeTokenMatch(candidate, expected string) bool {
	if expected == "" || len(candidate) != len(expected) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(candidate), []byte(expected)) == 1
}

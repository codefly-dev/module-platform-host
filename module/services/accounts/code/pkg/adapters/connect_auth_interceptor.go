package adapters

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"connectrpc.com/connect"
	"github.com/grpc-ecosystem/grpc-gateway/v2/runtime"
	"google.golang.org/grpc/status"

	"accounts/pkg/auth"
	"accounts/pkg/business"

	"github.com/codefly-dev/core/wool"
)

// forwardedIdentityHeaders are the identity headers a forwarder may write
// beside a request. None is ever read as identity: every transport removes
// them before policy admission and handler execution, with or without the
// gateway credential, and establishes the caller from the credential the
// request presented (authenticatePresentedCredential). The two entries the
// gateway credential still vouches for are named where they are read: the
// workload presenter and the admitted installation.
var forwardedIdentityHeaders = []string{
	"X-User-Id", "X-Org-Id", "X-Org-Role", "X-Platform-Role", "X-Roles",
	"X-Scoped-Roles", "X-Scoped-Roles-Truncated", "X-Auth-Id", "X-User-Email", "X-User-Name", "X-Session-Id",
	"X-Acting-As-User-Id", "X-Act", "X-Scopes", "X-Credential-Kind", "X-MFA-Satisfied",
	"X-Authentication-Methods", "X-Auth-Time", "X-Assurance-Level", "X-MFA-Verified-At",
	"X-Client-Id",
	"X-Codefly-Workload-Presenter",
	// Which registered solution a Work Context mint is for, and the publisher
	// its credential named (issue #1015). Neither names a person, but together
	// they select the runtime boundary the capability is sealed under. Nothing
	// on this host can prove either, so a request asserting one under the
	// gateway credential is refused (errSolutionAttestationNotDelivered) and
	// any other has it removed.
	"X-Codefly-Solution-Id",
	"X-Codefly-Solution-Publisher",
	// The resource a credential is confined to, and the installation the
	// perimeter admitted the request under. Together they are the ceiling a
	// resource-confined Work Context mint is held to (pkg/auth's
	// resource_confinement.go carries the whole argument).
	//
	// The resource is never read from this header: it is the audience the
	// presented token itself names, verified with its signature. The
	// installation is in no credential, so it is the one value here still
	// taken from the gateway, under the gateway credential, and only beside a
	// credential that verified. Both names stay on this list so they are
	// removed from every request and refused when sent twice.
	resourceConfinementHeader,
	installationHeader,
}

const publicOriginHeader = "X-Codefly-Public-Origin"

// resourceConfinementHeader and installationHeader MUST stay byte-identical to
// the gateway's own constants (`gateway.go`, lowercased). The strip
// canonicalises its argument, so a near-miss spelling deletes a header nobody
// sends and leaves the real one in place, reporting no error at all — the exact
// shape of the `x-codefly-solution-identity` defect recorded beside those
// constants. A contract test in module/tools holds the two spellings together.
const (
	resourceConfinementHeader = "X-Codefly-Resource"
	installationHeader        = "X-Codefly-Installation-Id"
)

// errSolutionAttestationNotDelivered refuses a request that asserts a solution
// identity. Nothing on this host can prove such a claim: the gateway stamps
// neither header, and the attestation that would replace the deleted
// registration credential is not delivered yet. Named rather than generic so a
// composed solution's runtime reads why it cannot mint, instead of discovering
// that it silently received a capability for something else.
var errSolutionAttestationNotDelivered = errors.New(
	"solution attestation is not delivered on this host: a solution-scoped Work Context requires the delivered workload-certificate attestation at the mint hop, which is blocked on the core workcontext cutover (the Seals/Revisions sources both entrypoints require, and the JSON-versus-deterministic-protobuf token encoding)",
)

// solutionIdentityAsserted reports whether a request claims a solution identity
// at all. Either header alone is a claim: the publisher without the id still
// asserts something this host cannot prove, and refusing only the pair would
// make the refusal depend on how completely a caller lied.
func solutionIdentityAsserted(headers http.Header) bool {
	return headers.Get(solutionIdentityHeader) != "" || headers.Get(solutionPublisherHeader) != ""
}

// restIdentityHeaderMatcher forwards the caller's bearer credential across the
// REST transcoding hop into gRPC metadata, so a request that arrives over REST
// is verified by this interceptor exactly as a direct Connect or gRPC request
// is: the acting-as subject, the session and the assurance evidence are all
// claims of that one credential.
//
// No identity header crosses: none is read on the other side. The one
// forwarder-written value that does cross is the installation the gateway
// admitted a resource-confined credential under, which the interceptor accepts
// only beside the gateway credential.
//
// grpc-gateway's default matcher also forwards any Grpc-Metadata-<name> header
// as metadata <name>, which would let a caller add a second
// x-codefly-installation-id (or x-codefly-public-origin, ...) beside the one
// the gateway stamped, on a request that genuinely carries the gateway token —
// and the value the interceptor reads first would then be whichever the
// transcoder happened to place first. Nothing on this REST surface is meant to
// receive caller-chosen metadata, so every prefixed spelling is declined.
func restIdentityHeaderMatcher(header string) (string, bool) {
	if hasGRPCMetadataPrefix(header) {
		return "", false
	}
	if strings.EqualFold(header, workContextHeader) || strings.EqualFold(header, "X-Codefly-Effect-Id") {
		return strings.ToLower(header), true
	}
	if strings.EqualFold(header, "Authorization") {
		return "authorization", true
	}
	if strings.EqualFold(header, installationHeader) {
		return strings.ToLower(installationHeader), true
	}
	for _, forwarded := range forwardedIdentityHeaders {
		if strings.EqualFold(header, forwarded) {
			return "", false
		}
	}
	return runtime.DefaultHeaderMatcher(header)
}

func hasGRPCMetadataPrefix(header string) bool {
	prefix := runtime.MetadataHeaderPrefix
	return len(header) >= len(prefix) && strings.EqualFold(header[:len(prefix)], prefix)
}

// forwardedIdentityAmbiguous reports whether a request the gateway forwarded
// names a forwarder-written field, or the public origin, more than once. The
// gateway stamps exactly one value per field; a second one reached the request
// some other way, and reading either index would let that path choose the
// value. values looks a field up by its header name on either transport.
func forwardedIdentityAmbiguous(values func(name string) []string) bool {
	for _, header := range forwardedIdentityHeaders {
		if len(values(header)) > 1 {
			return true
		}
	}
	return len(values(publicOriginHeader)) > 1
}

// singleValidGatewayToken is the test every transport shares for the gateway
// credential: exactly one, and it matches. Two are not one assertion. It proves
// the gateway forwarded the request, which admits the gateway's own facts
// (public origin, admitted installation, workload presenter) and no identity.
func singleValidGatewayToken(values []string) bool {
	return len(values) == 1 && validGatewayToken(values[0])
}

type connectPolicyInterceptor struct {
	getMinter func() auth.JWTMinter
}

// connectAuthInterceptor enforces the descriptor-derived policy for unary and
// streaming Connect handlers. Unknown methods are denied, public methods pass,
// internal methods are denied because Connect is tenant-facing, and every
// other tier requires a verified user identity.
func connectAuthInterceptor(getMinter func() auth.JWTMinter) connect.Interceptor {
	return &connectPolicyInterceptor{
		getMinter: getMinter,
	}
}

func (i *connectPolicyInterceptor) WrapUnary(next connect.UnaryFunc) connect.UnaryFunc {
	return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
		procedure := req.Spec().Procedure
		ctx, err := i.authorize(ctx, procedure, req.Header())
		if err != nil {
			return nil, recordPolicyDenial(ctx, procedure, denialReasonAdmission, err)
		}
		if err := enforceImpersonationPolicy(ctx, procedure, req.Any()); err != nil {
			return nil, translateGRPCError(recordPolicyDenial(ctx, procedure, denialReasonImpersonation, err))
		}
		if err := enforceAPIKeyScopePolicy(ctx, procedure); err != nil {
			return nil, translateGRPCError(recordPolicyDenial(ctx, procedure, denialReasonAPIKeyScope, err))
		}
		if err := enforceCentralPolicy(ctx, procedure); err != nil {
			return nil, translateGRPCError(recordPolicyDenial(ctx, procedure, denialReasonCentral, err))
		}
		shadowPolicyCoverage(ctx, procedure)
		// One committed module-envelope revision read per unary request,
		// however many module authority decisions the handler makes.
		response, err := next(business.WithModuleEnvelopeRevisionMemo(ctx), req)
		return response, recordPolicyDenial(ctx, procedure, denialReasonHandler, err)
	}
}

func (i *connectPolicyInterceptor) WrapStreamingClient(next connect.StreamingClientFunc) connect.StreamingClientFunc {
	return next
}

func (i *connectPolicyInterceptor) WrapStreamingHandler(next connect.StreamingHandlerFunc) connect.StreamingHandlerFunc {
	return func(ctx context.Context, conn connect.StreamingHandlerConn) error {
		procedure := conn.Spec().Procedure
		ctx, err := i.authorize(ctx, procedure, conn.RequestHeader())
		if err != nil {
			return recordPolicyDenial(ctx, procedure, denialReasonAdmission, err)
		}
		if err := enforceImpersonationPolicy(ctx, procedure, nil); err != nil {
			return translateGRPCError(recordPolicyDenial(ctx, procedure, denialReasonImpersonation, err))
		}
		if err := enforceAPIKeyScopePolicy(ctx, procedure); err != nil {
			return translateGRPCError(recordPolicyDenial(ctx, procedure, denialReasonAPIKeyScope, err))
		}
		if err := enforceCentralPolicy(ctx, procedure); err != nil {
			return translateGRPCError(recordPolicyDenial(ctx, procedure, denialReasonCentral, err))
		}
		shadowPolicyCoverage(ctx, procedure)
		return recordPolicyDenial(ctx, procedure, denialReasonHandler, next(ctx, conn))
	}
}

func (i *connectPolicyInterceptor) authorize(ctx context.Context, procedure string, headers http.Header) (context.Context, error) {
	// The gateway credential vouches for three things the gateway alone knows
	// and no credential of the caller's carries: the browser origin, the
	// installation its entitlement check admitted a resource-confined
	// credential under, and (on gRPC) the workload that presented a module
	// mint. It vouches for no identity: who is calling is read only from the
	// credential the caller presented (authenticatePresentedCredential).
	trustedForwarded := singleValidGatewayToken(headers.Values("X-Codefly-Gateway-Token"))
	if trustedForwarded && forwardedIdentityAmbiguous(headers.Values) {
		return ctx, connect.NewError(connect.CodePermissionDenied, errors.New("forwarded identity is ambiguous"))
	}
	// Refused here by name, so a miswired runtime reads why it cannot mint.
	//
	// Scoped to a trusted forward because that is the only way it can arrive
	// and be believed: without a valid gateway token these headers are deleted
	// a few lines below, which is the right answer for an anonymous prober.
	if trustedForwarded && solutionIdentityAsserted(headers) {
		return ctx, connect.NewError(connect.CodePermissionDenied, errSolutionAttestationNotDelivered)
	}
	forwardedPublicOrigin := headers.Get(publicOriginHeader)
	admittedInstallation := ""
	if trustedForwarded {
		admittedInstallation = headers.Get(installationHeader)
	}
	// Every identity header goes, whoever sent it: none is read below, and a
	// handler must not find one either (connectCtx copies headers to metadata).
	for _, header := range forwardedIdentityHeaders {
		headers.Del(header)
	}
	headers.Del("X-Codefly-Gateway-Token")
	headers.Del(publicOriginHeader)
	if trustedForwarded && forwardedPublicOrigin != "" {
		var err error
		ctx, err = auth.WithVerifiedPublicOrigin(ctx, forwardedPublicOrigin)
		if err != nil {
			// The reason names the forwarded and configured origins; the caller
			// keeps the generic answer.
			wool.Get(ctx).In("connectPolicyInterceptor").Warn("trusted public origin refused", wool.ErrField(err))
			return ctx, connect.NewError(connect.CodePermissionDenied, errors.New("invalid trusted public origin"))
		}
	}

	policy, classified := business.LookupRPCPolicy(procedure)
	if !classified {
		return ctx, connect.NewError(connect.CodePermissionDenied, errors.New("RPC is not classified by the authorization policy"))
	}
	if policy.Tier == business.RPCPolicyPublic {
		return ctx, nil
	}
	if policy.Tier == business.RPCPolicyInternal {
		return ctx, connect.NewError(connect.CodePermissionDenied, errors.New("internal RPC is not exposed on the tenant listener"))
	}

	if sourceOperationProcedure(procedure) && len(headers.Values(workContextHeader)) != 0 {
		return authenticateSourceOperationContext(ctx, headers)
	}
	if directoryProcedure(procedure) && len(headers.Values(workContextHeader)) != 0 {
		return authenticateOwnerWorkContext(ctx, headers, business.DirectoryAudience, "directory")
	}
	if business.ShapeAuthenticated(procedure) && headers.Get("Authorization") == "" {
		// A call carrying no credential at all: the request's shape
		// authenticates (business.ShapeAuthenticated). A bearer is verified as
		// on every other method.
		return ctx, nil
	}
	var minter auth.JWTMinter
	if i.getMinter != nil {
		minter = i.getMinter()
	}
	token, ok := strings.CutPrefix(headers.Get("Authorization"), "Bearer ")
	if !ok {
		token = ""
	}
	ctx, err := authenticatePresentedCredential(ctx, minter, token, procedure, "connectPolicyInterceptor")
	if err != nil {
		st := status.Convert(err)
		return ctx, connect.NewError(connect.Code(st.Code()), errors.New(st.Message()))
	}
	return auth.WithVerifiedInstallation(ctx, admittedInstallation), nil
}

// solutionIdentityHeader and solutionPublisherHeader are the registered
// solution and its publisher, both proved by the gateway from the solution's
// signed, solution-bound registration credential. Only the Work Context mint
// reads them, and only from a trusted forwarder.
const (
	solutionIdentityHeader  = "X-Codefly-Solution-Id"
	solutionPublisherHeader = "X-Codefly-Solution-Publisher"
)

package adapters

import (
	"context"
	"errors"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/codefly-dev/core/wool"

	"accounts/pkg/auth"
	"accounts/pkg/business"
	gen "accounts/pkg/gen/saas/accounts/v1"
)

// A request is a signed-in caller only through a credential this service
// verifies itself: this host's own signed access token, or an API key this
// service issued and looks up. Nothing a forwarder writes beside the request
// (X-User-Id, X-Org-Id, X-Scopes, X-Credential-Kind and the rest of
// forwardedIdentityHeaders) is read as identity on any transport, whatever
// shared credential arrives with it. authenticatePresentedCredential is the one
// place every transport establishes who is calling.

// apiKeyPrefix marks a bearer as an API key (business.CreateAPIKey mints
// `cfly_sk_<env>_<random>`). A signed access token never starts with it.
const apiKeyPrefix = "cfly_sk_"

// resourceConfinedProcedures are the only procedures a token bound to a
// resource (RFC 8707: a second audience beside this host's own) is admitted
// at. Each holds what it issues to the consumer the resource names: the
// delegation mint (holdConfinedMintToItsConsumer) and the authority's Issue
// (issueForStatedCredential). Everywhere else such a token would act as the
// person's whole session, which is what the confinement exists to prevent, so
// it is refused. The gateway refuses the same set (isWorkContextMintPath and
// its solution routes); this is the same rule on the side that verifies.
var resourceConfinedProcedures = map[string]bool{
	"/saas.accounts.v1.WorkContextService/StartTask": true,
	business.HostIssueMethod:                         true,
}

// validatePresentedAPIKey looks a presented API key up. A variable so a test
// without a store states what a key resolves to; production is the store.
var validatePresentedAPIKey = func(ctx context.Context, key string) (*gen.ValidateAPIKeyResponse, error) {
	if service == nil {
		return nil, errors.New("no service validates API keys")
	}
	return service.ValidateAPIKey(ctx, key)
}

// authenticatePresentedCredential verifies the bearer a request presented and
// stamps the identity it proves. procedure is the RPC being called, empty for
// a route that is not one. The error is a gRPC status: Unauthenticated when
// there is no credential or it does not verify, Unavailable when the question
// could not be answered (the revocation list or the key store is down).
func authenticatePresentedCredential(ctx context.Context, minter auth.JWTMinter, token, procedure, component string) (context.Context, error) {
	if token == "" {
		return ctx, status.Error(codes.Unauthenticated, "authentication required")
	}
	if strings.HasPrefix(token, apiKeyPrefix) {
		return authenticatePresentedAPIKey(ctx, token, component)
	}
	if minter == nil {
		return ctx, status.Error(codes.Unauthenticated, "authentication required")
	}
	identity, err := minter.VerifyAccess(token)
	if err != nil {
		if errors.Is(err, auth.ErrRevocationUnavailable) {
			wool.Get(ctx).In(component).Warn("revocation list unavailable, denying (fail-closed)", wool.ErrField(err))
			return ctx, status.Error(codes.Unavailable, authorizationUnavailableMessage)
		}
		wool.Get(ctx).In(component).Debug("VerifyAccess failed", wool.ErrField(err))
		return ctx, status.Error(codes.Unauthenticated, "invalid or expired access token")
	}
	if identity == nil {
		return ctx, status.Error(codes.Unauthenticated, "invalid or expired access token")
	}
	if identity.Resource != "" && !resourceConfinedProcedures[procedure] {
		return ctx, status.Error(codes.Unauthenticated, "the token presented was issued for a different resource than this endpoint")
	}
	ctx = stampRequestIdentity(ctx, auth.RequestIdentityOf(identity), identity.Assurance())
	ctx = withScopedRoles(ctx, identity.ScopedRoles)
	ctx = withScopedRolesTruncated(ctx, identity.ScopedRolesTruncated)
	// The resource the token itself names, read from its signed audience. Empty
	// for an ordinary session, which records no confinement.
	ctx = auth.WithVerifiedResourceConfinement(ctx, identity.Resource)
	// A verified access token is an interactive session by construction: an API
	// key is never exchanged for one.
	return withCredentialKind(ctx, credentialKindSession), nil
}

// authenticatePresentedAPIKey resolves a presented API key to the person it
// acts as, in the organization it was created in, held to its own scopes. The
// key carries no session, no assurance evidence and no scoped roles: its
// authority is its scope list (enforceAPIKeyScopePolicy).
func authenticatePresentedAPIKey(ctx context.Context, key, component string) (context.Context, error) {
	resolved, err := validatePresentedAPIKey(ctx, key)
	if err != nil {
		wool.Get(ctx).In(component).Warn("API key validation unavailable, denying (fail-closed)", wool.ErrField(err))
		return ctx, status.Error(codes.Unavailable, authorizationUnavailableMessage)
	}
	if !resolved.GetValid() || resolved.GetUserId() == "" {
		return ctx, status.Error(codes.Unauthenticated, "invalid api key")
	}
	ctx = stampVerifiedIdentity(ctx, resolved.GetUserId(), resolved.GetOrganizationId(), auth.Assurance{})
	ctx = withScopes(ctx, resolved.GetScopes())
	return withCredentialKind(ctx, credentialKindAPIKey), nil
}

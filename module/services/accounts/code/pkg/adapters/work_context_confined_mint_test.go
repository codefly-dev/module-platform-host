package adapters

// A MINT MADE WITH A RESOURCE-CONFINED CREDENTIAL is held to the consumer that
// credential was delivered to (register finding SA-F-MCPAUD, round 3;
// holdConfinedMintToItsConsumer carries the rule).
//
// These run the WHOLE procedure, not the helper, because every refusal has to
// land before anything is signed and because the rule composes with the mint's
// other gates — the audience vocabulary, the boundary collision check, the
// viewer's own authority. A test of the helper alone could not tell a refusal
// from a refusal that arrives too late.
//
// The counterpart is the perimeter's: it is the gateway that resolves which
// installation a resource's consumer is installed as, and the gateway's own
// tests prove the two headers below are stamped from a verified credential and
// stripped from caller input.

import (
	"context"
	"net/http"
	"testing"

	"connectrpc.com/connect"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	accountsauth "accounts/pkg/auth"
	"accounts/pkg/business"
	gen "accounts/pkg/gen/saas/accounts/v1"
)

const (
	confinedInstallation = "019f6bf7-7777-7777-8777-777777777771"
	confinedConsumerID   = "019f6bf7-8888-7888-8888-888888888881"
	confinedResource     = "https://host.example.com/api/solutions/example/proxy/mcp"
)

// confinedConsumer is the installation's agent and its two lists, which narrow
// what the consumer declares (declaredConsumption): `documents` only, evidence
// only. The declaration is the ceiling; these may only take from it.
func confinedConsumer() *business.InstallationAuthorityFacts {
	return &business.InstallationAuthorityFacts{
		OwnerPrincipalID: renewActorID,
		Actor: &business.Principal{
			ID:               confinedConsumerID,
			Kind:             "agent",
			AgentIdentifier:  "acme/example:1.0.0",
			AllowedAudiences: []string{"documents"},
			AllowedScopes:    []string{"evidence"},
		},
		OrganizationRevision: 12,
	}
}

// confinedCallerContext is the request the perimeter admitted: the viewer's
// identity, the resource their credential is confined to, and the installation
// that admitted it.
// confinedMintRequest is boundaryMintRequest with a Task named, which an
// ordinary (non-solution-scoped) mint requires: the host assigns a boundary only
// to a solution's own credential, and a viewer-owned Task names its own.
func confinedMintRequest(audience string) *gen.StartTaskWorkContextRequest {
	request := boundaryMintRequest(audience)
	request.TaskId = uuid.Must(uuid.NewV7()).String()
	return request
}

func confinedCallerContext(resource, installation string) context.Context {
	ctx := accountsauth.WithVerifiedResourceConfinement(boundaryCaller(), resource)
	return accountsauth.WithVerifiedInstallation(ctx, installation)
}

// withConfiguredOrigin pins the origin the resource indicator must name, the way
// a deployment pins it. Without it a confined mint refuses for a reason that has
// nothing to do with what these tests are about, which is itself asserted below.
func withConfiguredOrigin(t *testing.T) {
	t.Helper()
	previous, _ := accountsauth.ConfiguredPublicOrigin()
	require.NoError(t, accountsauth.SetConfiguredPublicOrigin("https://host.example.com"))
	t.Cleanup(func() { _ = accountsauth.SetConfiguredPublicOrigin(previous) })
}

func newConfinedMintServer(t *testing.T) *WorkContextAuthorityServer {
	t.Helper()
	server, authority := newSolutionBoundaryServer(t)
	authority.installationFcts = confinedConsumer()
	return server
}

// The consumer's own work: the audience its installation declares, a scope its
// agent is granted, in its own organization. Admitted.
func TestConfinedMintIsIssuedInsideItsConsumersCeiling(t *testing.T) {
	confinedConsumerService(t)
	withConfiguredOrigin(t)
	server := newConfinedMintServer(t)

	issued, err := server.StartTask(
		confinedCallerContext(confinedResource, confinedInstallation),
		confinedMintRequest("documents"))

	require.NoError(t, err)
	require.NotEmpty(t, issued.GetToken())
}

// The three refusals, each on its own, with everything else held equal.
func TestConfinedMintIsRefusedOutsideItsConsumersCeiling(t *testing.T) {
	for name, probe := range map[string]struct {
		request      func() *gen.StartTaskWorkContextRequest
		ctx          func() context.Context
		expectedCode codes.Code
		expectedText string
	}{
		// 1. ANOTHER ORGANIZATION. The viewer may well be a member of it —
		// requireOrgMember would pass — but the installation the perimeter
		// checked is in the organization the credential names.
		"another organization": {
			request: func() *gen.StartTaskWorkContextRequest {
				req := confinedMintRequest("documents")
				req.OrgId = uuid.Must(uuid.NewV7()).String()
				return req
			},
			expectedCode: codes.PermissionDenied,
			expectedText: "that credential's own organization",
		},
		// 2. AN AUDIENCE THE CONSUMER DOES NOT DECLARE. `example` is in the
		// host's vocabulary — a declared module prefix — so the vocabulary gate
		// admits it and only the consumer's declaration refuses it.
		"an audience the consumer does not declare": {
			request:      func() *gen.StartTaskWorkContextRequest { return confinedMintRequest("example") },
			expectedCode: codes.PermissionDenied,
			expectedText: "is not a module the consumer",
		},
		// 3. A SCOPE THE CONSUMER DOES NOT DECLARE AT THAT MODULE.
		"a scope the consumer does not declare": {
			request: func() *gen.StartTaskWorkContextRequest {
				req := confinedMintRequest("documents")
				req.AuthorityScopes = []*gen.WorkContextScope{{
					ResourceKind: "billing", Actions: []string{"write"},
				}}
				return req
			},
			expectedCode: codes.PermissionDenied,
			expectedText: "outside what the consumer",
		},
		// A confinement the perimeter admitted without naming an installation.
		// Nothing produces it, and a mint is not issued on a ceiling nobody can
		// be held to.
		"no installation to be held to": {
			request: func() *gen.StartTaskWorkContextRequest { return confinedMintRequest("documents") },
			ctx: func() context.Context {
				return accountsauth.WithVerifiedResourceConfinement(boundaryCaller(), confinedResource)
			},
			expectedCode: codes.FailedPrecondition,
			expectedText: "no consented ceiling",
		},
		// A resource this host does not issue. The confinement is unaccountable,
		// so it refuses rather than passing through unread.
		"a resource this host does not issue": {
			request: func() *gen.StartTaskWorkContextRequest { return confinedMintRequest("documents") },
			ctx: func() context.Context {
				return confinedCallerContext("https://elsewhere.example/api/solutions/example/proxy/mcp", confinedInstallation)
			},
			expectedCode: codes.PermissionDenied,
			expectedText: "does not issue",
		},
	} {
		t.Run(name, func(t *testing.T) {
			confinedConsumerService(t)
			withConfiguredOrigin(t)
			server := newConfinedMintServer(t)
			ctx := confinedCallerContext(confinedResource, confinedInstallation)
			if probe.ctx != nil {
				ctx = probe.ctx()
			}

			issued, err := server.StartTask(ctx, probe.request())

			require.Error(t, err, "nothing may be signed for %s", name)
			require.Nil(t, issued)
			require.Equal(t, probe.expectedCode, status.Code(err))
			require.Contains(t, err.Error(), probe.expectedText)
		})
	}
}

// THE CONTROLS. Without them every refusal above would also be produced by a
// mint that refused everything.
//
// An UNCONFINED request — every other request this service serves — reaches the
// viewer's own authority and is bounded by it alone: the same audience and the
// same scope the consumer's ceiling refuses above are issued here, so the
// refusals are about the confinement and not about the mint.
func TestAnUnconfinedMintIsNotHeldToAnyConsumer(t *testing.T) {
	confinedConsumerService(t)
	withConfiguredOrigin(t)
	server := newConfinedMintServer(t)

	request := confinedMintRequest("example")
	request.AuthorityScopes = []*gen.WorkContextScope{{
		ResourceKind: "billing", Actions: []string{"write"},
	}}
	issued, err := server.StartTask(boundaryCaller(), request)

	require.NoError(t, err)
	require.NotEmpty(t, issued.GetToken())
}

// A deployment with no configured origin cannot say what a resource identifier
// IS, so it cannot account for one. It refuses the confined mint, and says which
// of the two refusals it is — an operator fixes a configuration, a client
// re-authorizes.
func TestConfinedMintRefusesWithNoConfiguredOrigin(t *testing.T) {
	confinedConsumerService(t)
	previous, _ := accountsauth.ConfiguredPublicOrigin()
	require.NoError(t, accountsauth.SetConfiguredPublicOrigin(""))
	t.Cleanup(func() { _ = accountsauth.SetConfiguredPublicOrigin(previous) })
	server := newConfinedMintServer(t)

	issued, err := server.StartTask(
		confinedCallerContext(confinedResource, confinedInstallation),
		confinedMintRequest("documents"))

	require.Error(t, err)
	require.Nil(t, issued)
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
	require.Contains(t, err.Error(), "no configured public address")
}

// THE DELIVERY SHAPE, not a constructed context: the headers the gateway
// forwards, through the REAL Connect interceptor, into the REAL StartTask.
//
// Every test above installs the confinement with the context carriers directly,
// which proves the rule and not the route to it. This proves the route: that the
// resource is read from the presented token's own audience, that the
// installation the perimeter admitted survives the interceptor as a fact only
// behind the gateway's own credential, and that neither can be chosen by a
// header a caller or a forwarder writes.
func forwardedByTheGateway(confined bool) http.Header {
	presented := &accountsauth.Identity{
		UserID:    uuid.MustParse(renewActorID),
		OrgID:     uuid.MustParse(renewOrgID),
		SessionID: uuid.MustParse(renewSession),
	}
	if confined {
		presented.Resource = confinedResource
	}
	headers := bearing(sessionBearer(presented))
	headers.Set("X-Codefly-Gateway-Token", "test-gateway-token")
	// What the gateway stamps for its other upstreams rides along and is not
	// read: the identity is the token's.
	headers.Set("X-User-Id", renewActorID)
	headers.Set("X-Org-Id", renewOrgID)
	headers.Set("X-Org-Role", "admin")
	headers.Set("X-Session-Id", renewSession)
	headers.Set("X-Credential-Kind", credentialKindSession)
	headers.Set("X-Scopes", "")
	if confined {
		headers.Set(resourceConfinementHeader, confinedResource)
		headers.Set(installationHeader, confinedInstallation)
	}
	return headers
}

func authorizeAsTheGateway(t *testing.T, headers http.Header) (context.Context, error) {
	t.Helper()
	previous := gatewayToken
	SetGatewayToken("test-gateway-token")
	t.Cleanup(func() { SetGatewayToken(previous) })
	// The procedure name is the policy lookup key, so it is the real one: an
	// unclassified procedure is refused before any header is read.
	return (&connectPolicyInterceptor{getMinter: testMinter}).authorize(
		context.Background(), "/saas.accounts.v1.WorkContextService/StartTask", headers)
}

func TestConfinedMintThroughTheRealInterceptor(t *testing.T) {
	for name, probe := range map[string]struct {
		request func() *gen.StartTaskWorkContextRequest
		want    codes.Code
	}{
		"control: inside the ceiling": {
			request: func() *gen.StartTaskWorkContextRequest { return confinedMintRequest("documents") },
			want:    codes.OK,
		},
		"another organization": {
			request: func() *gen.StartTaskWorkContextRequest {
				request := confinedMintRequest("documents")
				request.OrgId = uuid.Must(uuid.NewV7()).String()
				return request
			},
			want: codes.PermissionDenied,
		},
		"an audience the consumer does not declare": {
			request: func() *gen.StartTaskWorkContextRequest { return confinedMintRequest("example") },
			want:    codes.PermissionDenied,
		},
	} {
		t.Run(name, func(t *testing.T) {
			confinedConsumerService(t)
			withConfiguredOrigin(t)
			server := newConfinedMintServer(t)
			ctx, err := authorizeAsTheGateway(t, forwardedByTheGateway(true))
			require.NoError(t, err)

			issued, err := server.StartTask(ctx, probe.request())

			require.Equal(t, probe.want, status.Code(err), "err=%v", err)
			if probe.want == codes.OK {
				require.NotEmpty(t, issued.GetToken())
			}
		})
	}
}

// An installation whose lists are empty puts no bound on an UNCONFINED mint,
// which is what the fields mean everywhere and what an installation's own
// headless work relies on — and no consumer's declaration is read for one: the
// audience and scope below are both outside what the consumer declares.
func TestAnUndeclaredCeilingStillLeavesAnUnconfinedMintUnbounded(t *testing.T) {
	confinedConsumerService(t)
	withConfiguredOrigin(t)
	server, authority := newSolutionBoundaryServer(t)
	consumer := confinedConsumer()
	consumer.Actor.AllowedAudiences = nil
	consumer.Actor.AllowedScopes = nil
	authority.installationFcts = consumer

	issued, err := server.StartTask(boundaryCaller(), confinedMintRequest("example"))

	require.NoError(t, err)
	require.NotEmpty(t, issued.GetToken())
}

// The ceiling cannot be forged. The resource is the token's own audience and no
// header moves it; the installation is read only behind the gateway's own
// credential, and only once.
func TestCeilingHeadersCannotBeForged(t *testing.T) {
	confinedConsumerService(t)
	withConfiguredOrigin(t)

	t.Run("no gateway credential leaves a confined token with no consent to mint under", func(t *testing.T) {
		headers := forwardedByTheGateway(true)
		headers.Del("X-Codefly-Gateway-Token")
		ctx, err := authorizeAsTheGateway(t, headers)
		require.NoError(t, err, "the token itself still verifies")
		resource, confined := accountsauth.VerifiedResourceConfinement(ctx)
		require.True(t, confined)
		require.Equal(t, confinedResource, resource)
		_, admitted := accountsauth.VerifiedInstallation(ctx)
		require.False(t, admitted, "an installation nobody vouched for is removed")
		_, err = newConfinedMintServer(t).StartTask(ctx, confinedMintRequest("documents"))
		require.Equal(t, codes.FailedPrecondition, status.Code(err), "err=%v", err)
	})

	t.Run("a resource header does not confine, unconfine or re-aim a token", func(t *testing.T) {
		reAimed := forwardedByTheGateway(true)
		reAimed.Set(resourceConfinementHeader, "https://app.example.com/solutions/another/mcp")
		ctx, err := authorizeAsTheGateway(t, reAimed)
		require.NoError(t, err)
		resource, confined := accountsauth.VerifiedResourceConfinement(ctx)
		require.True(t, confined)
		require.Equal(t, confinedResource, resource)

		unconfined := forwardedByTheGateway(true)
		unconfined.Del(resourceConfinementHeader)
		ctx, err = authorizeAsTheGateway(t, unconfined)
		require.NoError(t, err)
		_, confined = accountsauth.VerifiedResourceConfinement(ctx)
		require.True(t, confined, "removing the header must not lift the token's own confinement")

		ordinary := forwardedByTheGateway(false)
		ordinary.Set(resourceConfinementHeader, confinedResource)
		ctx, err = authorizeAsTheGateway(t, ordinary)
		require.NoError(t, err)
		_, confined = accountsauth.VerifiedResourceConfinement(ctx)
		require.False(t, confined, "a header must not confine a session whose token names no resource")
	})

	for name, header := range map[string]string{
		"a second installation": installationHeader,
		"a second resource":     resourceConfinementHeader,
	} {
		t.Run(name+" is refused", func(t *testing.T) {
			headers := forwardedByTheGateway(true)
			headers.Add(header, "a-value-the-perimeter-did-not-stamp")
			_, err := authorizeAsTheGateway(t, headers)
			require.Error(t, err, "a second %s would let the path that added it choose the ceiling", header)
		})
	}
}

// A token bound to a resource acts only where what it is issued is held to
// that resource's consumer: the delegation mint and the authority's Issue.
// Everywhere else on this host it would act as the person's whole session, so
// it is refused on every transport, with or without the gateway in front.
func TestAResourceBoundTokenIsRefusedOffItsTwoProcedures(t *testing.T) {
	bearer := sessionBearer(&accountsauth.Identity{
		UserID:    uuid.MustParse(renewActorID),
		OrgID:     uuid.MustParse(renewOrgID),
		SessionID: uuid.MustParse(renewSession),
		Resource:  confinedResource,
	})
	for _, procedure := range []string{"/saas.accounts.v1.WorkContextService/StartTask", business.HostIssueMethod} {
		ctx, err := (&connectPolicyInterceptor{getMinter: testMinter}).authorize(context.Background(), procedure, bearing(bearer))
		require.NoError(t, err, procedure)
		resource, confined := accountsauth.VerifiedResourceConfinement(ctx)
		require.True(t, confined, procedure)
		require.Equal(t, confinedResource, resource, procedure)
	}
	for _, procedure := range []string{
		"/saas.accounts.v1.UserService/GetSelf",
		"/saas.accounts.v1.APIKeyService/CreateAPIKey",
		"/saas.accounts.v1.OrganizationService/RemoveMember",
	} {
		ctx, err := (&connectPolicyInterceptor{getMinter: testMinter}).authorize(context.Background(), procedure, bearing(bearer))
		require.Equal(t, connect.CodeUnauthenticated, connect.CodeOf(err), procedure)
		_, signedIn := accountsauth.VerifiedRequestIdentity(ctx)
		require.False(t, signedIn, procedure)

		ctx, err = (&grpcPolicyAuthorizer{getMinter: testMinter, exposure: rpcExposureTenant}).authorize(
			metadata.NewIncomingContext(context.Background(), metadata.Pairs("authorization", "Bearer "+bearer)), procedure)
		require.Equal(t, codes.Unauthenticated, status.Code(err), procedure)
		_, signedIn = accountsauth.VerifiedRequestIdentity(ctx)
		require.False(t, signedIn, procedure)
	}
	_, _, _, err := authenticateHTTPRequest(testCredentialService(), &http.Request{Header: bearing(bearer)})
	require.Error(t, err, "a plain-HTTP route is not one of the two")
}

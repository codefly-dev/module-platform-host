package cataloggen_test

import (
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"accounts/pkg/cataloggen"
	catalogv1 "accounts/pkg/gen/saas/catalog/v1"
	policyv1 "accounts/pkg/gen/saas/policy/v1"
)

func TestGatewayRouteCatalogCompilationAndParity(t *testing.T) {
	serviceDocument := readFixture(t, "../../../generated/service-catalog.json")
	bindingDocument := readFixture(t, "../../../gateway.bindings.codefly.yaml")
	topologyDocuments := readDeploymentDocuments(t)
	routes, err := cataloggen.BuildGatewayRouteCatalog(serviceDocument, bindingDocument, topologyDocuments)
	require.NoError(t, err)
	require.NoError(t, cataloggen.ValidateGatewayRouteCatalog(routes))

	// Connect/REST/alias totals churn on every endpoint and are pinned
	// byte-for-byte by the generated/gateway-routes.json fixture-equality
	// below; keep only publicCount as a review tripwire for public
	// attack-surface growth, plus the per-route no-INTERNAL invariant.
	publicCount := 0
	byMatch := make(map[string]*catalogv1.GatewayRoute, len(routes.GetRoutes()))
	for _, route := range routes.GetRoutes() {
		byMatch[route.GetMethod()+" "+route.GetPath()] = route
		if route.GetExposure() == policyv1.Exposure_EXPOSURE_PUBLIC {
			publicCount++
		}
		require.NotEqual(t, policyv1.Exposure_EXPOSURE_INTERNAL, route.GetExposure())
	}
	require.Equal(t, 77, publicCount) // +4: the audit interface's two methods and the notification interface's two, public as the access interface's are because the caller is a workload that authenticates in the request (its credential), never by a session; +7: the access interface's seven methods, public as the artifact interface's are because the caller is a workload that authenticates in the request (its credential and the forwarded Work Context), never by a session; +3: AuthService/GetProviderSignOut on all three spellings it is routed under (REST /v1/auth/provider-sign-out and both Connect procedures) — public because the client id and registered post-logout redirect it echoes are already public, and a caller asking after a sign-out has no session left to present; +3: the artifact interface's Approve, Authorize and Revoke (authenticated by the module's workload credential and its parent); +5: the authority interface's Keys, Check and ListResources (authenticated by the token they check) and the session interface's SignIn and ListFixturePeople (before anyone signs in); +1: the installation interface's Current (authenticated by the module's workload credential and its parent); ApplyManifest is public on accounts' own listener but never routed (ServedInClusterOnly)

	require.Nil(t, byMatch["POST /saas.accounts.v1.APIKeyService/ValidateAPIKey"])
	require.Equal(t, policyv1.Exposure_EXPOSURE_PUBLIC, byMatch["POST /saas.accounts.v1.AuthService/BeginOAuth"].GetExposure())
	require.Equal(t, "/saas.accounts.v1.UserService/GetUser", byMatch["GET /v1/users:byEmail"].GetProcedure())
	require.Equal(t, "/saas.accounts.v1.PlatformAdminService/GetJobOperations", byMatch["GET /v1/platform/jobs/operations"].GetProcedure())
	require.Equal(t, "/saas.accounts.v1.PlatformAdminService/ReplayJob", byMatch["POST /v1/platform/jobs/{source_job_id}:replay"].GetProcedure())
	require.Equal(t, "/saas.accounts.v1.WorkContextService/ExchangeAudience", byMatch["POST /v1/work-contexts:exchange-audience"].GetProcedure())
	require.Equal(t, "/saas.accounts.v1.UsageService/GetUsageHistory", byMatch["GET /v1/organizations/{organization_id}/usage/{meter}/history"].GetProcedure())
	require.Equal(t, policyv1.Exposure_EXPOSURE_AUTHENTICATED, byMatch["POST /v1/invitations:inspect-id"].GetExposure())
	legacy := byMatch["POST /customers.UserService/GetSelf"]
	require.Equal(t, "/saas.accounts.v1.UserService/GetSelf", legacy.GetRewritePath())
	require.Equal(t, "2026-10-11", legacy.GetRemoveAfter())
	require.Equal(t, "accounts", legacy.GetOwner().GetService())
	require.Equal(t, "connect", legacy.GetUpstreamEndpoint())

	renamed := withService(t, topologyDocuments, "accounts", "    - name: connect\n      visibility: internal\n", "    - name: connect-api\n      api: connect\n      visibility: internal\n")
	renamed = withService(t, renamed, "auth-gateway", "        - name: connect\n", "        - name: connect-api\n")
	renamed = withModule(t, renamed, "          endpoint: connect\n", "          endpoint: connect-api\n")
	renamedRoutes, err := cataloggen.BuildGatewayRouteCatalog(serviceDocument, bindingDocument, renamed)
	require.NoError(t, err)
	require.Equal(t, "connect-api", renamedRoutes.GetRoutes()[0].GetUpstreamEndpoint())
}

// Module delivery never crosses the edge: ApplyManifest takes the module's
// delivery credential and is served in-cluster only, like the HTTP delivery
// route, so neither the built catalog, nor the committed one the gateway is
// generated from, nor the gateway's own route table carries it — and a catalog
// that did is refused.
func TestTheGatewayNeverRoutesModuleDelivery(t *testing.T) {
	const applyManifest = "/host.composition.v1.CompositionService/ApplyManifest"
	serviceDocument := readFixture(t, "../../../generated/service-catalog.json")
	bindingDocument := readFixture(t, "../../../gateway.bindings.codefly.yaml")
	routes, err := cataloggen.BuildGatewayRouteCatalog(serviceDocument, bindingDocument, readDeploymentDocuments(t))
	require.NoError(t, err)
	for _, route := range routes.GetRoutes() {
		require.NotEqual(t, applyManifest, route.GetProcedure(), "the gateway must not route module delivery")
	}
	require.NotContains(t, string(readFixture(t, "../../../generated/gateway-routes.json")), applyManifest)
	require.NotContains(t, string(readFixture(t, "../../../../auth-gateway/code/routing_catalog_gen.go")), applyManifest)

	routed := proto.Clone(routes).(*catalogv1.GatewayRouteCatalog)
	routed.Routes[0].Procedure = applyManifest
	require.ErrorContains(t, cataloggen.ValidateGatewayRouteCatalog(routed), "served in-cluster only")
}

func TestGatewayArtifactsAreDeterministicAndCurrent(t *testing.T) {
	serviceDocument := readFixture(t, "../../../generated/service-catalog.json")
	bindingDocument := readFixture(t, "../../../gateway.bindings.codefly.yaml")
	topologyDocuments := readDeploymentDocuments(t)
	routes, err := cataloggen.BuildGatewayRouteCatalog(serviceDocument, bindingDocument, topologyDocuments)
	require.NoError(t, err)

	routeJSON, err := cataloggen.RenderGatewayRouteCatalogJSON(routes)
	require.NoError(t, err)
	require.Equal(t, string(routeJSON), string(readFixture(t, "../../../generated/gateway-routes.json")), "run: go generate ./pkg/cataloggen")
	secondJSON, err := cataloggen.RenderGatewayRouteCatalogJSON(routes)
	require.NoError(t, err)
	require.Equal(t, routeJSON, secondJSON)

	parsed := &catalogv1.GatewayRouteCatalog{}
	require.NoError(t, (protojson.UnmarshalOptions{DiscardUnknown: false}).Unmarshal(routeJSON, parsed))
	require.True(t, proto.Equal(routes, parsed))

	goRoutes, err := cataloggen.RenderAuthGatewayConnectRoutes(routes)
	require.NoError(t, err)
	require.Equal(t, string(goRoutes), string(readFixture(t, "../../../../auth-gateway/code/routing_catalog_gen.go")), "run: go generate ./pkg/cataloggen")

}

func TestGatewayRouteValidationRejectsUnsafeDrift(t *testing.T) {
	serviceDocument := readFixture(t, "../../../generated/service-catalog.json")
	bindingDocument := readFixture(t, "../../../gateway.bindings.codefly.yaml")
	topologyDocuments := readDeploymentDocuments(t)
	routes, err := cataloggen.BuildGatewayRouteCatalog(serviceDocument, bindingDocument, topologyDocuments)
	require.NoError(t, err)

	internal := proto.Clone(routes).(*catalogv1.GatewayRouteCatalog)
	internal.Routes[0].Exposure = policyv1.Exposure_EXPOSURE_INTERNAL
	require.ErrorContains(t, cataloggen.ValidateGatewayRouteCatalog(internal), "non-public-edge exposure")

	aliasWithoutRewrite := proto.Clone(routes).(*catalogv1.GatewayRouteCatalog)
	aliasWithoutRewrite.Routes[0].RewritePath = ""
	require.ErrorContains(t, cataloggen.ValidateGatewayRouteCatalog(aliasWithoutRewrite), "incomplete rewrite metadata")

	wrongSchema := proto.Clone(routes).(*catalogv1.GatewayRouteCatalog)
	wrongSchema.SchemaVersion = "saas.gateway.routes.v2"
	require.ErrorContains(t, cataloggen.ValidateGatewayRouteCatalog(wrongSchema), "unsupported")

	badEndpoint := withService(t, topologyDocuments, "accounts", "    - name: connect\n      visibility: internal\n", "    - name: connect\n      api: connect;raw\n      visibility: internal\n")
	_, err = cataloggen.BuildGatewayRouteCatalog(serviceDocument, bindingDocument, badEndpoint)
	require.ErrorContains(t, err, "Codefly API")

	unknownField := string(bindingDocument) + "unknown: true\n"
	_, err = cataloggen.BuildGatewayRouteCatalog(serviceDocument, []byte(unknownField), topologyDocuments)
	require.ErrorContains(t, err, "field unknown not found")
}

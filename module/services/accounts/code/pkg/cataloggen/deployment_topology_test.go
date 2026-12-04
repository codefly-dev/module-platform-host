package cataloggen_test

import (
	"context"
	"io"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codefly-dev/core/resources"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"gopkg.in/yaml.v3"

	"accounts/pkg/business"
	"accounts/pkg/cataloggen"
	catalogv1 "accounts/pkg/gen/saas/catalog/v1"
)

const moduleRoot = "../../../../../"

// readDeploymentDocuments loads the authored model — module.codefly.yaml and
// every service manifest it declares — exactly as the generator does.
func readDeploymentDocuments(t *testing.T) cataloggen.DeploymentDocuments {
	t.Helper()
	documents, err := cataloggen.LoadDeploymentDocuments(moduleRoot)
	require.NoError(t, err)
	return documents
}

// withService returns a copy of the documents with one service manifest
// rewritten; the replacement must actually match, or the fixture has drifted
// from the tree and the case would test nothing.
func withService(t *testing.T, documents cataloggen.DeploymentDocuments, service, old, replacement string) cataloggen.DeploymentDocuments {
	t.Helper()
	current := string(documents.Services[service])
	require.Contains(t, current, old, "service %s manifest no longer matches this fixture", service)
	return withServiceDocument(documents, service, []byte(strings.Replace(current, old, replacement, 1)))
}

func withServiceDocument(documents cataloggen.DeploymentDocuments, service string, document []byte) cataloggen.DeploymentDocuments {
	services := make(map[string][]byte, len(documents.Services)+1)
	for name, existing := range documents.Services {
		services[name] = existing
	}
	services[service] = document
	return cataloggen.DeploymentDocuments{Module: documents.Module, Services: services, Jobs: documents.Jobs}
}

func withModule(t *testing.T, documents cataloggen.DeploymentDocuments, old, replacement string) cataloggen.DeploymentDocuments {
	t.Helper()
	current := string(documents.Module)
	require.Contains(t, current, old, "module.codefly.yaml no longer matches this fixture")
	return cataloggen.DeploymentDocuments{Module: []byte(strings.Replace(current, old, replacement, 1)), Services: documents.Services, Jobs: documents.Jobs}
}

func TestDeploymentTopologyIsDeterministicAndCurrent(t *testing.T) {
	serviceCatalog := readFixture(t, "../../../generated/service-catalog.json")
	documents := readDeploymentDocuments(t)

	first, err := cataloggen.BuildDeploymentArtifacts(serviceCatalog, documents)
	require.NoError(t, err)
	second, err := cataloggen.BuildDeploymentArtifacts(serviceCatalog, documents)
	require.NoError(t, err)
	require.Equal(t, first.CatalogJSON, second.CatalogJSON)
	require.Equal(t, first.NetworkPolicy, second.NetworkPolicy)
	require.Equal(t, first.MeshPolicy, second.MeshPolicy)

	require.Equal(t, string(readFixture(t, moduleRoot+"deployment/generated/service-topology.json")), string(first.CatalogJSON), "run: go generate ./pkg/cataloggen")
	require.Equal(t, string(readFixture(t, "testdata/network-policy.golden.yaml")), string(first.NetworkPolicy), "run: go generate ./pkg/cataloggen")
	require.Equal(t, string(readFixture(t, "testdata/mesh-policy.golden.yaml")), string(first.MeshPolicy), "run: go generate ./pkg/cataloggen")

	require.Len(t, first.Catalog.GetServices(), 8)
	require.Len(t, first.Catalog.GetInterfaceEndpoints(), 8)
	require.Len(t, first.Catalog.GetPublicEgress(), 4)
	endpointCount, dependencyCount := 0, 0
	for _, service := range first.Catalog.GetServices() {
		endpointCount += len(service.GetEndpoints())
		dependencyCount += len(service.GetDependencies())
	}
	require.Equal(t, 15, endpointCount)
	require.Equal(t, 7, dependencyCount)
	// Accounts REST stays private. Gateway REST is exported for module mints;
	// solutions resolve its separately exported workload listener.
	restVisibility := map[string]catalogv1.EndpointVisibility{
		"accounts":     catalogv1.EndpointVisibility_ENDPOINT_VISIBILITY_PRIVATE,
		"auth-gateway": catalogv1.EndpointVisibility_ENDPOINT_VISIBILITY_MODULE,
	}
	privateREST := map[string]bool{"accounts": false, "auth-gateway": false}
	for _, service := range first.Catalog.GetServices() {
		if _, ok := privateREST[service.GetName()]; !ok {
			continue
		}
		for _, endpoint := range service.GetEndpoints() {
			if endpoint.GetName() == "rest" {
				require.Equal(t, restVisibility[service.GetName()], endpoint.GetVisibility())
				privateREST[service.GetName()] = true
			}
		}
	}
	require.Equal(t, map[string]bool{"accounts": true, "auth-gateway": true}, privateREST)
	// The module owns no collector: telemetry is exported to the cell's, which is
	// reached in-mesh, so no service has a telemetry dependency and the gateway,
	// whose job is to be the perimeter, has no public egress to reach a backend.
	for _, service := range first.Catalog.GetServices() {
		require.NotEqual(t, "telemetry", service.GetName())
		for _, dependency := range service.GetDependencies() {
			require.NotEqual(t, "telemetry", dependency.GetService(), "%s depends on a telemetry service", service.GetName())
		}
	}
	egress := map[string]bool{}
	for _, grant := range first.Catalog.GetPublicEgress() {
		egress[grant.GetService()] = true
	}
	require.Equal(t, map[string]bool{"accounts": true, "frontend": true, "marketing": true, "object-storage": true}, egress)
	require.False(t, egress["auth-gateway"], "auth-gateway must have no public egress")
	accountsConnectExposed, accountsAuthorityExposed, gatewayRESTExposed := false, false, false
	for _, endpoint := range first.Catalog.GetInterfaceEndpoints() {
		if endpoint.GetService() == "accounts" && endpoint.GetEndpoint() == "connect" {
			accountsConnectExposed = true
		}
		// The internal tier reaches a composed module only through the named
		// authority endpoint, never the private rest listener.
		if endpoint.GetService() == "accounts" && endpoint.GetEndpoint() == "authority" {
			require.Equal(t, catalogv1.EndpointVisibility_ENDPOINT_VISIBILITY_MODULE, endpoint.GetVisibility())
			accountsAuthorityExposed = true
		}
		if endpoint.GetService() == "auth-gateway" && endpoint.GetEndpoint() == "rest" {
			gatewayRESTExposed = true
		}
		require.False(t, endpoint.GetService() == "accounts" && endpoint.GetEndpoint() != "connect" && endpoint.GetEndpoint() != "authority")
	}
	require.True(t, accountsConnectExposed)
	require.True(t, accountsAuthorityExposed)
	require.True(t, gatewayRESTExposed)
	require.Equal(t, 20, strings.Count(string(first.NetworkPolicy), "\nkind: NetworkPolicy\n"))
	require.NotContains(t, string(first.NetworkPolicy), "allow-intra-namespace")
	for _, name := range []string{
		"allow-accounts-from-dependents", "allow-auth-gateway-from-dependents", "allow-auth-gateway-to-dependencies",
		"allow-frontend-to-dependencies", "allow-store-from-bootstrap", "allow-store-bootstrap-to-store",
		"allow-frontend-public-egress", "allow-marketing-public-egress",
		"allow-istio-ingress-to-marketing", "allow-istio-ingress-to-frontend",
	} {
		require.Contains(t, string(first.NetworkPolicy), "name: "+name)
	}
	require.NotContains(t, string(first.NetworkPolicy), "telemetry")
	require.NotContains(t, string(first.NetworkPolicy), "name: allow-auth-gateway-public-egress")
	require.NotContains(t, string(first.NetworkPolicy), "name: allow-istio-ingress-to-auth-gateway")
	require.Equal(t, 2, strings.Count(string(first.NetworkPolicy), "codefly.dev/bootstrap-service: store"))
	require.NotContains(t, string(first.NetworkPolicy), "job-name:", "bootstrap Job names contain a content digest; policies select the stable service label")
	require.Contains(t, string(first.NetworkPolicy), "192.175.48.0/24")
	require.Contains(t, string(first.NetworkPolicy), "64:ff9b::/96")
}

// Legacy reach spellings and authored consumer lists refuse. MODULE remains
// a catalog category; declared dependencies determine which callers reach it.
func TestDeploymentTopologyRefusesUnrepresentableEndpointPolicies(t *testing.T) {
	catalog := readFixture(t, "../../../generated/service-catalog.json")
	documents := readDeploymentDocuments(t)
	for _, policy := range []string{
		"visibility: module",
		"visibility: internal\n          allow-modules: [example]",
		"visibility: public\n          allow-modules: [example]",
	} {
		changed := withModule(t, documents, "visibility: internal", policy)
		_, err := cataloggen.BuildDeploymentArtifacts(catalog, changed)
		require.Error(t, err, policy)
	}
	for _, policy := range []string{
		"visibility: module",
		"visibility: internal\n      allow-modules: [example]",
	} {
		changed := withService(t, documents, "accounts", "visibility: internal", policy)
		_, err := cataloggen.BuildDeploymentArtifacts(catalog, changed)
		require.Error(t, err, policy)
	}
	// And the authored spelling BUILDS, so the removals above are not this test
	// quietly accepting everything: an unchanged tree must still produce artifacts.
	_, err := cataloggen.BuildDeploymentArtifacts(catalog, documents)
	require.NoError(t, err, "the authored `internal` with no allow-list must build")
	// A legacy wildcard is also an authored consumer grant and must refuse,
	// matching the Core declaration boundary used to load these manifests.
	legacy := withService(t, documents, "accounts",
		"    - name: connect\n      visibility: internal\n",
		"    - name: connect\n      visibility: internal\n      allow-modules: [\"*\"]\n")
	_, err = cataloggen.BuildDeploymentArtifacts(catalog, legacy)
	require.ErrorIs(t, err, resources.ErrInvalidEndpointDeclaration, "legacy wildcard grants must refuse")
}

// The manifests are the model: a deployment fact lives in the service manifest
// it belongs to, under spec.deployment, and nowhere else. The generator refuses
// a manifest that omits it, names an endpoint it does not have, or carries a
// key the schema does not know — a misspelt key would otherwise render nothing
// and read as protection.
func TestDeploymentSpecIsStrictAndComplete(t *testing.T) {
	serviceCatalog := readFixture(t, "../../../generated/service-catalog.json")
	documents := readDeploymentDocuments(t)

	_, err := cataloggen.BuildDeploymentArtifacts(serviceCatalog,
		withService(t, documents, "cache", "        endpoint-ports:\n", "        unknown: true\n        endpoint-ports:\n"))
	require.ErrorContains(t, err, "field unknown not found")

	_, err = cataloggen.BuildDeploymentArtifacts(serviceCatalog,
		withService(t, documents, "cache", "            write: 6379\n", "            write: 6379\n            ghost: 1\n"))
	require.ErrorContains(t, err, `names unknown endpoint "ghost"`)

	_, err = cataloggen.BuildDeploymentArtifacts(serviceCatalog,
		withService(t, documents, "vault", "    deployment:\n", "    deployment-typo:\n"))
	require.ErrorContains(t, err, "has no spec.deployment block")

	_, err = cataloggen.BuildDeploymentArtifacts(serviceCatalog,
		withServiceDocument(documents, "ghost", documents.Services["vault"]))
	require.ErrorContains(t, err, "not declared by module.codefly.yaml")

	_, err = cataloggen.BuildDeploymentArtifacts(serviceCatalog,
		withModule(t, documents, "    - name: vault\n", ""))
	require.ErrorContains(t, err, "not declared by module.codefly.yaml")
}

func TestGeneratedCodeflyAndNetworkManifestsParseStrictly(t *testing.T) {
	ctx := context.Background()
	loadedModule, err := resources.LoadModuleFromDir(ctx, filepath.Clean("../../../../../"))
	require.NoError(t, err)
	require.NoError(t, loadedModule.ValidateInterface(ctx))
	loadedServices, err := loadedModule.LoadServices(ctx)
	require.NoError(t, err)
	require.Len(t, loadedServices, 8)

	moduleDocument := readFixture(t, "../../../../../module.codefly.yaml")
	var moduleEntry struct {
		ServiceEntry string `yaml:"service-entry"`
	}
	require.NoError(t, yaml.Unmarshal(moduleDocument, &moduleEntry))
	require.Equal(t, "frontend", moduleEntry.ServiceEntry)
	var module resources.Module
	require.NoError(t, yaml.Unmarshal(moduleDocument, &module))
	_, err = module.Proto(ctx)
	require.NoError(t, err)
	require.Len(t, module.ServiceReferences, 8)

	for _, reference := range module.ServiceReferences {
		document := readFixture(t, filepath.Join("../../../../../services", reference.Name, "service.codefly.yaml"))
		var service resources.Service
		require.NoError(t, yaml.Unmarshal(document, &service), reference.Name)
		require.Equal(t, reference.Name, service.Name)
		for _, endpoint := range service.Endpoints {
			endpoint.Module = module.Name
			endpoint.Service = service.Name
			if endpoint.Visibility == "" {
				endpoint.Visibility = resources.VisibilityPrivate
			}
			_, err := endpoint.Proto()
			require.NoError(t, err, "%s/%s", service.Name, endpoint.Name)
		}
	}

	decoder := yaml.NewDecoder(strings.NewReader(string(readFixture(t, "testdata/network-policy.golden.yaml"))))
	names := make(map[string]bool)
	for {
		var document struct {
			APIVersion string `yaml:"apiVersion"`
			Kind       string `yaml:"kind"`
			Metadata   struct {
				Name      string `yaml:"name"`
				Namespace string `yaml:"namespace"`
			} `yaml:"metadata"`
			Spec map[string]any `yaml:"spec"`
		}
		err := decoder.Decode(&document)
		if err == io.EOF {
			break
		}
		require.NoError(t, err)
		require.Equal(t, "networking.k8s.io/v1", document.APIVersion)
		require.Equal(t, "NetworkPolicy", document.Kind)
		require.Equal(t, "platform-host", document.Metadata.Namespace)
		require.NotEmpty(t, document.Spec)
		require.False(t, names[document.Metadata.Name], "duplicate NetworkPolicy %s", document.Metadata.Name)
		names[document.Metadata.Name] = true
	}
	require.Len(t, names, 20)
	require.True(t, names["allow-istio-ingress-to-marketing"])
	require.True(t, names["allow-istio-ingress-to-frontend"])
	require.False(t, names["allow-istio-ingress-to-auth-gateway"])
	require.True(t, names["allow-store-from-bootstrap"])
	require.True(t, names["allow-store-bootstrap-to-store"])
	require.False(t, names["allow-telemetry-from-dependents"])
	require.False(t, names["allow-telemetry-public-egress"])
}

func TestGeneratedMeshPolicyGatesInternalAuthorityByCallerIdentity(t *testing.T) {
	const ingressGatewaySA = "cluster.local/ns/istio-system/sa/istio-ingressgateway-service-account"

	decoder := yaml.NewDecoder(strings.NewReader(string(readFixture(t, "testdata/mesh-policy.golden.yaml"))))
	strictMTLS := false
	allowFound := false
	waypointFound := false
	for {
		var document struct {
			APIVersion string `yaml:"apiVersion"`
			Kind       string `yaml:"kind"`
			Metadata   struct {
				Name      string            `yaml:"name"`
				Namespace string            `yaml:"namespace"`
				Labels    map[string]string `yaml:"labels"`
			} `yaml:"metadata"`
			Spec map[string]any `yaml:"spec"`
		}
		err := decoder.Decode(&document)
		if err == io.EOF {
			break
		}
		require.NoError(t, err)
		require.Equal(t, "platform-host", document.Metadata.Namespace)

		switch document.Kind {
		case "PeerAuthentication":
			require.Equal(t, "security.istio.io/v1", document.APIVersion)
			mtls, ok := document.Spec["mtls"].(map[string]any)
			require.True(t, ok, "PeerAuthentication must configure mtls")
			require.Equal(t, "STRICT", mtls["mode"])
			strictMTLS = true
		case "AuthorizationPolicy":
			require.Equal(t, "security.istio.io/v1", document.APIVersion)
			// Attachment, not selection. A selector routes an L7 policy to ztunnel,
			// which cannot evaluate one and fails safe by turning it into a blanket
			// DENY on the workload it selects. A targetRef to a Service both puts
			// the policy on the waypoint that can evaluate it and keeps it scoped to
			// one service rather than the namespace (the shape the GitOps baseline's
			// empty-ALLOW default-deny takes).
			require.NotContains(t, document.Spec, "selector",
				"an L7 policy attached by selector is enforced by ztunnel, which fails safe into a blanket deny")
			targetRefs, ok := document.Spec["targetRefs"].([]any)
			require.True(t, ok, "an L7 policy must attach to a waypoint by targetRef")
			require.Len(t, targetRefs, 1, "the gate scopes to exactly one service")
			targetRef, ok := targetRefs[0].(map[string]any)
			require.True(t, ok)
			require.Equal(t, "Service", targetRef["kind"])
			require.Equal(t, "", targetRef["group"])

			if document.Metadata.Name == "deny-frontend-internal-http" {
				// A different resource gating a different surface: the authored HTTP
				// routes, not the catalog-derived procedures. Its rules are pinned by
				// TestMeshPolicyGatesInternalSurfacesByShape.
				require.Equal(t, "frontend", targetRef["name"])
				require.Equal(t, "DENY", document.Spec["action"])
				continue
			}
			require.Equal(t, "allow-accounts-internal-authority", document.Metadata.Name)
			require.Equal(t, "ALLOW", document.Spec["action"])
			require.Equal(t, "accounts", targetRef["name"],
				"only the catalog owner carries a generated reach gate")
			allowFound = true

			rule := document.Spec["rules"].([]any)[0].(map[string]any)
			source := rule["from"].([]any)[0].(map[string]any)["source"].(map[string]any)
			principals := source["principals"].([]any)
			// Positive allowlist: only accounts' declared caller (auth-gateway),
			// named by its per-service SA. The shared sa/default (any namespace
			// pod) and the ingress gateway SA are NOT admitted — deny-by-default.
			require.Equal(t, []any{"cluster.local/ns/platform-host/sa/auth-gateway"}, principals)
			require.NotContains(t, principals, "cluster.local/ns/platform-host/sa/default")
			require.NotContains(t, principals, ingressGatewaySA)

			paths := rule["to"].([]any)[0].(map[string]any)["operation"].(map[string]any)["paths"].([]any)
			require.Contains(t, paths, "/saas.accounts.v1.APIKeyService/ValidateAPIKey")
			require.Contains(t, paths, "/saas.accounts.v1.UsageService/ConsumeUsage")
			// EVERY gated path is a gRPC procedure, not only the two named above.
			// The frontend's token-gated HTTP routes are not gated here and cannot
			// be: this policy is derived from authz-methods.json. They are authored
			// instead, and carry their own deny. See DEPLOYMENT_TOPOLOGY.md,
			// "Cluster-internal HTTP routes".
			for _, path := range paths {
				require.True(t, (strings.HasPrefix(path.(string), "/saas.accounts.v1.") || strings.HasPrefix(path.(string), "/host.")),
					"the gate lists gRPC procedures, not HTTP routes: %q", path)
			}
		case "Gateway":
			// The waypoint that makes the L7 allow enforceable in the ambient mesh.
			require.Equal(t, "gateway.networking.k8s.io/v1", document.APIVersion)
			require.Equal(t, "istio-waypoint", document.Spec["gatewayClassName"])
			require.Equal(t, "service", document.Metadata.Labels["istio.io/waypoint-for"])
			waypointFound = true
		default:
			t.Fatalf("unexpected mesh policy kind %q", document.Kind)
		}
	}
	require.True(t, strictMTLS, "namespace mTLS must be STRICT")
	require.True(t, allowFound, "internal-authority AuthorizationPolicy must be present")
	require.True(t, waypointFound, "L7 allow requires a waypoint to be enforced in the ambient mesh")
}

// TestMeshPolicyGatesInternalSurfacesByShape states the boundary the pin #570
// left behind (TestMeshPolicyGatesOnlyOwnerGRPCProcedures, since folded into
// TestGeneratedMeshPolicyGatesInternalAuthorityByCallerIdentity) was written to
// force: it required the mesh policy to carry exactly one gate, the catalog
// owner's gRPC procedures, and to fail the moment the renderer learned HTTP
// paths. It now has, so the boundary is stated by shape rather than by count.
// A catalog-derived gate lists gRPC procedures for the owner alone; an authored
// HTTP route is only ever subtracted from the port-wide ingress ALLOW by a DENY.
// Attachment is pinned by the walker above; what is pinned here is every rule of
// the deny, which is the half no other test reads.
func TestMeshPolicyGatesInternalSurfacesByShape(t *testing.T) {
	const meshIngressPrincipal = "cluster.local/ns/istio-system/sa/istio-ingressgateway-service-account"

	// Every authored route, and the methods that carry internal authority on it.
	// A GET on /api/solutions is the sidebar's viewer-authenticated nav poll
	// and must stay reachable; a GET on /api/internal/solutions is the internal
	// detail read and must not.
	wantRules := map[string][]any{
		"/api/internal/solutions": {"GET"},
	}

	decoder := yaml.NewDecoder(strings.NewReader(string(readFixture(t, "testdata/mesh-policy.golden.yaml"))))
	allows, denies := 0, 0
	for {
		var document struct {
			Kind     string `yaml:"kind"`
			Metadata struct {
				Name string `yaml:"name"`
			} `yaml:"metadata"`
			Spec map[string]any `yaml:"spec"`
		}
		err := decoder.Decode(&document)
		if err == io.EOF {
			break
		}
		require.NoError(t, err)
		if document.Kind != "AuthorizationPolicy" {
			continue
		}
		// Read defensively: a policy shape this test does not expect must fail it,
		// not panic out of the run and take the other assertions with it.
		rules, ok := document.Spec["rules"].([]any)
		require.True(t, ok, "policy %q carries no rules", document.Metadata.Name)

		switch document.Spec["action"] {
		case "ALLOW":
			allows++
			require.Equal(t, "allow-accounts-internal-authority", document.Metadata.Name)
			for _, rule := range rules {
				operation, ok := rule.(map[string]any)["to"].([]any)[0].(map[string]any)["operation"].(map[string]any)
				require.True(t, ok)
				for _, path := range operation["paths"].([]any) {
					require.True(t, (strings.HasPrefix(path.(string), "/saas.accounts.v1.") || strings.HasPrefix(path.(string), "/host.")),
						"a catalog-derived gate lists gRPC procedures, not HTTP routes: %q", path)
				}
			}
		case "DENY":
			denies++
			require.Equal(t, "deny-frontend-internal-http", document.Metadata.Name)
			require.Len(t, rules, len(wantRules), "one rule per authored route")
			for _, rule := range rules {
				source, ok := rule.(map[string]any)["from"].([]any)[0].(map[string]any)["source"].(map[string]any)
				require.True(t, ok, "a deny with no source clause denies the route outright")
				// The waypoint that evaluates this rule never sees ingress-originated
				// traffic, so the ingress gateway is exempt by construction. Denying
				// it here would read as a north-south boundary and enforce nothing;
				// the route's credential is what gates the front door.
				require.Contains(t, source["notPrincipals"], meshIngressPrincipal)

				operation, ok := rule.(map[string]any)["to"].([]any)[0].(map[string]any)["operation"].(map[string]any)
				require.True(t, ok)
				paths := operation["paths"].([]any)
				// Istio does not merge duplicate slashes by default, so the exact
				// path alone would let //api/internal/solutions reach the handler.
				require.Len(t, paths, 2, "each route is matched exactly and as a suffix")
				path := paths[1].(string)
				require.Equal(t, "*"+path, paths[0])
				methods, declared := wantRules[path]
				require.True(t, declared, "policy gates an undeclared route %q", path)
				require.Equal(t, methods, operation["methods"])
				delete(wantRules, path)
			}
		default:
			t.Fatalf("unexpected mesh policy action %v on %q", document.Spec["action"], document.Metadata.Name)
		}
	}
	require.Equal(t, 1, allows, "exactly one internal-authority allow, for the catalog owner")
	require.Equal(t, 1, denies, "exactly one internal-HTTP deny, for the service that declares such routes")
	require.Empty(t, wantRules, "every authored route must be gated")
}

// TestInternalHTTPDenyExemptsDeclaredCallers covers the branch the shipped
// topology does not exercise: once a service declares an edge to the endpoint
// carrying internal routes, that caller — and only it, alongside the ingress
// gateway the waypoint cannot see — is subtracted from the deny.
func TestInternalHTTPDenyExemptsDeclaredCallers(t *testing.T) {
	serviceCatalog := readFixture(t, "../../../generated/service-catalog.json")
	documents := withService(t, readDeploymentDocuments(t), "marketing",
		"endpoints:\n    - name: http\n      visibility: public\n",
		"service-dependencies:\n    - name: frontend\n      endpoints:\n        - name: http\nendpoints:\n    - name: http\n      visibility: public\n")
	documents = withService(t, documents, "marketing",
		"    mode: ssr\n",
		"    mode: ssr\n    service-account:\n        name: marketing\n")

	artifacts, err := cataloggen.BuildDeploymentArtifacts(serviceCatalog, documents)
	require.NoError(t, err)

	// The same authored edge opens the L3 path the exemption is useless without.
	network := string(artifacts.NetworkPolicy)
	require.Contains(t, network, "name: allow-frontend-from-dependents")
	require.Contains(t, network, "name: allow-marketing-to-dependencies")

	decoder := yaml.NewDecoder(strings.NewReader(string(artifacts.MeshPolicy)))
	found := false
	for {
		var document struct {
			Metadata struct {
				Name string `yaml:"name"`
			} `yaml:"metadata"`
			Spec map[string]any `yaml:"spec"`
		}
		err := decoder.Decode(&document)
		if err == io.EOF {
			break
		}
		require.NoError(t, err)
		if document.Metadata.Name != "deny-frontend-internal-http" {
			continue
		}
		found = true
		rules, ok := document.Spec["rules"].([]any)
		require.True(t, ok)
		require.NotEmpty(t, rules)
		for _, rule := range rules {
			source, ok := rule.(map[string]any)["from"].([]any)[0].(map[string]any)["source"].(map[string]any)
			require.True(t, ok)
			require.Equal(t, []any{
				"cluster.local/ns/istio-system/sa/istio-ingressgateway-service-account",
				"cluster.local/ns/platform-host/sa/marketing",
			}, source["notPrincipals"],
				"the exemption is the caller's own ServiceAccount, never the shared default")
		}
	}
	require.True(t, found, "the frontend still declares internal HTTP routes")
}

func TestDeploymentTopologyRejectsUnsafeOrIncompleteManifests(t *testing.T) {
	serviceCatalog := readFixture(t, "../../../generated/service-catalog.json")
	documents := readDeploymentDocuments(t)

	_, err := cataloggen.BuildDeploymentArtifacts(serviceCatalog,
		withService(t, documents, "accounts", "        - name: read\n        - name: write", "        - name: missing\n        - name: write"))
	require.ErrorContains(t, err, "unknown endpoint")

	_, err = cataloggen.BuildDeploymentArtifacts(serviceCatalog,
		withService(t, documents, "store", "        bootstrap-job-endpoints:\n            - tcp", "        bootstrap-job-endpoints:\n            - missing"))
	require.ErrorContains(t, err, "bootstrap Job references unknown endpoint")

	_, err = cataloggen.BuildDeploymentArtifacts(serviceCatalog,
		withService(t, documents, "accounts", "    - name: connect\n      visibility: internal", "    - name: connect\n      api: http\n      visibility: internal"))
	require.ErrorContains(t, err, "required API CODEFLY_API_CONNECT")

	_, err = cataloggen.BuildDeploymentArtifacts(serviceCatalog,
		withModule(t, documents, "service-entry: frontend", "service-entry: missing"))
	require.ErrorContains(t, err, "service entry references unknown service")

	_, err = cataloggen.BuildDeploymentArtifacts(serviceCatalog,
		withService(t, documents, "frontend", "                - GET", "                - POST\n                - GET"))
	require.ErrorContains(t, err, "internal HTTP route \"/api/internal/solutions\" methods are invalid or unsorted")

	_, err = cataloggen.BuildDeploymentArtifacts(serviceCatalog,
		withService(t, documents, "frontend", "            - path: /api/internal/solutions", "            - path: api/internal/solutions"))
	require.ErrorContains(t, err, "internal HTTP routes are invalid or unsorted")

	_, err = cataloggen.BuildDeploymentArtifacts(serviceCatalog,
		withService(t, documents, "frontend", "              methods:\n                - GET", "              methods: []"))
	require.ErrorContains(t, err, "declares no methods")

	// A path policy on a service that speaks TCP matches nothing that will ever
	// be evaluated, so the route must belong to a service that serves HTTP.
	_, err = cataloggen.BuildDeploymentArtifacts(serviceCatalog,
		withService(t, documents, "store", "        bootstrap-job-endpoints:\n", "        internal-http-routes:\n            - path: /internal\n              methods:\n                - POST\n        bootstrap-job-endpoints:\n"))
	require.ErrorContains(t, err, "internal HTTP routes without an HTTP endpoint")

	_, err = cataloggen.BuildDeploymentArtifacts(serviceCatalog,
		withService(t, documents, "cache", "endpoints:\n    - name: read\n", "service-dependencies:\n    - name: accounts\n      endpoints:\n        - name: connect\nendpoints:\n    - name: read\n"))
	require.ErrorContains(t, err, "contains a cycle")

	_, err = cataloggen.BuildDeploymentArtifacts(serviceCatalog,
		withService(t, documents, "vault", "      entries:\n        - key: vault_token", "      entries: []"))
	require.ErrorContains(t, err, "secret service configurations are invalid or unsorted")

	_, err = cataloggen.BuildDeploymentArtifacts(serviceCatalog,
		withModule(t, documents, "service-entry: frontend\n", "service-entry: frontend\nagent:\n    kind: codefly:module\n    name: platform-host\n    version: 0.0.28\n"))
	require.ErrorContains(t, err, "module agent identity is incomplete")

	complete := withModule(t, documents, "service-entry: frontend\n", "service-entry: frontend\nagent:\n    kind: codefly:module\n    name: platform-host\n    version: 0.0.28\n    publisher: codefly.dev\n")
	_, err = cataloggen.BuildDeploymentArtifacts(serviceCatalog, complete)
	require.NoError(t, err)
}

func TestDeploymentCatalogValidationRejectsConsumerUnsafeDrift(t *testing.T) {
	document := readFixture(t, moduleRoot+"deployment/generated/service-topology.json")
	catalog := &catalogv1.DeploymentCatalog{}
	require.NoError(t, (protojson.UnmarshalOptions{DiscardUnknown: false}).Unmarshal(document, catalog))
	require.NoError(t, cataloggen.ValidateDeploymentCatalog(catalog))

	unsorted := proto.Clone(catalog).(*catalogv1.DeploymentCatalog)
	unsorted.Services[0], unsorted.Services[1] = unsorted.Services[1], unsorted.Services[0]
	require.ErrorContains(t, cataloggen.ValidateDeploymentCatalog(unsorted), "unsorted")

	unknownEndpoint := proto.Clone(catalog).(*catalogv1.DeploymentCatalog)
	unknownEndpoint.Services[0].Dependencies[0].Endpoints[0] = "missing"
	require.ErrorContains(t, cataloggen.ValidateDeploymentCatalog(unknownEndpoint), "unknown endpoint")

	invalidEgress := proto.Clone(catalog).(*catalogv1.DeploymentCatalog)
	invalidEgress.PublicEgress[0].Ports[0] = 0
	require.ErrorContains(t, cataloggen.ValidateDeploymentCatalog(invalidEgress), "public egress")
}

// TestModuleAuthorityCallerIsNarrowedToTheModuleSurface covers the branch the
// shipped topology does not exercise: a service whose only edge to accounts is
// the named module authority endpoint is admitted, by its own ServiceAccount,
// to that endpoint's procedures alone, while the gateway keeps the whole tier.
func TestModuleAuthorityCallerIsNarrowedToTheModuleSurface(t *testing.T) {
	serviceCatalog := readFixture(t, "../../../generated/service-catalog.json")
	documents := withService(t, readDeploymentDocuments(t), "marketing",
		"endpoints:\n    - name: http\n      visibility: public\n",
		"service-dependencies:\n    - name: accounts\n      endpoints:\n        - name: authority\nendpoints:\n    - name: http\n      visibility: public\n")
	documents = withService(t, documents, "marketing",
		"    mode: ssr\n",
		"    mode: ssr\n    service-account:\n        name: marketing\n")

	artifacts, err := cataloggen.BuildDeploymentArtifacts(serviceCatalog, documents)
	require.NoError(t, err)

	byPrincipal := internalAuthorityPathsByPrincipal(t, artifacts.MeshPolicy)
	require.Len(t, byPrincipal, 2, "the whole tier for the gateway, the module surface for the module caller")

	module := byPrincipal["cluster.local/ns/platform-host/sa/marketing"]
	require.Len(t, module, len(business.ModuleAuthorityProcedures()))
	require.Contains(t, module, "/saas.accounts.v1.WorkContextService/CheckAuthorizationRevision")
	require.NotContains(t, module, "/saas.accounts.v1.ModuleCapabilitiesService/MintModuleWorkContext")
	require.NotContains(t, module, "/saas.accounts.v1.UsageService/ConsumeUsage")
	require.Contains(t, byPrincipal["cluster.local/ns/platform-host/sa/auth-gateway"],
		"/saas.accounts.v1.ModuleCapabilitiesService/MintModuleWorkContext")
}

// internalAuthorityPathsByPrincipal reads the rendered allow-accounts-internal-authority
// policy back as a map from caller principal to the method paths it may reach.
func internalAuthorityPathsByPrincipal(t *testing.T, meshPolicy []byte) map[string][]any {
	t.Helper()
	decoder := yaml.NewDecoder(strings.NewReader(string(meshPolicy)))
	byPrincipal := map[string][]any{}
	found := false
	for {
		var document struct {
			Metadata struct {
				Name string `yaml:"name"`
			} `yaml:"metadata"`
			Spec map[string]any `yaml:"spec"`
		}
		err := decoder.Decode(&document)
		if err == io.EOF {
			break
		}
		require.NoError(t, err)
		if document.Metadata.Name != "allow-accounts-internal-authority" {
			continue
		}
		found = true
		for _, rule := range document.Spec["rules"].([]any) {
			source := rule.(map[string]any)["from"].([]any)[0].(map[string]any)["source"].(map[string]any)
			paths := rule.(map[string]any)["to"].([]any)[0].(map[string]any)["operation"].(map[string]any)["paths"].([]any)
			for _, principal := range source["principals"].([]any) {
				byPrincipal[principal.(string)] = paths
			}
		}
	}
	require.True(t, found, "the internal-authority policy must be rendered")
	return byPrincipal
}

// TestModuleAuthorityCallerKeepsTheModuleSurfaceBesideATenantEdge is the case the
// narrowing exists for and the one that used to escape it. A composed module
// that also consumes the module-visible tenant surface (`connect`) is the
// ORDINARY composition, not an exception; classifying it as a whole-tier caller
// handed it every internal method path, and since Istio matches on path with no
// port and `connect` shares its port with the multiplexed private `rest`
// listener, that grant was reachable with the internal credential the authority
// endpoint already requires.
func TestModuleAuthorityCallerKeepsTheModuleSurfaceBesideATenantEdge(t *testing.T) {
	serviceCatalog := readFixture(t, "../../../generated/service-catalog.json")
	documents := withService(t, readDeploymentDocuments(t), "marketing",
		"endpoints:\n    - name: http\n      visibility: public\n",
		"service-dependencies:\n    - name: accounts\n      endpoints:\n        - name: authority\n        - name: connect\nendpoints:\n    - name: http\n      visibility: public\n")
	documents = withService(t, documents, "marketing",
		"    mode: ssr\n", "    mode: ssr\n    service-account:\n        name: marketing\n")

	artifacts, err := cataloggen.BuildDeploymentArtifacts(serviceCatalog, documents)
	require.NoError(t, err)

	byPrincipal := internalAuthorityPathsByPrincipal(t, artifacts.MeshPolicy)
	module := byPrincipal["cluster.local/ns/platform-host/sa/marketing"]
	require.Len(t, module, len(business.ModuleAuthorityProcedures()),
		"a tenant-surface edge must not promote a module-authority caller to the whole internal tier")
	require.NotContains(t, module, "/saas.accounts.v1.ModuleCapabilitiesService/MintModuleWorkContext")
	require.NotContains(t, module, "/saas.accounts.v1.APIKeyService/ValidateAPIKey")
	require.NotContains(t, module, "/saas.accounts.v1.UsageService/ConsumeUsage")
	require.NotContains(t, module, "/saas.accounts.v1.WorkContextService/StartInstallationTask")
}

// A caller that declared neither a private endpoint nor the authority endpoint
// has no business on the internal tier and must appear in no rule at all.
func TestTenantOnlyCallerIsNotOnTheInternalAuthorityPolicy(t *testing.T) {
	serviceCatalog := readFixture(t, "../../../generated/service-catalog.json")
	documents := withService(t, readDeploymentDocuments(t), "marketing",
		"endpoints:\n    - name: http\n      visibility: public\n",
		"service-dependencies:\n    - name: accounts\n      endpoints:\n        - name: connect\nendpoints:\n    - name: http\n      visibility: public\n")
	documents = withService(t, documents, "marketing",
		"    mode: ssr\n", "    mode: ssr\n    service-account:\n        name: marketing\n")

	artifacts, err := cataloggen.BuildDeploymentArtifacts(serviceCatalog, documents)
	require.NoError(t, err)

	byPrincipal := internalAuthorityPathsByPrincipal(t, artifacts.MeshPolicy)
	require.NotContains(t, byPrincipal, "cluster.local/ns/platform-host/sa/marketing")
	require.Contains(t, byPrincipal, "cluster.local/ns/platform-host/sa/auth-gateway")
}

// The authority endpoint binds the port Codefly allocates for a named
// endpoint, keyed by the name a workspace composes the module under, so the
// module's own view records it as allocated at render and carries no port for
// it. A declared pod port would be a second, silently ignored source of the
// same fact, so it is refused — whatever its value.
func TestDeploymentTopologyAuthorityPortIsAllocatedAtRender(t *testing.T) {
	serviceCatalog := readFixture(t, "../../../generated/service-catalog.json")
	documents := readDeploymentDocuments(t)

	artifacts, err := cataloggen.BuildDeploymentArtifacts(serviceCatalog, documents)
	require.NoError(t, err)
	for _, service := range artifacts.Catalog.GetServices() {
		for _, endpoint := range service.GetEndpoints() {
			if (service.GetName() == "accounts" && endpoint.GetName() == "authority") ||
				(service.GetName() == "auth-gateway" && (endpoint.GetName() == "workload" || endpoint.GetName() == "hop")) {
				require.Zero(t, endpoint.GetPort(), "%s/%s is allocated at render", service.GetName(), endpoint.GetName())
			} else {
				require.NotZero(t, endpoint.GetPort(), "%s/%s declares its pod port", service.GetName(), endpoint.GetName())
			}
			require.Zero(t, endpoint.GetServicePort(), "%s/%s: Service ports exist only in a composing render", service.GetName(), endpoint.GetName())
		}
	}

	for _, port := range []string{"9091", "9090"} {
		_, err = cataloggen.BuildDeploymentArtifacts(serviceCatalog,
			withService(t, documents, "accounts", "        public-egress-ports:\n", "        endpoint-ports:\n            authority: "+port+"\n        public-egress-ports:\n"))
		require.ErrorContains(t, err, `endpoint "authority" declares pod port `+port)
	}
}

// A go-grpc service binds every endpoint on the port Codefly allocates for it,
// so it declares no pod port: the conventional endpoint of an API with its
// standard port to itself is allocated that port whatever the composition —
// connect on 8081, grpc on 9090, rest on 8080 — and a service that binds a
// fixed port (redis, postgres, vault, the Next.js server) keeps its
// declaration.
func TestDeploymentTopologyPodPortIsTheAllocationUnlessDeclared(t *testing.T) {
	serviceCatalog := readFixture(t, "../../../generated/service-catalog.json")
	artifacts, err := cataloggen.BuildDeploymentArtifacts(serviceCatalog, readDeploymentDocuments(t))
	require.NoError(t, err)
	ports := map[string]uint32{}
	for _, service := range artifacts.Catalog.GetServices() {
		for _, endpoint := range service.GetEndpoints() {
			ports[service.GetName()+"/"+endpoint.GetName()] = endpoint.GetPort()
		}
	}
	// auth-gateway/rest is 8080, and that is not a change to what any cell
	// deploys: core's network.DeployedEndpointPorts already allocates it 8080
	// without the hop endpoint. `rest` and `http` both standardise on 8080, so
	// while `workload` was the only `http` endpoint the two contended for it,
	// and core breaks that tie on API priority — standards.APIS() is
	// [grpc rest tcp http connect mcp], so REST outranks HTTP and `rest` wins
	// while `workload` takes a named port. This projection models only the
	// composition-independent half of that rule, so it refused to pick between
	// two contenders and recorded 0. A second `http` endpoint makes `workload`
	// unconventional, the contest disappears, and the projection can state the
	// port the render was choosing all along. Checked against core directly:
	// {grpc,rest,workload} allocates rest:8080 workload:46651, and adding
	// hop:http leaves both and adds hop:7231.
	for endpoint, want := range map[string]uint32{
		"accounts/connect": 8081, "accounts/grpc": 9090, "accounts/rest": 8080, "accounts/authority": 0,
		"auth-gateway/grpc": 9090, "auth-gateway/rest": 8080, "auth-gateway/workload": 0, "auth-gateway/hop": 0,
		"cache/read": 6379, "cache/write": 6379, "store/tcp": 5432, "vault/http": 8200,
		"frontend/http": 3000, "marketing/http": 3000,
	} {
		require.Equal(t, want, ports[endpoint], endpoint)
	}
}

// An Istio ALLOW policy with an empty `rules` denies every request to the
// workload it targets, so a topology in which nothing may reach the internal
// tier must fail generation rather than render a manifest that takes the owner
// off the mesh.
func TestDeploymentTopologyRefusesAnInternalTierWithNoCaller(t *testing.T) {
	serviceCatalog := readFixture(t, "../../../generated/service-catalog.json")
	documents := withService(t, readDeploymentDocuments(t), "auth-gateway",
		"    - name: accounts\n      endpoints:\n        - name: connect\n        - name: grpc\n        - name: rest\n", "")

	_, err := cataloggen.BuildDeploymentArtifacts(serviceCatalog, documents)
	require.ErrorContains(t, err, "declares no caller for it")
}

func TestDeploymentTopologyRequiresTheModuleAuthorityEndpoint(t *testing.T) {
	serviceCatalog := readFixture(t, "../../../generated/service-catalog.json")
	documents := readDeploymentDocuments(t)

	_, err := cataloggen.BuildDeploymentArtifacts(serviceCatalog,
		withModule(t, documents, "        - service: accounts\n          endpoint: authority\n          visibility: internal\n", ""))
	require.ErrorContains(t, err, "module interface must export accounts/authority")

	_, err = cataloggen.BuildDeploymentArtifacts(serviceCatalog,
		withService(t, documents, "accounts", "    - name: authority\n      api: grpc\n      visibility: internal\n", "    - name: authority\n      api: rest\n      visibility: internal\n"))
	require.ErrorContains(t, err, "must be a gRPC endpoint at module visibility")
}

package main

import (
	"context"
	"crypto/tls"
	"errors"
	"testing"

	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"

	accountsv1 "auth-gateway/pkg/gen/saas/accounts/v1"

	solutionhost "github.com/codefly-dev/authority/libraries/solutionhost/go"
	"github.com/stretchr/testify/require"
)

// A declared module is reached at the address its applied module manifest
// carries for the endpoint it declares — never at an address a registration
// records. These are the selection rule and the routing it feeds.

// moduleManifestBinding is an applied module manifest whose one workload runs
// service "documents", declaring the given endpoints.
func moduleManifestBinding(t *testing.T, endpoints ...solutionhost.Endpoint) *accountsv1.SolutionHostBindingState {
	t.Helper()
	manifest := &solutionhost.ModuleManifest{
		Schema: solutionhost.SchemaModuleManifestV1, Binding: "acme.test.documents", Alias: "documents",
		Kind: solutionhost.KindModule, Generation: 1,
		Host:      solutionhost.HostTarget{Coordinate: "example-host", Domain: "example"},
		Release:   solutionhost.Release{Publisher: "acme", Name: "documents", Version: "1.0.0"},
		Workloads: []solutionhost.Workload{{Service: "documents", Container: "documents"}, {Service: "store", Container: "store"}},
		Endpoints: endpoints,
	}
	body, err := solutionhost.Marshal(manifest)
	require.NoError(t, err)
	return &accountsv1.SolutionHostBindingState{
		BindingId: manifest.Binding,
		Applied: &accountsv1.SolutionHostBindingAppliedGeneration{SolutionId: "documents",
			Generation: &accountsv1.SolutionHostBindingGeneration{Generation: manifest.Generation, Document: string(body)}},
		Registration: &accountsv1.SolutionRegistration{SolutionId: "documents",
			Declared: &accountsv1.SolutionDeclaredBinding{BindingId: manifest.Binding, Generation: manifest.Generation,
				Kind: accountsv1.SolutionDeclaredKind_SOLUTION_DECLARED_KIND_MODULE}},
	}
}

func endpointOf(service, name, api string) solutionhost.Endpoint {
	return solutionhost.Endpoint{Name: name, Service: service, API: api, Address: "http://" + service + ":8080"}
}

func TestAModuleManifestOffersTheHTTPEndpointsOfItsWorkloads(t *testing.T) {
	binding := moduleManifestBinding(t, endpointOf("documents", "grpc", "grpc"), endpointOf("documents", "rest", "rest"))
	_, ok := appliedManifest(binding)
	require.True(t, ok)
	require.Equal(t, []moduleEndpoint{
		{Module: "documents", Service: "documents", Name: "rest", API: "rest", Address: "http://documents:8080"},
	}, appliedRouteEndpoints(binding), "only HTTP-family endpoints: not grpc")

	binding.Registration.SolutionId = "another"
	binding.Applied.SolutionId = "another"
	require.Empty(t, appliedRouteEndpoints(binding), "a manifest is routed only under its own alias")
}

// The production resolver answers the address the applied manifest carries,
// and refuses an endpoint that carries none.
func TestTheManifestAddressIsWhereAnEndpointLives(t *testing.T) {
	endpoint := appliedRouteEndpoints(moduleManifestBinding(t, endpointOf("documents", "rest", "rest")))[0]
	address, err := manifestEndpointAddress(context.Background(), endpoint)
	require.NoError(t, err)
	require.Equal(t, "http://documents:8080", address)
	endpoint.Address = ""
	_, err = manifestEndpointAddress(context.Background(), endpoint)
	require.Error(t, err)
}

// Of the endpoints a presence offers, the gateway forwards to the one the
// composition handed it an address for: exactly one, never chosen between.
func TestAModuleIsRoutedToTheEndpointTheCompositionAddressed(t *testing.T) {
	rest := moduleEndpoint{Module: "documents", Service: "documents", Name: "rest", API: "rest"}
	grpc := moduleEndpoint{Module: "documents", Service: "documents", Name: "grpc", API: "grpc"}
	for _, tc := range []struct {
		name      string
		addressed map[string]string
		want      string
	}{
		{"the one addressed endpoint", map[string]string{rest.String(): "http://documents.documents.svc.cluster.local:8080"}, "http://documents.documents.svc.cluster.local:8080"},
		{"none addressed", map[string]string{}, ""},
		{"two addressed", map[string]string{rest.String(): "http://localhost:8080", grpc.String(): "http://localhost:9090"}, ""},
		{"an address the policy refuses", map[string]string{rest.String(): "http://8.8.8.8:80"}, ""},
		{"a refused address beside one that answers", map[string]string{rest.String(): "http://localhost:8080", grpc.String(): "http://8.8.8.8:80"}, "http://localhost:8080"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cache := newSolutionRegistryCache(nil)
			cache.resolveEndpoint = func(_ context.Context, endpoint moduleEndpoint) (string, error) {
				if address, ok := tc.addressed[endpoint.String()]; ok {
					return address, nil
				}
				return "", errors.New("carrier absent")
			}
			upstreams := cache.resolveRouteUpstreams(context.Background(), map[string][]moduleEndpoint{"documents": {grpc, rest}})
			if tc.want == "" {
				require.NotContains(t, upstreams, "documents")
				return
			}
			require.Equal(t, tc.want, upstreams["documents"].String())
		})
	}
}

func TestAdmittedHTTPOriginKeepsTheSDKTransport(t *testing.T) {
	target := "accounts.example.test"
	for _, test := range []struct {
		transport credentials.TransportCredentials
		want      string
	}{
		{insecure.NewCredentials(), "http://" + target},
		{credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS12}), "https://" + target},
	} {
		if got := admittedHTTPOrigin(target, test.transport); got != test.want {
			t.Fatalf("admittedHTTPOrigin(%v) = %q; want %q", test.transport.Info(), got, test.want)
		}
	}
}

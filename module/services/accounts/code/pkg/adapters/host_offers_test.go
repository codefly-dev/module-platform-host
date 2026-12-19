package adapters

import (
	"testing"
	"time"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
	runnablev1 "github.com/codefly-dev/core/generated/go/codefly/runnable/v1"
	"github.com/codefly-dev/core/resources"
	"github.com/codefly-dev/core/runnable"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/known/durationpb"
)

const (
	offerRead  = "/tools.Solution/Read"
	offerWrite = "/tools.Solution/Write"
)

func offerScope(kind string, actions ...string) *basev1.WorkScopeV1 {
	return &basev1.WorkScopeV1{ResourceKind: kind, Actions: actions}
}

// preparedTool is one composed operation as `codefly generate
// runnable-bindings` delivers it, round-tripped through its encoding; an empty
// tool name uses Core's default exposure.
func preparedTool(t *testing.T, endpoint, method, tool string, effect runnablev1.ToolExposure_Effect, actions ...string) *runnablev1.PreparedBinding {
	t.Helper()
	p := &runnablev1.PreparedBinding{
		Operation: &runnablev1.PreparedOperation{Module: "proposals", Service: "api", Endpoint: endpoint, Spelling: method},
		Call:      &runnablev1.PreparedCall{Address: "https://proposals.invalid", Route: &runnablev1.PreparedCall_Connect{Connect: &runnablev1.ConnectProcedure{Procedure: method}}},
		Contract: &basev1.RunnableContract{Protocol: resources.RunnableServiceProtocolV1,
			Input:  &basev1.RunnableSchema{Fields: []*basev1.RunnableField{{Name: "id", Type: basev1.RunnableField_STRING}}},
			Output: &basev1.RunnableSchema{Fields: []*basev1.RunnableField{{Name: "title", Type: basev1.RunnableField_STRING}}}},
		Policy: &runnablev1.Operation{AttemptTimeout: durationpb.New(10 * time.Second), TotalTimeout: durationpb.New(30 * time.Second), MaxAttempts: 1,
			Backoff: durationpb.New(time.Second), Audience: "proposals", InvokeScopes: []*basev1.WorkScopeV1{offerScope("proposals.item", actions...)},
			Completion: basev1.RunnableExecution_COMPLETION_CALL},
	}
	if tool != "" {
		p.Policy.Tool = &runnablev1.ToolExposure{Name: tool, Description: "A proposals tool.", Effect: effect}
	}
	// Core v0.20.5 publishes every runnable. On the newer wire, exposure
	// metadata alone grants no publication. Set the owner's explicit choice
	// before encoding, including for published tools using a default name.
	msg := p.ProtoReflect()
	if field := msg.Descriptor().Fields().ByName("tool_published"); field != nil {
		msg.Set(field, protoreflect.ValueOfBool(true))
	}
	raw, err := runnable.EncodePrepared(p)
	require.NoError(t, err)
	out, err := runnable.DecodePrepared(raw)
	require.NoError(t, err)
	return out
}

// proposalsOffer is an offer as the core reads it: a solution with two roles,
// a binding to a module, and the solution's own two methods.
func proposalsOffer(approval domain.ConsentApproval) authority.ReviewedOffer {
	m := domain.Module{Name: "proposals", Principal: "proposals", Kind: domain.KindSolution, Generation: 3,
		Roles: map[string][]*basev1.WorkScopeV1{
			"user":  {offerScope("proposals.item", "read")},
			"admin": {offerScope("proposals.item", "read", "write")},
		},
		Bindings:         map[string]domain.Binding{"documents": {Audience: "documents", InvokeScopes: []*basev1.WorkScopeV1{offerScope("example-records", "read")}}},
		EdgeDependencies: []domain.EdgeDependency{{Module: "records", Presence: "required"}},
		Methods: map[string]domain.MethodPolicy{
			offerRead:              {Requires: []*basev1.WorkScopeV1{offerScope("proposals.item", "read")}},
			offerWrite:             {Requires: []*basev1.WorkScopeV1{offerScope("proposals.item", "write")}},
			"/tools.Solution/Open": {AnyCheckedCaller: true},
		},
	}
	return authority.ReviewedOffer{Approval: approval, Module: m, Modules: []domain.Module{m}}
}

// The projection is the local authority's: each role's operations, and the
// tool-exposed Connect bindings its scopes cover, one tool per name.
func TestAReviewedOfferShowsEachRolesOperationsAndTools(t *testing.T) {
	lookupRestricted := preparedTool(t, "connect", offerRead, "private_lookup", runnablev1.ToolExposure_EFFECT_READ_ONLY, "read")
	lookupRestricted.Policy.LookupScopes = []*basev1.WorkScopeV1{offerScope("proposals.private-outcome", "read")}
	lookupRestricted.Policy.InvokeScopes = append(lookupRestricted.Policy.InvokeScopes, lookupRestricted.Policy.LookupScopes...)
	raw, err := runnable.EncodePrepared(lookupRestricted)
	require.NoError(t, err)
	lookupRestricted, err = runnable.DecodePrepared(raw)
	require.NoError(t, err)
	bindings := map[string]*runnablev1.PreparedBinding{
		"PROPOSALS__API_CONNECT_LOOKUP":     lookupRestricted,
		"PROPOSALS__API_CONNECT_READ":       preparedTool(t, "connect", offerRead, "read_item", runnablev1.ToolExposure_EFFECT_READ_ONLY, "read"),
		"PROPOSALS__API_CONNECT_READ_AGAIN": preparedTool(t, "connect", offerRead, "", runnablev1.ToolExposure_EFFECT_READ_ONLY, "read"),
		"PROPOSALS__API_ALT_GRPC_READ":      preparedTool(t, "grpc", offerRead, "read_item", runnablev1.ToolExposure_EFFECT_READ_ONLY, "read"),
		"PROPOSALS__API_CONNECT_WRITE":      preparedTool(t, "connect", offerWrite, "write_item", runnablev1.ToolExposure_EFFECT_MUTATION, "write"),
	}
	// On a publication-aware wire the same read scopes and explicit
	// metadata must still leave an unpublished operation invisible.
	private := preparedTool(t, "connect", offerRead, "workflow_only", runnablev1.ToolExposure_EFFECT_READ_ONLY, "read")
	if field := private.ProtoReflect().Descriptor().Fields().ByName("tool_published"); field != nil {
		private.ProtoReflect().Clear(field)
		encoded, err := runnable.EncodePrepared(private)
		require.NoError(t, err)
		bindings["PROPOSALS__API_CONNECT_PRIVATE"], err = runnable.DecodePrepared(encoded)
		require.NoError(t, err)
	}
	approval := domain.ConsentApproval{TargetID: "proposals", Generation: 3, Digest: "sha256:offer"}
	review, err := reviewedOffer(proposalsOffer(approval), bindings)
	require.NoError(t, err)
	require.True(t, review.GetToolsComposed())
	require.Equal(t, "sha256:offer", review.GetApproval().GetDigest())
	require.Nil(t, review.GetInstallation(), "an uninstalled offer carries no installation")

	type toolInfo struct {
		operation, binding string
		write              bool
	}
	tools := map[string]map[string]toolInfo{}
	for _, role := range review.GetRoles() {
		tools[role.GetName()] = map[string]toolInfo{}
		for _, c := range role.GetCapabilities() {
			for _, tool := range c.GetTools() {
				require.NotContains(t, tools[role.GetName()], tool.GetName(), "duplicate tool exposure")
				tools[role.GetName()][tool.GetName()] = toolInfo{c.GetOperation(), tool.GetBinding(), tool.GetWrite()}
			}
		}
	}
	defaultTool, err := runnable.ToolFromPrepared(bindings["PROPOSALS__API_CONNECT_READ_AGAIN"])
	require.NoError(t, err)
	require.Equal(t, map[string]toolInfo{
		"read_item":           {offerRead, "PROPOSALS__API_CONNECT_READ", false},
		defaultTool.GetName(): {offerRead, "PROPOSALS__API_CONNECT_READ_AGAIN", defaultTool.GetEffect() != runnablev1.ToolExposure_EFFECT_READ_ONLY},
	}, tools["user"], "the user sees explicit and default tools, never Write, private lookup, or an any-caller operation")
	require.Equal(t, toolInfo{offerWrite, "PROPOSALS__API_CONNECT_WRITE", true}, tools["admin"]["write_item"])
	require.NotContains(t, tools["admin"], "private_lookup")
	require.NotContains(t, tools["admin"], "workflow_only")

	require.Len(t, review.GetCeiling(), 1)
	require.Equal(t, "documents", review.GetCeiling()[0].GetModule())
	require.Equal(t, []string{"read"}, review.GetCeiling()[0].GetScopes()[0].GetActions())
}

// A module the declaration depends on is not a binding: it reaches the wire as
// an edge dependency with its presence, apart from the ceiling, so a page that
// lists only the ceiling would say "no other module" of a solution that does
// not work without one.
func TestAReviewedOfferCarriesEdgeDependenciesApartFromTheCeiling(t *testing.T) {
	offer := proposalsOffer(domain.ConsentApproval{})
	offer.Module.Bindings = nil
	review, err := reviewedOffer(offer, nil)
	require.NoError(t, err)
	require.Empty(t, review.GetCeiling(), "a solution binding nothing has an empty ceiling")
	require.Len(t, review.GetEdgeDependencies(), 1)
	require.Equal(t, "records", review.GetEdgeDependencies()[0].GetModule())
	require.Equal(t, "required", review.GetEdgeDependencies()[0].GetPresence())
}

// A role whose scopes no delivered operation requires covers nothing: the core
// joined it against every delivered module's method policies and found none,
// so the empty capabilities are its answer, carried as such.
func TestARoleNoDeliveredOperationRequiresCoversNone(t *testing.T) {
	offer := proposalsOffer(domain.ConsentApproval{})
	offer.Module.Roles = map[string][]*basev1.WorkScopeV1{"assistant": {offerScope("proposals.assistant", "use")}}
	offer.Modules = []domain.Module{offer.Module}
	review, err := reviewedOffer(offer, nil)
	require.NoError(t, err)
	require.Len(t, review.GetRoles(), 1)
	require.Equal(t, "assistant", review.GetRoles()[0].GetName())
	require.Empty(t, review.GetRoles()[0].GetCapabilities())
	require.NotEmpty(t, review.GetRoles()[0].GetScopes(), "the role's own scopes are still stated")
}

// A read the core answers without the consent tuple carries none, and a host
// with no composed bindings says so rather than listing no tool silently.
func TestAReviewWithoutTheTupleCarriesNone(t *testing.T) {
	review, err := reviewedOffer(proposalsOffer(domain.ConsentApproval{}), nil)
	require.NoError(t, err)
	require.Nil(t, review.GetApproval())
	require.False(t, review.GetToolsComposed())
	for _, role := range review.GetRoles() {
		require.NotEmpty(t, role.GetCapabilities(), "role %s still reaches its operations", role.GetName())
		for _, c := range role.GetCapabilities() {
			require.Empty(t, c.GetTools())
		}
	}
}

// A failed shared projection is an authority refusal, not an empty tool list.
func TestAReviewedOfferPreservesTheSharedProjectionRefusal(t *testing.T) {
	binding := preparedTool(t, "connect", offerRead, "read_item", runnablev1.ToolExposure_EFFECT_READ_ONLY, "read")
	binding.Contract = nil
	_, err := reviewedOffer(proposalsOffer(domain.ConsentApproval{}), map[string]*runnablev1.PreparedBinding{"BROKEN": binding})
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
	require.Contains(t, status.Convert(err).Message(), "the composed binding BROKEN is not a valid tool")
}

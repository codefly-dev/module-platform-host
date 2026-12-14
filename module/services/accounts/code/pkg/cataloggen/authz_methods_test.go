package cataloggen_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"accounts/pkg/business"
	"accounts/pkg/cataloggen"
	catalogv1 "accounts/pkg/gen/saas/catalog/v1"
	policyv1 "accounts/pkg/gen/saas/policy/v1"
)

func TestAuthorizationCatalogCompilationAndPolicyProjection(t *testing.T) {
	serviceDocument := readFixture(t, "../../../generated/service-catalog.json")
	catalog, err := cataloggen.BuildAuthorizationCatalog(serviceDocument)
	require.NoError(t, err)
	require.NoError(t, cataloggen.ValidateAuthorizationCatalog(catalog))
	require.Equal(t, "saas.authz.methods.v1", catalog.GetSchemaVersion())
	require.Equal(t, "accounts", catalog.GetOwner().GetService())

	// Security-invariant coverage counts. These deliberately do NOT track the
	// raw method total (that churns on every endpoint and is already pinned
	// byte-for-byte by the generated/authz-methods.json fixture-equality
	// below) — they encode posture that a reviewer wants flagged if it moves.
	var internalCount, failClosedCount, factorAttemptCount int
	for _, method := range catalog.GetMethods() {
		require.Regexp(t, `^[0-9a-f]{64}$`, method.GetPolicySha256())
		if method.GetPolicy().GetExposure() == policyv1.Exposure_EXPOSURE_INTERNAL {
			internalCount++
		}
		if method.GetRateLimitBackendFailureMode() == catalogv1.RateLimitBackendFailureMode_RATE_LIMIT_BACKEND_FAILURE_MODE_FAIL_CLOSED {
			failClosedCount++
		}
		if method.GetPolicy().GetAuthenticationFactorAttempt() {
			factorAttemptCount++
			require.Contains(t, method.GetProcedure(), "Complete")
		}
	}
	// Artifact approval/authorization/revocation and current installation lookup
	// are internal module capabilities, never public caller endpoints; so is the
	// declared-presence RPC this branch adds. Base 49, main +4, this branch +1;
	// then -2 when MintModuleRegistration and MintSolutionRegistration were
	// deleted with their secrets (#1056), and +1 for the live-authority read a
	// callee's verifier asks (#1107), +1 for the issuer's admission of a
	// bearer-less module route's capability (AdmitWorkloadOperation), +1
	// for the composition interface's ApplyManifest, and +1 for the gateway's
	// record of a call its hop refused (RecordHopRefusal). Picking either
	// side's number would be silently wrong, so this is read off the
	// regenerated generated/authz-methods.json.
	require.Equal(t, 56, internalCount)   // ApplyManifest now authenticates its signed carrier on the tenant listener
	require.Equal(t, 40, failClosedCount) // +4: the audit interface's DeclareEventTypes and Emit and the notification interface's NotifyUser and NotifyOrgAdmins, each a workload call rate-limited as authentication like the access interface's and so fail-closed; +7: the access interface (Grant, Revoke, ListGrants, Forget, Check, CheckBatch, ListViewerGrants), each a workload call rate-limited as authentication like the artifact interface's and so fail-closed; +1: AuthService/GetProviderSignOut, the provider's RP-initiated logout URL, rate-limited as authentication like every other pre-credential route and so fail-closed; +3: the artifact interface's Approve, Authorize and Revoke, authenticated by the module's workload credential; +1: signed composition delivery; +2: the session interface's SignIn and ListFixturePeople are rate-limited as authentication and fail closed; +4: the authority interface's workload-credential calls (RegisterAdmissionKey, AttachResource, DetachResource, AuthorizeTransfer); +1: the installation interface's Current, authenticated by the module's workload credential
	require.Equal(t, 2, factorAttemptCount)
	require.Equal(
		t,
		policyv1.Exposure_EXPOSURE_AUTHENTICATED,
		methodByProcedure(catalog, "/saas.accounts.v1.WorkContextService/ExchangeAudience").GetPolicy().GetExposure(),
	)
	require.Equal(
		t,
		policyv1.Exposure_EXPOSURE_AUTHENTICATED,
		methodByProcedure(catalog, "/saas.accounts.v1.UsageService/GetUsageHistory").GetPolicy().GetExposure(),
	)
}

func TestAuthorizationArtifactsAreDeterministicAndCurrent(t *testing.T) {
	serviceDocument := readFixture(t, "../../../generated/service-catalog.json")
	authz, err := cataloggen.BuildAuthorizationCatalog(serviceDocument)
	require.NoError(t, err)

	first, err := cataloggen.RenderAuthorizationCatalogJSON(authz)
	require.NoError(t, err)
	second, err := cataloggen.RenderAuthorizationCatalogJSON(authz)
	require.NoError(t, err)
	require.Equal(t, first, second)
	require.Equal(t, string(readFixture(t, "../../../generated/authz-methods.json")), string(first), "run: go generate ./pkg/cataloggen")

	parsed := &catalogv1.AuthorizationCatalog{}
	require.NoError(t, (protojson.UnmarshalOptions{DiscardUnknown: false}).Unmarshal(first, parsed))
	require.True(t, proto.Equal(authz, parsed))

	service := &catalogv1.ServiceCatalog{}
	require.NoError(t, (protojson.UnmarshalOptions{DiscardUnknown: false}).Unmarshal(serviceDocument, service))
	goDocument, err := cataloggen.RenderAuthGatewayAuthorizationMetadata(authz, service)
	require.NoError(t, err)
	require.Equal(t, string(readFixture(t, "../../../../auth-gateway/code/authz_catalog_gen.go")), string(goDocument), "run: go generate ./pkg/cataloggen")
	// The byte-equality above already pins every generated line; assert only
	// that the runtime doc keeps its two-section shape, not exact row counts.
	runtimeSections := strings.Split(string(goDocument), "var generatedRESTProcedureByRoute")
	require.Len(t, runtimeSections, 2)
}

func methodByProcedure(
	catalog *catalogv1.AuthorizationCatalog,
	procedure string,
) *catalogv1.AuthorizationMethod {
	for _, method := range catalog.GetMethods() {
		if method.GetProcedure() == procedure {
			return method
		}
	}
	return nil
}

func TestAuthorizationCatalogValidationRejectsUnsafeDrift(t *testing.T) {
	catalog, err := cataloggen.BuildAuthorizationCatalog(readFixture(t, "../../../generated/service-catalog.json"))
	require.NoError(t, err)

	wrongSchema := proto.Clone(catalog).(*catalogv1.AuthorizationCatalog)
	wrongSchema.SchemaVersion = "saas.authz.methods.v2"
	require.ErrorContains(t, cataloggen.ValidateAuthorizationCatalog(wrongSchema), "unsupported")

	wrongHash := proto.Clone(catalog).(*catalogv1.AuthorizationCatalog)
	wrongHash.Methods[0].PolicySha256 = strings.Repeat("0", 64)
	require.ErrorContains(t, cataloggen.ValidateAuthorizationCatalog(wrongHash), "policy hash")

	// Drift on a method whose class fails open: one that already fails
	// closed would not drift.
	wrongFailureMode := proto.Clone(catalog).(*catalogv1.AuthorizationCatalog)
	failsOpen := slices.IndexFunc(wrongFailureMode.Methods, func(m *catalogv1.AuthorizationMethod) bool {
		return m.GetRateLimitBackendFailureMode() != catalogv1.RateLimitBackendFailureMode_RATE_LIMIT_BACKEND_FAILURE_MODE_FAIL_CLOSED
	})
	require.GreaterOrEqual(t, failsOpen, 0)
	wrongFailureMode.Methods[failsOpen].RateLimitBackendFailureMode = catalogv1.RateLimitBackendFailureMode_RATE_LIMIT_BACKEND_FAILURE_MODE_FAIL_CLOSED
	require.ErrorContains(t, cataloggen.ValidateAuthorizationCatalog(wrongFailureMode), "failure mode")

	// A factor attempt on a method that is not a public secret authentication
	// request: one that is (a workload-credential call) would be admissible.
	invalidFactor := proto.Clone(catalog).(*catalogv1.AuthorizationCatalog)
	authenticated := slices.IndexFunc(invalidFactor.Methods, func(m *catalogv1.AuthorizationMethod) bool {
		return m.GetPolicy().GetExposure() == policyv1.Exposure_EXPOSURE_AUTHENTICATED
	})
	require.GreaterOrEqual(t, authenticated, 0)
	invalidFactor.Methods[authenticated].Policy.AuthenticationFactorAttempt = true
	require.ErrorContains(t, cataloggen.ValidateAuthorizationCatalog(invalidFactor), "authentication-factor")

	invalidCondition := proto.Clone(catalog).(*catalogv1.AuthorizationCatalog)
	invalidCondition.Methods[0].Policy.Conditions = []*policyv1.Condition{
		{Attribute: policyv1.ConditionAttribute_CONDITION_ATTRIBUTE_STATUS},
	}
	require.ErrorContains(t, cataloggen.ValidateAuthorizationCatalog(invalidCondition), "attribute condition")

	unregisteredEvent := proto.Clone(catalog).(*catalogv1.AuthorizationCatalog)
	unregisteredEvent.Methods[0].Policy.Audit = &policyv1.AuditPolicy{
		Emission: policyv1.AuditEmission_AUDIT_EMISSION_SUCCESS,
		Events:   []string{"nope.not_real"},
	}
	require.ErrorContains(t, cataloggen.ValidateAuthorizationCatalog(unregisteredEvent), "not registered")
}

// The interceptor decides from protobuf descriptors; the generated catalog is
// what every other consumer — the gateway metadata, the authorization gates,
// a downstream reader — sees. A procedure the interceptor can deny must be one
// the catalog names with the same requirement, or the two notions of "forbidden
// while impersonating" drift apart exactly as the hand-maintained policy file
// they replace did.
func TestImpersonationRestrictionsMatchTheDescriptorsTheInterceptorReads(t *testing.T) {
	catalog, err := cataloggen.BuildAuthorizationCatalog(readFixture(t, "../../../generated/service-catalog.json"))
	require.NoError(t, err)

	catalogued := make(map[string]bool)
	for _, method := range catalog.GetMethods() {
		if method.GetPolicy().GetImpersonation() ==
			policyv1.ImpersonationRequirement_IMPERSONATION_REQUIREMENT_FORBIDDEN {
			catalogued[method.GetProcedure()] = true
		}
	}

	enforced := make(map[string]bool)
	for _, policy := range business.RPCPolicies() {
		if business.ImpersonationForbidden(policy) {
			enforced[policy.FullMethod] = true
			require.NotNil(t, methodByProcedure(catalog, policy.FullMethod),
				"the interceptor can deny a procedure the catalog does not know")
		}
	}

	require.Equal(t, catalogued, enforced)
	require.Len(t, enforced, 100) // +2: SuspendAuthoritySubject and ResumeAuthoritySubject, the operator's kill switches on PlatformAdminService; +2: AddFixtureTeamMember and RemoveFixtureTeamMember, published with session 0.6.1 and answered Unimplemented here; +3: Suspend, Resume and ListSuspensions, the kill switches of the authority interface; 75 of the API package (56, and the 19 durable grants of impersonation_durable_grant_test.go) + OpenTeamCast, ListCastableTeams, OpenRoleView, Issue, Delegate, RevokeDelegation, GetDelegation, Install, Review, GrantRole, RevokeRole, ListRoleGrants, List, ListHeld, Current, ListOffers, ReviewOffer of the implemented interfaces; Check and ListResources are public, authenticated by the token they check, and End (session 0.6.0)
}

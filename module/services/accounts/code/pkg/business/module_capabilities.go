// Package business — the module-facing platform capability surface (issue #463).
//
// A sibling module on its own database cannot join the Platform Host transaction
// or reach the in-process job store, so it uses this surface to enqueue and
// lease durable jobs, notify users, request approvals, and emit typed audit
// events. The RPC adapter authenticates the caller from the forwarded Work
// Context and hands these methods a ModuleCaller; every method here re-derives
// authority from the per-principal registry, so the guard is enforced once, in
// one place, regardless of transport.
//
// The producer contract is at-least-once with idempotency keys: the caller
// cannot commit its outbox row inside the saas mutation the way the in-process
// producer does, so it retries against the (direction, scope, queue, source,
// idempotency_key) uniqueness and request_fingerprint dedupe described in
// module/JOBS.md.
package business

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"accounts/pkg/datasource/github"
	"accounts/pkg/eventcatalog"
	"accounts/pkg/events"
	gen "accounts/pkg/gen/saas/accounts/v1"
	jobsv1 "accounts/pkg/gen/saas/jobs/v1"
	"accounts/pkg/infra/storetx"
	"accounts/pkg/jobs"

	"github.com/codefly-dev/core/wool"
	"github.com/google/uuid"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// ModulePrincipalGrant declares what a module service principal may do on the
// capability surface. Queues bounds the queues it may enqueue to and claim from;
// Namespaces bounds the event namespaces it may publish into (the leading dotted
// segment of an event type); Resources names the permission resource types the
// module's own content is governed by, which is how the host authorizes reads of
// content it does not itself hold; CrossTenant lets it act on tenants other than
// its bound org and enqueue global (inbox-worker) jobs — the authority an inbox
// worker needs to service every tenant's deliveries on its queue. Tenant is the
// org a single-tenant module is bound to, which its minted Work Context carries;
// a cross-tenant module names the tenant per mint instead.
// ModuleWorkload is one Kubernetes identity this principal's pods run as, and
// the container within them that authenticates. It is the applied manifest's
// (service, container) spelled by the cell's rule: the namespace is the
// module's, the ServiceAccount the service's.
//
// WHY THE DECLARATION HOLDS THIS AT ALL. Execution binding is unconditional, so
// `BindExecution` is the only thing authenticating a module mint — and it takes
// the principal as an INPUT. On its own that leaves the principal a bare claim:
// a module presenting its own perfectly valid service-account token could name
// ANOTHER module's prefix and be minted that module's authority. The shared
// secret used to bind the prefix to the caller; removing it without this would
// have removed the binding.
//
// So the declaration says which workload a principal IS, the TokenReview says
// which workload the caller is, and a mismatch is a refusal. The prefix becomes
// a claim the host can check rather than one it has to believe.
//
// THE CONTAINER IS DECLARED, NOT CHOSEN. Reading it from the manifest means
// nothing about the identity is the caller's to pick — the prefix is checked,
// the pod comes from the token, and the container comes from here.
type ModuleWorkload struct {
	ServiceAccount string `json:"service_account"`
	Namespace      string `json:"namespace"`
	Container      string `json:"container"`
}

// declared reports whether the workload is fully stated. All three or none: a
// partial workload would check the parts it has and silently skip the rest,
// which is the whole-or-absent trap.
func (w ModuleWorkload) declared() bool {
	return w.ServiceAccount != "" && w.Namespace != "" && w.Container != ""
}

// dns1123LabelPattern is Kubernetes' DNS-1123 label rule, which a service
// account, a namespace and a container name must each satisfy to name a real
// object.
//
// Deliberately NOT registrationIdentityPattern, which has the same shape today.
// That one mirrors the gateway's catalog-identity rule and is free to change
// with the router; this one is Kubernetes' and changes only when Kubernetes
// does. Sharing them would let a routing decision silently redefine what can
// name a pod.
var dns1123LabelPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$`)

const dns1123LabelMaxLength = 63

// validateForm refuses a workload whose three values are PRESENT but cannot
// name a real Kubernetes object.
//
// declared() catches absence; this catches malformation, and the difference
// matters because of where the second one used to surface. A trailing space or
// an uppercase letter parsed cleanly and the host booted; then every mint
// compared the declared value against the TokenReview's real one and returned
// ErrExecutionIdentityMismatch — "X is declared to run as A/B, the presented
// token authenticates C/D". That is a verdict that the CALLER is lying, so a
// one-character typo in a declaration sent the operator to audit the module.
// Caught here, they read one line naming the entry and the field.
//
// Trim-difference is REFUSED rather than trimmed. Silently trimming would make
// the value the host compares differ from the value the composition rendered,
// which is a drift nothing downstream can see — the same reason a canonicalized
// tenant is parsed rather than patched.
func (w ModuleWorkload) validateForm(prefix string) error {
	for _, field := range []struct{ name, value string }{
		{"service_account", w.ServiceAccount},
		{"namespace", w.Namespace},
		{"container", w.Container},
	} {
		if trimmed := strings.TrimSpace(field.value); trimmed != field.value {
			return fmt.Errorf(
				"module principal %q declares workload %s %q with leading or trailing whitespace: "+
					"it is refused rather than trimmed, because a trimmed value no longer equals what "+
					"the composition rendered and every mint would then be denied as an identity mismatch",
				prefix, field.name, field.value)
		}
		if len(field.value) > dns1123LabelMaxLength || !dns1123LabelPattern.MatchString(field.value) {
			return fmt.Errorf(
				"module principal %q declares workload %s %q, which is not a DNS-1123 label "+
					"(lowercase alphanumerics and hyphens, starting and ending alphanumeric, "+
					"at most %d characters): it can never name a real Kubernetes object, so every "+
					"mint for this principal would be denied as an identity mismatch",
				prefix, field.name, field.value, dns1123LabelMaxLength)
		}
	}
	return nil
}

type ModulePrincipalGrant struct {
	// PresenceBinding is the durable registry key proven by delivered authority.
	PresenceGeneration uint64                              `json:"-"`
	PresenceBinding    string                              `json:"presence_binding,omitempty"`
	ArtifactPolicies   map[string]ExecutableArtifactPolicy `json:"artifact_policies"`
	ReadAudiences      map[string]ModuleReadAudience       `json:"read_audiences"`
	OperationAudiences map[string]ModuleOperationAudience  `json:"operation_audiences"`
	Prefix             string
	Queues             []string
	Namespaces         []string
	// ExternalNamespaces is the subset of Namespaces whose declared audit event
	// types may be delivered outside the platform, to a tenant's own outbound
	// webhook endpoint. It is the operator's half of that decision: the producer
	// declares which of its facts are customer-facing (`visibility: external`),
	// and this says whether the producer may send anything out at all. Empty
	// grants nothing, so a composition that says nothing keeps every declared
	// type inside the platform.
	ExternalNamespaces []string
	Resources          []string
	CrossTenant        bool
	Tenant             string

	// Workloads are the Kubernetes identities this principal runs as: every
	// workload its applied manifest lists. At least one is required: see
	// ModuleWorkload for why a principal without one cannot be authenticated
	// at all.
	Workloads []ModuleWorkload
}

func (g ModulePrincipalGrant) allowsQueue(queue string) bool {
	for _, q := range g.Queues {
		if q == queue {
			return true
		}
	}
	return false
}

// allowsResource reports whether the principal's own content is governed by the
// given permission resource type. The registry is the allowlist, so a module
// that declares no resources may place nothing (fail-closed).
func (g ModulePrincipalGrant) allowsResource(resource string) bool {
	for _, r := range g.Resources {
		if r == resource {
			return true
		}
	}
	return false
}

// allowsNamespace reports whether the principal may publish an event whose
// namespace is the given leading segment. The registry is the allowlist, so an
// empty Namespaces denies every publish (fail-closed).
func (g ModulePrincipalGrant) allowsNamespace(namespace string) bool {
	for _, n := range g.Namespaces {
		if n == namespace {
			return true
		}
	}
	return false
}

// allowsExternalNamespace reports whether the operator granted this principal's
// declared audit types in the namespace the right to leave the platform. Empty
// denies every namespace (fail-closed): a fact leaves on an explicit grant,
// never on the absence of one.
func (g ModulePrincipalGrant) allowsExternalNamespace(namespace string) bool {
	for _, n := range g.ExternalNamespaces {
		if n == namespace {
			return true
		}
	}
	return false
}

// HostScopeRoles and HostScopeAudit are the permission resource types this host
// reads out of a *sealed capability* to decide something of its own, rather than
// authorizing them node by node the way it authorizes module content:
// ListReadableSourceCollections reads them from the presented claims to decide
// how much of a collection's metadata to disclose (its grants, its sync
// requester).
//
// They are therefore reserved: a composition may not declare one as the content
// of a module. The content-read branch admits an unscoped `read` of declared
// content on a node grant or share precisely because the host re-authorizes
// every such read per node — and that justification is simply false for a type
// the host reads straight off the claims. Declaring `roles` here would let one
// collection grant mint `roles:read` and so disclose who holds a grant on every
// collection the holder can see, which an organization-wide role assignment was
// the only way to reach before.
//
// The grant is administrator-written text this host cannot otherwise check, so
// the refusal belongs where the envelope is written — the write is rejected
// naming the principal — instead of quietly changing who may mint what.
const (
	HostScopeRoles = "roles"
	HostScopeAudit = "audit"
)

// IsHostSealedScopeResource reports whether a permission resource type is one
// the host reads out of a sealed capability for its own decisions. Anything
// added to the constants above — or any new host decision taken from a
// capability's sealed scopes — belongs in this set.
func IsHostSealedScopeResource(resource string) bool {
	return resource == HostScopeRoles || resource == HostScopeAudit
}

// ModulePrincipalRegistry maps a module service principal id to its grant.
type ModulePrincipalRegistry map[string]ModulePrincipalGrant

// ContentResources is the union of the permission resource types every composed
// module declares its content under, sorted and deduplicated.
//
// The host owns permissions but holds no domain content, so it cannot name the
// resource a collection's documents, rows or models are governed by — only the
// composition knows which modules it composed. Reading the union from the
// declared registry is what keeps that knowledge out of this module: nothing
// here spells a consumer's noun, and a composition that declares none gets an
// empty set, which authorizes nothing (fail-closed).
func (r ModulePrincipalRegistry) ContentResources() []string {
	seen := make(map[string]struct{})
	for _, grant := range r {
		for _, resource := range grant.Resources {
			if resource != "" {
				seen[resource] = struct{}{}
			}
		}
	}
	resources := make([]string, 0, len(seen))
	for resource := range seen {
		resources = append(resources, resource)
	}
	slices.Sort(resources)
	return resources
}

// ModulePrincipalID is the service principal a composed module acts as. It is
// derived from the module's registration prefix — the same identity the
// registration broker binds as the credential's `sub` — so a composition
// declares a module's authority under the name it already federates with rather
// than inventing an opaque id, and every side computes the same value without
// coordinating. A UUID is what the identity columns downstream (the actor-chain
// journal, audit actors) are typed as.
func ModulePrincipalID(prefix string) string {
	return uuid.NewSHA1(uuid.NameSpaceURL, []byte("https://codefly.dev/module-principal/"+prefix)).String()
}

// RegistryIDOf resolves the principal a capability names to the registry id of
// the declared module it is, and reports false for every other principal.
//
// A module is named by its NAME wherever the host interface states it: the
// actor of a hop, the owner of a headless operation context, the principal an
// installed operation binding (<organisation>/<module>/<binding>) is granted
// to. The registry id (ModulePrincipalID) is this host's storage identity and
// is still what the capabilities the interface does not issue carry, so it
// resolves too. The two never overlap: a module name never parses as a UUID
// (ValidateModulePrincipalGrant refuses one), so a principal spelled as an id
// is looked up as an id and nothing else, and a name only as the entry
// declared under exactly that name.
func (r ModulePrincipalRegistry) RegistryIDOf(principal string) (string, bool) {
	if principal == "" {
		return "", false
	}
	id := moduleRegistryKey(principal)
	grant, declared := r[id]
	if !declared || (id != principal && grant.Prefix != principal) {
		return "", false
	}
	return id, true
}

// moduleRegistryKey is the registry key a principal is looked up under: itself
// when it is spelled as an id, the id its name derives otherwise.
func moduleRegistryKey(principal string) string {
	if _, err := uuid.Parse(principal); err == nil {
		return principal
	}
	return ModulePrincipalID(principal)
}

// canonicalModuleTenant parses a principal's tenant and returns its canonical
// spelling.
//
// The tenant is sealed into a signed capability and compared against
// organization ids, so a malformed one cannot be caught downstream: it signs,
// then silently matches no tenant and drops the org from its own audit record. A
// well-formed one is canonicalized for the same reason: every comparison
// downstream is a string compare against the lowercase hyphenated id Postgres
// returns, so an uppercase, braced, urn:uuid: or unhyphenated spelling would
// pass a parse and then match its own organization nowhere.
func canonicalModuleTenant(prefix, raw string) (string, error) {
	// Empty is the envelope's shared tenancy. It does not select an organization:
	// every capability still requires its own bound org and live installation.
	if raw == "" {
		return "", nil
	}
	tenant, err := uuid.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("module principal %q must declare its tenant as an organization id: %w", prefix, err)
	}
	return tenant.String(), nil
}

// validateModulePrincipalPrefix refuses a key that cannot be a module prefix.
//
// A principal id is a valid module prefix by pattern, so an entry keyed by the
// opaque principal id would otherwise parse into a principal no module can ever
// be, and every call would be denied for a reason that names the caller rather
// than the stale record.
func validateModulePrincipalPrefix(prefix string) error {
	if err := uuid.Validate(prefix); err == nil {
		return fmt.Errorf("module principals are keyed by module prefix, not principal id: %q", prefix)
	}
	if !registrationIdentityPattern.MatchString(prefix) || len(prefix) > 63 {
		return fmt.Errorf("invalid module prefix %q", prefix)
	}
	return nil
}

// validateModulePrincipalCeiling holds one principal's grant to every rule a
// grant must satisfy EXCEPT its workload — the part a platform administrator
// writes into the envelope. The workload is not theirs to write: it is read
// from the applied presence document the principal's authority names, so the
// envelope carries none and the derived registry entry is checked whole by
// ValidateModulePrincipalGrant.
//
// These are the rules the boot-time registry parser applied, unchanged, so the
// ceiling a super_admin writes at runtime is held to exactly what a composition
// was held to at boot.
func validateModulePrincipalCeiling(prefix string, grant ModulePrincipalGrant) error {
	if err := validateModulePrincipalPrefix(prefix); err != nil {
		return err
	}
	canonical, err := canonicalModuleTenant(prefix, grant.Tenant)
	if err != nil {
		return err
	}
	if canonical != grant.Tenant {
		return fmt.Errorf("module principal %q declares tenant %q, which is not the canonical spelling %q", prefix, grant.Tenant, canonical)
	}
	if err := validateArtifactPolicies(grant.ArtifactPolicies); err != nil {
		return fmt.Errorf("module %q: %w", prefix, err)
	}
	if err := validateReadAudiences(prefix, grant.ReadAudiences); err != nil {
		return err
	}
	if err := validateOperationAudiences(prefix, grant.OperationAudiences); err != nil {
		return err
	}
	if err := validateInstallableGrant(prefix, grant); err != nil {
		return err
	}
	for _, resource := range grant.Resources {
		if IsHostSealedScopeResource(resource) {
			return fmt.Errorf(
				"module principal %q may not declare %q as its content: the host reads that permission out of a sealed capability for its own decisions, so a node grant must never stand in for a role assignment on it",
				prefix, resource,
			)
		}
	}
	// An external namespace the entry does not also bind is a grant that
	// cannot mean what it says: the solution can declare nothing there, so the
	// grant would sit in the registry looking like permission to send a type
	// that can never be admitted.
	for _, namespace := range grant.ExternalNamespaces {
		if !slices.Contains(grant.Namespaces, namespace) {
			return fmt.Errorf(
				"module principal %q grants external delivery for namespace %q, which is not among its bound namespaces %v",
				prefix, namespace, grant.Namespaces)
		}
	}
	return nil
}

// ValidateModulePrincipalGrant holds one complete registry entry — ceiling and
// workload — to every rule. The registry reconciler runs it over every entry it
// derives before the entry can serve, so a derivation defect omits that one
// principal by name instead of installing an entry the boot parser would have
// refused.
//
// The workload is required: a principal with no declared workload can never be
// authenticated — execution binding is unconditional and has nothing to compare
// the reviewed service account against — so an entry missing it cannot work,
// and saying so here names the entry instead of leaving every one of its calls
// refused as "denied".
func ValidateModulePrincipalGrant(prefix string, grant ModulePrincipalGrant) error {
	// A module's name is the principal every capability it exercises names it
	// by, beside the person and agent ids those capabilities carry, which are
	// UUIDs. A name spelled as one would collide with them (RegistryIDOf).
	if _, err := uuid.Parse(prefix); err == nil {
		return fmt.Errorf("module principal %q is named as an id: a module's name is its principal in every capability it exercises, so it must never read as a principal id", prefix)
	}
	if slices.Contains(grant.Queues, InstallationStepQueue) {
		return fmt.Errorf("principal %q asks for host-only queue %q", prefix, InstallationStepQueue)
	}

	if grant.Prefix != prefix {
		return fmt.Errorf("module principal %q carries prefix %q", prefix, grant.Prefix)
	}
	if err := validateModulePrincipalCeiling(prefix, grant); err != nil {
		return err
	}
	if len(grant.Workloads) == 0 {
		return fmt.Errorf(
			"module principal %q must declare its workload identity (service_account, namespace, container): "+
				"execution binding is unconditional, so without it the host cannot tell this principal's pods "+
				"from any other caller holding a valid token",
			prefix)
	}
	for _, workload := range grant.Workloads {
		if !workload.declared() {
			return fmt.Errorf("module principal %q declares a workload missing its service_account, namespace or container", prefix)
		}
		if err := workload.validateForm(prefix); err != nil {
			return err
		}
	}
	return nil
}

// ModuleCaller is the authenticated module service principal, as the RPC adapter
// derived it from the forwarded Work Context.
type ModuleCaller struct {
	PrincipalID string // the acting service principal (subject) id
	BoundOrg    string // the tenant the principal is bound to

	// Sealed is what the credential CLAIMED at mint, when it claims anything.
	//
	// Nil, and every field within it nil, means "this credential makes no claim
	// about that term" — which is every credential until the Work Context
	// cutover. Pointers rather than values precisely so absence and zero stay
	// distinguishable: a zero installation revision is a real revision, so
	// defaulting absence to zero would make the check PASS for exactly the
	// credentials that claim nothing.
	Sealed *SealedModuleAuthority
}

// grant resolves the caller's declared authority. An unknown principal is
// denied — the registry is the allowlist, so a nil/empty registry fails closed.
func (s *Service) moduleGrant(caller ModuleCaller) (ModulePrincipalGrant, error) {
	if caller.PrincipalID == "" {
		return ModulePrincipalGrant{}, status.Error(codes.Unauthenticated, "module caller identity required")
	}
	grant, ok := s.declaredModules()[caller.PrincipalID]
	if !ok {
		// A registry fenced by a newer committed ceiling holds nothing, and the
		// refusal says so: the caller's retry succeeds once a pass derives the
		// current registry, which a plain "not registered" would not tell it.
		if s.moduleRegistryFenced() {
			s.requestRegistryPass()
			return ModulePrincipalGrant{}, wrapStatus(codes.Unavailable, ErrModuleRegistryStale,
				"principal %s: a newer module envelope is committed than the registry was derived from", caller.PrincipalID)
		}
		return ModulePrincipalGrant{}, status.Errorf(codes.PermissionDenied, "principal %s is not a registered module principal", caller.PrincipalID)
	}
	return grant, nil
}

// moduleCapability is moduleGrant WITH the live re-read, and it deliberately has
// moduleGrant's exact shape.
//
// Same returns, one extra parameter. That makes routing a capability path a
// one-token edit rather than a restructuring of its error handling — and the
// first attempt at this change did restructure 25 call sites with a script,
// which broke return arities and duplicated error returns in four files. A
// mechanical migration is only safe when it is actually mechanical.
//
// A path needing the live installation id or producer epoch — a deferred
// producer stamping work, say — calls AuthorizeModuleCapability directly and
// keeps the whole authority.
func (s *Service) moduleCapability(ctx context.Context, caller ModuleCaller) (ModulePrincipalGrant, error) {
	authority, err := s.AuthorizeModuleCapability(ctx, caller)
	if err != nil {
		return ModulePrincipalGrant{}, err
	}
	return authority.Grant, nil
}

// ModuleContentResources reports the permission resource types the content of
// one composed module is governed by. prefix is the module's registration
// prefix — the name a composition declares its principal under, and the audience
// a capability minted for that module carries.
//
// The host owns permissions but holds no domain content, so it cannot name the
// resource a collection's records are governed by; only the composition knows
// which modules it composed. Reading the answer from the declared registry is
// what keeps that knowledge out of this module, and an audience that names no
// registered module — or one that declares no content — resolves to nothing
// rather than to an invented authority (fail-closed).
//
// This is the per-caller counterpart of ContentResources, which takes the union
// because its caller is an org administrator rather than one module.
func (s *Service) ModuleContentResources(prefix string) ([]string, error) {
	grant, registered := s.declaredModules()[ModulePrincipalID(prefix)]
	if !registered || len(grant.Resources) == 0 {
		return nil, status.Error(codes.PermissionDenied, "capability audience declares no module content")
	}
	return grant.Resources, nil
}

// authorizeTenant resolves the tenant a call targets. A call may only name its
// own bound tenant unless the principal holds a cross-tenant grant.
func authorizeTenant(caller ModuleCaller, grant ModulePrincipalGrant, requested string) error {
	if requested == caller.BoundOrg {
		return nil
	}
	// cross_tenant permits installations in other organizations; a capability
	// decision is still bound to the installation read for its own organization.
	return status.Errorf(codes.PermissionDenied, "principal %s may not act on tenant %s", caller.PrincipalID, requested)
}

// The google.rpc.ErrorInfo reasons this surface's FailedPrecondition refusals
// carry, under accountsErrorDomain. They are a wire contract with consuming
// modules: the message is prose, and a refusal's code is NOT on its own a
// discriminator — FailedPrecondition is the answer to several unrelated facts
// here — so a consumer deciding what to do keys on the reason.
//
// Every FailedPrecondition the notify and subject-visibility surfaces answer
// names one of these. That is what lets a consumer treat "carries
// TENANT_MEMBERSHIP_MISSING" as final for one person and everything else as
// its own problem, rather than reading one code as two different facts.
const (
	// ModuleTenantMembershipMissingReason: the person the call names is not a
	// member of the tenant. Final for that person; nobody else's to fix.
	ModuleTenantMembershipMissingReason = "TENANT_MEMBERSHIP_MISSING"
	// ModuleNotificationIdempotencyConflictReason: the idempotency key was
	// already used for a notification with different content. The caller's bug,
	// not a fact about the recipient, and a retry of the same call never clears
	// it.
	ModuleNotificationIdempotencyConflictReason = "NOTIFICATION_IDEMPOTENCY_CONFLICT"
	// ModuleSubjectVisibilitySetTooLargeReason: the viewer's set is larger than
	// the surface can serve whole. A fact about the tenant's hierarchy, which an
	// administrator can change — never a statement about the viewer.
	ModuleSubjectVisibilitySetTooLargeReason = "SUBJECT_VISIBILITY_SET_TOO_LARGE"
	// ModuleLiveAuthorityUnavailableReason: this host cannot re-read live module
	// authority, so it may exercise no capability at all. An operator's
	// condition, and never a fact about the caller or about the person a call
	// names — so the work is the module's to RETAIN and retry once the host is
	// repaired, exactly unlike a departed person. It is reached before any
	// membership read, so without a reason of its own it is indistinguishable
	// on the wire from the one refusal this surface documents as final.
	ModuleLiveAuthorityUnavailableReason = "LIVE_AUTHORITY_UNAVAILABLE"
)

// moduleRefusal types a refusal of this surface with the reason a consumer keys
// on, since the message text is not a contract it may match.
func moduleRefusal(code codes.Code, reason, message string) error {
	refused := status.New(code, message)
	detailed, err := refused.WithDetails(&errdetails.ErrorInfo{Reason: reason, Domain: accountsErrorDomain})
	if err != nil {
		return refused.Err()
	}
	return detailed.Err()
}

// requireTenantMember verifies a user/subject actually belongs to the named
// tenant before the surface acts on it, so a module bound to tenant A cannot
// target a user or subject in tenant B (which the tenant guard alone does not
// prevent — org membership is a separate fact). The membership read runs under
// the control-plane role because organization_members is RLS-scoped and the
// caller carries no tenant GUC of its own.
//
// A non-member is FailedPrecondition, never PermissionDenied: the caller's
// credential, principal and grant are all in order, and what refuses the call
// is a fact about the tenant's membership that a person can change. A failure
// of the caller's own AUTHORITY stays Unauthenticated or PermissionDenied — an
// identity it cannot prove, a principal no composition registered, a tenant it
// is not bound to — held apart from a malformed request (InvalidArgument) and
// from an operational condition of this host, which answers Unavailable under
// a reason of its own (ModuleLiveAuthorityUnavailableReason). So a
// consumer driving this surface from a journal can tell a departed person —
// final for that person, and nothing the module may retry its way out of —
// from a composition this host does not admit as a module principal, which is
// an operator's to fix and whose work is worth holding. The audit
// surface's own member check already answers this way
// (resolveModuleAuditActor).
func (s *Service) requireTenantMember(ctx context.Context, tenant, userID string) error {
	var member bool
	if err := s.store.WithControlPlane(ctx, func(ctx context.Context) error {
		var e error
		member, e = s.store.OrgMemberExists(ctx, tenant, userID)
		return e
	}); err != nil {
		return status.Error(codes.Internal, err.Error())
	}
	if !member {
		return moduleRefusal(codes.FailedPrecondition, ModuleTenantMembershipMissingReason,
			fmt.Sprintf("user %s is not a member of tenant %s", userID, tenant))
	}
	return nil
}

// ---------------------------------------------------------------------------
// Jobs
// ---------------------------------------------------------------------------

// ModuleEnqueueJob appends durable work on behalf of a module. tenant is the
// authoritative tenant the caller claims to act on: org-scoped work must name
// that same tenant, and subject-scoped work must target a member of it, so the
// job's scope can never reach a tenant the caller was not authorized for. Tenant-
// and subject-scoped work goes through the request-scoped producer inside a
// matching transaction so the security-definer enqueue verifies the scope;
// global inbox work requires the cross-tenant grant and uses the privileged
// worker producer.
func (s *Service) ModuleEnqueueJob(ctx context.Context, caller ModuleCaller, tenant string, req *jobsv1.EnqueueJobRequest) (*jobsv1.EnqueueJobResponse, error) {
	ctx, releaseAuthority, fenceErr := s.BeginModuleAuthorityUse(ctx)
	if fenceErr != nil {
		return nil, fenceErr
	}
	defer releaseAuthority()

	w := wool.Get(ctx).In("ModuleEnqueueJob")
	authority, err := s.AuthorizeModuleCapability(ctx, caller)
	if err != nil {
		return nil, err
	}
	grant := authority.Grant
	if err := authorizeTenant(caller, grant, tenant); err != nil {
		return nil, err
	}
	job := req.GetJob()
	if job == nil {
		return nil, status.Error(codes.InvalidArgument, "job is required")
	}
	if !grant.allowsQueue(job.GetQueue()) {
		return nil, status.Errorf(codes.PermissionDenied, "principal %s may not use queue %q", caller.PrincipalID, job.GetQueue())
	}

	req = jobs.StampModuleJob(req, authority.JobAuthority())
	scope := job.GetScope()
	var resp *jobsv1.EnqueueJobResponse
	switch {
	case scope.GetOrganizationId() != "":
		orgID := scope.GetOrganizationId()
		// The scope's org must be the tenant the caller is authorized for; a
		// mismatch would let an authorized tenant name smuggle work into another.
		if orgID != tenant {
			return nil, status.Error(codes.InvalidArgument, "job organization scope must equal the request tenant")
		}
		if err := authorizeTenant(caller, grant, tenant); err != nil {
			return nil, err
		}
		err = s.store.WithOrgTx(ctx, orgID, func(ctx context.Context) error {
			resp, err = s.moduleProducer.EnqueueJob(ctx, req)
			return err
		})
	case scope.GetSubjectId() != "":
		if err := authorizeTenant(caller, grant, tenant); err != nil {
			return nil, err
		}
		// A subject-scoped job names a user; without this the tenant guard is a
		// no-op (WithUserTx sets current_user_id to the subject, so the security-
		// definer's subject==current_user_id check is tautological). Bind the
		// subject to the authorized tenant explicitly.
		if err := s.requireTenantMember(ctx, tenant, scope.GetSubjectId()); err != nil {
			return nil, err
		}
		err = s.store.WithUserTx(ctx, scope.GetSubjectId(), func(ctx context.Context) error {
			resp, err = s.moduleProducer.EnqueueJob(ctx, req)
			return err
		})
	case scope.GetGlobal():
		if !grant.CrossTenant {
			return nil, status.Errorf(codes.PermissionDenied, "principal %s may not enqueue global work", caller.PrincipalID)
		}
		// Global/inbox work bypasses the request-scoped producer: the privileged
		// worker store opens its own short transaction, the only path allowed to
		// append global or inbox rows (module/JOBS.md authority model).
		globalProducer, ok := s.moduleJobStore.(jobs.Producer)
		if !ok {
			return nil, status.Error(codes.Internal, "module job store cannot enqueue global work")
		}
		resp, err = globalProducer.EnqueueJob(ctx, req)
	default:
		return nil, status.Error(codes.InvalidArgument, "job scope is required")
	}
	if err != nil {
		return nil, moduleJobError(w, err)
	}
	return resp, nil
}

// ModuleClaimJobs leases only work attributable to the caller's organization.
// The store also re-checks the producer installation stamp before leasing; a
// cross_tenant ceiling never turns this into an unscoped queue read.
func (s *Service) ModuleClaimJobs(ctx context.Context, caller ModuleCaller, req *jobsv1.ClaimJobsRequest) (*jobsv1.ClaimJobsResponse, error) {
	ctx, releaseAuthority, fenceErr := s.BeginModuleAuthorityUse(ctx)
	if fenceErr != nil {
		return nil, fenceErr
	}
	defer releaseAuthority()

	w := wool.Get(ctx).In("ModuleClaimJobs")
	authority, err := s.AuthorizeModuleCapability(ctx, caller)
	if err != nil {
		return nil, err
	}
	grant := authority.Grant
	if !grant.allowsQueue(req.GetQueue()) {
		return nil, status.Errorf(codes.PermissionDenied, "principal %s may not claim queue %q", caller.PrincipalID, req.GetQueue())
	}
	resp, err := s.moduleJobStore.Claim(jobs.WithModuleClaim(ctx, authority.JobAuthority()), req)
	if err != nil {
		return nil, moduleJobError(w, err)
	}
	return resp, nil
}

// ModuleHeartbeatJob renews a live lease. The fencing token is the authority: a
// caller without the current, unexpired token cannot renew.
func (s *Service) ModuleHeartbeatJob(ctx context.Context, caller ModuleCaller, req *jobsv1.HeartbeatJobRequest) (*jobsv1.HeartbeatJobResponse, error) {
	ctx, releaseAuthority, fenceErr := s.BeginModuleAuthorityUse(ctx)
	if fenceErr != nil {
		return nil, fenceErr
	}
	defer releaseAuthority()

	w := wool.Get(ctx).In("ModuleHeartbeatJob")
	authority, err := s.AuthorizeModuleCapability(ctx, caller)
	if err != nil {
		return nil, err
	}
	resp, err := s.moduleJobStore.Heartbeat(jobs.WithModuleClaim(ctx, authority.JobAuthority()), req)
	if err != nil {
		return nil, moduleJobError(w, err)
	}
	return resp, nil
}

// ModuleAckJob completes a leased job successfully.
func (s *Service) ModuleAckJob(ctx context.Context, caller ModuleCaller, lease *jobsv1.JobLeaseReference, executionKind, executionID string) error {
	ctx, releaseAuthority, fenceErr := s.BeginModuleAuthorityUse(ctx)
	if fenceErr != nil {
		return fenceErr
	}
	defer releaseAuthority()

	w := wool.Get(ctx).In("ModuleAckJob")
	authority, err := s.AuthorizeModuleCapability(ctx, caller)
	if err != nil {
		return err
	}
	var execution *jobsv1.JobExecutionReference
	if (executionKind == "") != (executionID == "") {
		return status.Error(codes.InvalidArgument, "execution kind and id must be supplied together")
	}
	if executionKind != "" {
		execution = &jobsv1.JobExecutionReference{Owner: authority.Grant.Prefix, Kind: executionKind, Id: executionID}
	}
	req := &jobsv1.CompleteJobRequest{Lease: lease, Execution: execution}
	if err := s.moduleJobStore.Complete(jobs.WithModuleClaim(ctx, authority.JobAuthority()), req); err != nil {
		return moduleJobError(w, err)
	}
	return nil
}

// ModuleNackJob fails a leased job: retryable reschedules (or dead-letters when
// the attempt budget is exhausted); otherwise it dead-letters immediately.
func (s *Service) ModuleNackJob(ctx context.Context, caller ModuleCaller, lease *jobsv1.JobLeaseReference, failure *jobsv1.JobFailure, retryable bool, retryAt *timestamppb.Timestamp) error {
	ctx, releaseAuthority, fenceErr := s.BeginModuleAuthorityUse(ctx)
	if fenceErr != nil {
		return fenceErr
	}
	defer releaseAuthority()

	w := wool.Get(ctx).In("ModuleNackJob")
	authority, err := s.AuthorizeModuleCapability(ctx, caller)
	if err != nil {
		return err
	}
	if retryable {
		if retryAt == nil {
			return status.Error(codes.InvalidArgument, "retry_at is required for a retryable nack")
		}
		if _, err := s.moduleJobStore.Retry(jobs.WithModuleClaim(ctx, authority.JobAuthority()), &jobsv1.RetryJobRequest{Lease: lease, Failure: failure, RetryAt: retryAt}); err != nil {
			return moduleJobError(w, err)
		}
		return nil
	}
	if err := s.moduleJobStore.DeadLetter(jobs.WithModuleClaim(ctx, authority.JobAuthority()), &jobsv1.DeadLetterJobRequest{Lease: lease, Failure: failure}); err != nil {
		return moduleJobError(w, err)
	}
	return nil
}

// moduleJobError maps the product-neutral job sentinels onto gRPC codes so the
// module sees a stable, transport-independent contract.
func moduleJobError(w *wool.Wool, err error) error {
	switch {
	case errors.Is(err, jobs.ErrInvalidCommand), errors.Is(err, jobs.ErrOrderingKeyTooLong):
		return status.Error(codes.InvalidArgument, err.Error())
	case errors.Is(err, jobs.ErrIdempotencyConflict):
		return status.Error(codes.AlreadyExists, err.Error())
	case errors.Is(err, jobs.ErrLeaseLost):
		return status.Error(codes.FailedPrecondition, err.Error())
	case errors.Is(err, jobs.ErrJobNotFound):
		return status.Error(codes.NotFound, err.Error())
	case errors.Is(err, jobs.ErrTransactionRequired):
		return status.Error(codes.Internal, jobs.ErrTransactionRequired.Error())
	}
	return w.Wrap(err)
}

// ---------------------------------------------------------------------------
// Notifications
// ---------------------------------------------------------------------------

// ModuleNotifyUserInput is a named struct rather than a long positional string
// list so a call site cannot silently transpose title/body/type/category.
type ModuleNotifyUserInput struct {
	Tenant         string
	UserID         string
	Title          string
	Body           string
	Type           string
	ActionURL      string
	Category       string
	IdempotencyKey string
}

// ModuleNotifyUserResult reports whether the notification was delivered or
// suppressed by category policy, plus the row id when delivered.
type ModuleNotifyUserResult struct {
	NotificationID string
	Delivered      bool
}

// ModuleNotifyUser routes a notification through the same category policy
// internal callers use. The target user must belong to the named tenant:
// notifications are user-scoped, so the tenant guard alone does not stop a
// module bound to tenant A from notifying a user in tenant B.
func (s *Service) ModuleNotifyUser(ctx context.Context, caller ModuleCaller, in ModuleNotifyUserInput) (ModuleNotifyUserResult, error) {
	ctx, releaseAuthority, fenceErr := s.BeginModuleAuthorityUse(ctx)
	if fenceErr != nil {
		return ModuleNotifyUserResult{}, fenceErr
	}
	defer releaseAuthority()

	grant, err := s.moduleCapability(ctx, caller)
	if err != nil {
		return ModuleNotifyUserResult{}, err
	}
	if err := authorizeTenant(caller, grant, in.Tenant); err != nil {
		return ModuleNotifyUserResult{}, err
	}
	if _, err := notificationCategoryIsMandatory(NotificationCategory(in.Category)); err != nil {
		return ModuleNotifyUserResult{}, status.Errorf(codes.InvalidArgument, "invalid notification category %q", in.Category)
	}
	// Refused here, before the membership read and the write: a type outside
	// the store's set would otherwise reach its CHECK constraint and surface as
	// Internal, which a module's outbox retries forever instead of fixing.
	if !ValidNotificationType(in.Type) {
		return ModuleNotifyUserResult{}, status.Errorf(codes.InvalidArgument, "invalid notification type %q: must be one of %v", in.Type, NotificationTypes)
	}
	if !ValidNotificationActionURL(in.ActionURL) {
		return ModuleNotifyUserResult{}, status.Errorf(codes.InvalidArgument, "invalid notification action URL %q: must be a same-origin relative path", in.ActionURL)
	}
	if err := s.requireTenantMember(ctx, in.Tenant, in.UserID); err != nil {
		return ModuleNotifyUserResult{}, err
	}
	notification, err := s.CreateNotification(ctx, CreateNotificationInput{
		UserID:         in.UserID,
		OrgID:          in.Tenant,
		Title:          in.Title,
		Body:           in.Body,
		Type:           in.Type,
		ActionURL:      in.ActionURL,
		Category:       NotificationCategory(in.Category),
		IdempotencyKey: in.IdempotencyKey,
	})
	if err != nil {
		if errors.Is(err, ErrNotificationIdempotencyConflict) {
			return ModuleNotifyUserResult{}, moduleRefusal(codes.FailedPrecondition,
				ModuleNotificationIdempotencyConflictReason, "idempotency key already used for a different notification")
		}
		return ModuleNotifyUserResult{}, err
	}
	if notification == nil {
		return ModuleNotifyUserResult{Delivered: false}, nil
	}
	return ModuleNotifyUserResult{NotificationID: notification.ID, Delivered: true}, nil
}

// ModuleNotifyOrgAdminsInput is NotifyOrgAdmins' request: a notification for a
// tenant's administrators, whom the host resolves. There is deliberately no
// recipient field.
type ModuleNotifyOrgAdminsInput struct {
	Tenant         string
	Title          string
	Body           string
	Type           string
	ActionURL      string
	Category       string
	IdempotencyKey string
}

// ModuleNotifyOrgAdmins notifies the administrators of one tenant — its members
// holding the admin or owner role, resolved when the call is made and each
// notified once. It carries NotifyUser's authorization (the caller's grant, the
// tenant it is bound to, a known category and type) and per-recipient category
// policy, and it tells the module only whether anyone received it: never who,
// never how many. With an idempotency key, each recipient's row is keyed on the
// key and the recipient, so a redelivered call converges on the rows it already
// wrote. The send is audited with the recipient and delivery counts.
func (s *Service) ModuleNotifyOrgAdmins(ctx context.Context, caller ModuleCaller, in ModuleNotifyOrgAdminsInput) (bool, error) {
	ctx, releaseAuthority, fenceErr := s.BeginModuleAuthorityUse(ctx)
	if fenceErr != nil {
		return false, fenceErr
	}
	defer releaseAuthority()

	grant, err := s.moduleCapability(ctx, caller)
	if err != nil {
		return false, err
	}
	if err := authorizeTenant(caller, grant, in.Tenant); err != nil {
		return false, err
	}
	if _, err := notificationCategoryIsMandatory(NotificationCategory(in.Category)); err != nil {
		return false, status.Errorf(codes.InvalidArgument, "invalid notification category %q", in.Category)
	}
	if !ValidNotificationType(in.Type) {
		return false, status.Errorf(codes.InvalidArgument, "invalid notification type %q: must be one of %v", in.Type, NotificationTypes)
	}
	if !ValidNotificationActionURL(in.ActionURL) {
		return false, status.Errorf(codes.InvalidArgument, "invalid notification action URL %q: must be a same-origin relative path", in.ActionURL)
	}
	var members []*gen.OrgMembership
	if err := s.store.WithOrgTx(ctx, in.Tenant, func(ctx context.Context) error {
		var err error
		members, err = s.store.ListOrgMembers(ctx, in.Tenant)
		return err
	}); err != nil {
		return false, status.Error(codes.Internal, "cannot resolve the tenant's administrators")
	}
	admins := orgAdministratorIDs(members)
	delivered := 0
	for _, userID := range admins {
		key := ""
		if in.IdempotencyKey != "" {
			key = in.IdempotencyKey + "/org-admin/" + userID
		}
		notification, err := s.CreateNotification(ctx, CreateNotificationInput{
			UserID:         userID,
			OrgID:          in.Tenant,
			Title:          in.Title,
			Body:           in.Body,
			Type:           in.Type,
			ActionURL:      in.ActionURL,
			Category:       NotificationCategory(in.Category),
			IdempotencyKey: key,
		})
		if err != nil {
			if errors.Is(err, ErrNotificationIdempotencyConflict) {
				return false, moduleRefusal(codes.FailedPrecondition,
					ModuleNotificationIdempotencyConflictReason, "idempotency key already used for a different notification")
			}
			return false, status.Error(codes.Internal, "cannot notify the tenant's administrators")
		}
		if notification != nil {
			delivered++
		}
	}
	payload := map[string]any{
		"prefix": grant.Prefix, "category": in.Category, "type": in.Type,
		"recipients": len(admins), "delivered": delivered,
	}
	if in.IdempotencyKey != "" {
		payload["idempotency_key"] = in.IdempotencyKey
	}
	s.emit(ctx, caller.PrincipalID, ActorTypeSystem, EventModuleOrgAdminsNotified, "organization", in.Tenant, in.Tenant, payload)
	return delivered > 0, nil
}

// orgAdministratorIDs is each member holding the admin or owner role, once, in
// a stable order.
func orgAdministratorIDs(members []*gen.OrgMembership) []string {
	seen := map[string]bool{}
	var ids []string
	for _, member := range members {
		role := member.GetRole()
		if role != gen.OrgRole_ORG_ROLE_ADMIN && role != gen.OrgRole_ORG_ROLE_OWNER {
			continue
		}
		if id := member.GetUserId(); id != "" && !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	return ids
}

// ---------------------------------------------------------------------------
// Approvals
// ---------------------------------------------------------------------------

// ModuleRequestApprovalInput is the module-facing half of the approval
// primitive: it opens a pending request whose resume outbox job the module
// consumes on its own queue once the request is approved.
type ModuleRequestApprovalInput struct {
	Tenant        string
	Resource      string
	Action        string
	Subject       map[string]any
	RequestedBy   string
	Quorum        int
	ApproverSet   []string
	AllowSelf     bool
	ResumeQueue   string
	ResumeTopic   string
	ResumePayload map[string]any
	ExpiresAt     *time.Time
	EscalateAt    *time.Time
}

// ModuleRequestApproval creates a pending approval on the caller's tenant. The
// resume queue must be one the principal may claim, so a decision cannot direct
// work onto a queue the module does not own.
func (s *Service) ModuleRequestApproval(ctx context.Context, caller ModuleCaller, in ModuleRequestApprovalInput) (string, error) {
	ctx, releaseAuthority, fenceErr := s.BeginModuleAuthorityUse(ctx)
	if fenceErr != nil {
		return "", fenceErr
	}
	defer releaseAuthority()

	grant, err := s.moduleCapability(ctx, caller)
	if err != nil {
		return "", err
	}
	if err := authorizeTenant(caller, grant, in.Tenant); err != nil {
		return "", err
	}
	if !grant.allowsQueue(in.ResumeQueue) {
		return "", status.Errorf(codes.PermissionDenied, "principal %s may not resume onto queue %q", caller.PrincipalID, in.ResumeQueue)
	}
	id, err := s.CreateApprovalRequest(ctx, &CreateApprovalRequestInput{
		OrgID:       in.Tenant,
		Resource:    in.Resource,
		Action:      in.Action,
		Subject:     in.Subject,
		RequestedBy: in.RequestedBy,
		Quorum:      in.Quorum,
		Policy:      ApprovalPolicy{ApproverSet: in.ApproverSet, AllowSelf: in.AllowSelf},
		ResumeRef:   ResumeRef{Queue: in.ResumeQueue, Topic: in.ResumeTopic, Payload: in.ResumePayload},
		ExpiresAt:   in.ExpiresAt,
		EscalateAt:  in.EscalateAt,
	})
	if err != nil {
		return "", moduleApprovalError(err)
	}
	return id, nil
}

// ModuleGetApproval returns one approval request on the caller's tenant.
func (s *Service) ModuleGetApproval(ctx context.Context, caller ModuleCaller, tenant, id string) (*ApprovalRequest, error) {
	ctx, releaseAuthority, fenceErr := s.BeginModuleAuthorityUse(ctx)
	if fenceErr != nil {
		return nil, fenceErr
	}
	defer releaseAuthority()

	grant, err := s.moduleCapability(ctx, caller)
	if err != nil {
		return nil, err
	}
	if err := authorizeTenant(caller, grant, tenant); err != nil {
		return nil, err
	}
	approval, err := s.GetApprovalRequest(ctx, tenant, id)
	if err != nil {
		return nil, moduleApprovalError(err)
	}
	return approval, nil
}

// ModuleCancelApproval withdraws a still-open approval request.
func (s *Service) ModuleCancelApproval(ctx context.Context, caller ModuleCaller, tenant, id, reason string) error {
	ctx, releaseAuthority, fenceErr := s.BeginModuleAuthorityUse(ctx)
	if fenceErr != nil {
		return fenceErr
	}
	defer releaseAuthority()

	grant, err := s.moduleCapability(ctx, caller)
	if err != nil {
		return err
	}
	if err := authorizeTenant(caller, grant, tenant); err != nil {
		return err
	}
	if err := s.CancelApprovalRequest(ctx, tenant, id, reason); err != nil {
		return moduleApprovalError(err)
	}
	return nil
}

// moduleApprovalError maps approval-engine errors onto gRPC codes by their typed
// StoreError, under the store's own sentence rather than the wrapped chain. An
// untyped error is an internal fault, NOT bad client input: the previous
// blanket InvalidArgument told a module its request was malformed even when the
// database failed, so it would retry the same request forever. A fault is
// returned as it came: the adapters' refusal seam sends it as Internal with a
// fixed sentence and logs the cause, which a status built here would lose.
func moduleApprovalError(err error) error {
	var se *StoreError
	if errors.As(err, &se) {
		switch se.StoreErrorType {
		case ErrTypeValidation:
			return status.Error(codes.InvalidArgument, se.Error())
		case ErrTypeNotFound:
			return status.Error(codes.NotFound, se.Error())
		case ErrTypeConflict:
			return status.Error(codes.FailedPrecondition, se.Error())
		case ErrTypePermission:
			return status.Error(codes.PermissionDenied, se.Error())
		}
	}
	return err
}

// enqueueApprovalResume appends the resume outbox job for an approved request.
// It runs inside the Decide transaction (moduleProducer is request-scoped), so
// the approved transition and the resume job commit atomically. The approval id
// is the idempotency key: a retried decision resolves to the same durable job
// rather than resuming the gated action twice. No-op when no resume queue is
// declared or the producer is not wired.
//
// The payload stamps the outcome so the module's handler need not read it back:
// decision, and decider — the single approver whose vote completed quorum, not
// the full approver set. When quorum > 1 the other approvers are recoverable
// from approval_decisions via the stamped approval_id.
func (s *Service) enqueueApprovalResume(ctx context.Context, req *ApprovalRequest, decision ApprovalDecisionKind, decider string) error {
	if req.ResumeRef.Queue == "" {
		return nil
	}
	// A request that declares a resume queue MUST get its resume job or the whole
	// decision aborts: silently approving without enqueuing the resume strands the
	// gated action with no signal, which is exactly the loss this primitive exists
	// to prevent. Fail the decision instead of dropping the resume.
	if s.moduleProducer == nil {
		return fmt.Errorf("approval %s declares resume queue %q but the module producer is not wired", req.ID, req.ResumeRef.Queue)
	}
	payload, err := json.Marshal(map[string]any{
		"approval_id": req.ID,
		"decision":    string(decision),
		"decider":     decider,
		"resource":    req.Resource,
		"action":      req.Action,
		"subject":     req.Subject,
		"payload":     req.ResumeRef.Payload,
	})
	if err != nil {
		return err
	}
	topic := req.ResumeRef.Topic
	if topic == "" {
		topic = "approval.resumed"
	}
	_, err = s.moduleProducer.EnqueueJob(ctx, &jobsv1.EnqueueJobRequest{
		Job: &jobsv1.NewJob{
			Direction:      jobsv1.JobDirection_JOB_DIRECTION_OUTBOX,
			Scope:          &jobsv1.JobScope{Value: &jobsv1.JobScope_OrganizationId{OrganizationId: req.OrgID}},
			Queue:          req.ResumeRef.Queue,
			Topic:          topic,
			Source:         "approvals",
			IdempotencyKey: "approval-resume:" + req.ID,
			SchemaVersion:  1,
			Payload:        payload,
			ContentType:    "application/json",
			MaxAttempts:    24,
		},
	})
	return err
}

// ---------------------------------------------------------------------------
// Audit
// ---------------------------------------------------------------------------

// ModuleEmitAuditEvent emits a registered audit event onto the tenant's audit
// spine. The event type must be registered — in the code-owned catalog, or as a
// type the emitting solution declared at registration
// (validateModuleAuditEvent); unregistered types are rejected, not stored
// free-form. An empty tenant emits a system-scoped event and requires the
// cross-tenant grant.
//
// actor is resolved to a principal id, because that is what the spine's actor
// column holds (resolveModuleAuditActor). A module that acted for a subject
// names that subject — recorded only once the subject is shown to be a member of
// the tenant; a module that acted on its own names its own principal or
// a process label of its own (system:<process>), and the row records the
// module's principal as a system actor. An actor that resolves to no principal
// is refused with ErrModuleAuditActorUnresolved before anything is written — it
// used to be accepted and then blanked on write, so the row said nobody did it
// and the emitter was told it had succeeded.
//
// entryID must be an opaque identifier; one that is a locator is dropped rather
// than stored, for the reasons opaqueAuditEntryID gives.
func (s *Service) ModuleEmitAuditEvent(ctx context.Context, caller ModuleCaller, tenant, eventType, actor, solution, entryID, idempotencyKey string, fields *structpb.Struct) error {
	ctx, releaseAuthority, fenceErr := s.BeginModuleAuthorityUse(ctx)
	if fenceErr != nil {
		return fenceErr
	}
	defer releaseAuthority()

	grant, err := s.moduleCapability(ctx, caller)
	if err != nil {
		return err
	}
	if tenant == "" {
		if !grant.CrossTenant {
			return status.Errorf(codes.PermissionDenied, "principal %s may not emit system-scoped audit events", caller.PrincipalID)
		}
	} else if err := authorizeTenant(caller, grant, tenant); err != nil {
		return err
	}
	payload := make(map[string]any)
	for k, v := range fields.AsMap() {
		payload[k] = v
	}
	// The scope solution wins over any client-supplied "solution" field: the
	// scope is the trusted value, and it is set last so a field cannot shadow it.
	payload["solution"] = solution
	// Enforce the registered schema at the boundary: an unregistered type or an
	// unknown/mistyped field is rejected, not stored free-form. (Downstream
	// registry validation is only advisory; this is where the module's typed-
	// fields contract is actually enforced.)
	if err := s.validateModuleAuditEvent(ctx, grant, EventType(eventType), solution, payload); err != nil {
		return err
	}
	// entry_id is optional on the request because the surface is shared: types
	// that record something about a whole solution have no entry to name. A type
	// the registry says is about a resource is refused without one here rather
	// than at the transport, where a min_len would impose the requirement on
	// every type that shares the field.
	if entryID == "" && AuditEventRequiresEntry(EventType(eventType)) {
		return status.Errorf(codes.InvalidArgument, "audit: event %q records what happened to a resource and requires entry_id", eventType)
	}
	// An empty key disables deduplication, so for a type whose emitter reports
	// per item and retries, accepting one guarantees a duplicate row on every
	// replayed response rather than risking one.
	if idempotencyKey == "" && AuditEventRequiresIdempotencyKey(EventType(eventType)) {
		return status.Errorf(codes.InvalidArgument, "audit: event %q is emitted per item and requires idempotency_key naming the operation, so a retry collapses", eventType)
	}
	// Resolved after the registry has accepted the event: the subject case needs a
	// membership read, so an emit that is going to be rejected on the request alone
	// must not pay for it — and every guard that rejects on the request alone still
	// does so before this surface touches the store at all.
	actorID, actorType, err := s.resolveModuleAuditActor(ctx, caller, tenant, actor)
	if err != nil {
		return err
	}
	entryID = opaqueAuditEntryID(ctx, entryID)
	// The emission IS the operation the module requested, so a failed write must
	// surface as an error — not the fire-and-forget emit(), which swallows the
	// error and would report success while the event was silently lost.
	emit := func(ctx context.Context) error {
		entry := s.buildAuditEntry(ctx, actorID, actorType, EventType(eventType), solution, entryID, tenant, payload)
		entry.IdempotencyKey = idempotencyKey
		return s.emitEntryTx(ctx, entry)
	}
	if tenant == "" {
		if err := s.store.WithControlPlane(ctx, emit); err != nil {
			return status.Error(codes.Internal, err.Error())
		}
		return nil
	}
	if err := s.store.WithOrgTx(ctx, tenant, emit); err != nil {
		return status.Error(codes.Internal, err.Error())
	}
	return nil
}

// ErrModuleAuditActorUnresolved reports that a module-attributed audit actor
// names no principal the host can record. It is carried as FailedPrecondition,
// not InvalidArgument: the event itself is well formed and must be kept by the
// producer's outbox and delivered once the producer (or the host's mapping)
// names the actor, never settled as a permanent refusal and dropped.
var ErrModuleAuditActorUnresolved = errors.New("module audit actor names no principal")

// moduleProcessActorPattern is a module's own process label, system:<process>:
// the name a module gives the work it does on its own (an ingest pass, a
// producer run) when it has no subject to attribute it to.
var moduleProcessActorPattern = regexp.MustCompile(`^system:[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?$`)

// resolveModuleAuditActor maps a module-attributed actor to the principal id
// the row records and its actor type. The caller's identity is the
// authenticated module principal, so the host — not the emitter — decides which
// principal a module's own work belongs to:
//
//   - a principal id in any spelling uuid.Parse accepts (canonical, uppercase,
//     braced, urn:uuid:, unhyphenated) is canonicalized, so a row is stored,
//     filtered and named under the one text form of its id. The caller's own
//     principal is the module acting on its own (system); any other principal
//     is a subject the module acted for (agent).
//   - system:<process> is the module's own work under a process label, and maps
//     to the caller's principal as a system actor. The label carries no identity
//     the spine can hold; the principal it runs as does.
//   - anything else resolves to no principal and fails loudly with
//     ErrModuleAuditActorUnresolved — never stored with the actor blanked.
func (s *Service) resolveModuleAuditActor(ctx context.Context, caller ModuleCaller, tenant, actor string) (actorID, actorType string, err error) {
	own := caller.PrincipalID
	if parsed, perr := uuid.Parse(own); perr == nil {
		own = parsed.String()
	}
	if parsed, perr := uuid.Parse(actor); perr == nil {
		actorID = parsed.String()
		if actorID == own {
			return actorID, ActorTypeSystem, nil
		}
		placed, perr := s.moduleAuditSubjectIsMemberOf(ctx, tenant, actorID)
		if perr != nil {
			return "", "", perr
		}
		if placed {
			return actorID, ActorTypeAgent, nil
		}
		return "", "", status.Errorf(codes.FailedPrecondition,
			"%v: actor %q is not a member of tenant %q: a module may name only a subject of the tenant it is writing to, or its own work as its principal or as system:<process>",
			ErrModuleAuditActorUnresolved, actorID, tenant)
	}
	if moduleProcessActorPattern.MatchString(actor) {
		return own, ActorTypeSystem, nil
	}
	return "", "", status.Errorf(codes.FailedPrecondition,
		"%v: actor %q: name the subject the module acted for (a principal id), or the module's own work as its principal or as system:<process>", ErrModuleAuditActorUnresolved, actor)
}

// moduleAuditSubjectIsMemberOf reports whether subject may be named as the actor
// of a row in tenant. A module naming a subject is making an unattested claim:
// audit_events.actor_id means "the verified initiator" everywhere else on the
// spine — AuditActor is resolved from the authenticated request context and
// never from fields the caller supplies — while here the module is the only
// witness that the subject acted at all. The host cannot check that, so it
// checks the one thing it can: that the subject is a party in the organization
// the row lands in. This is the same guard requireTenantMember applies wherever
// this surface acts on a module-named subject, and without it a module bound to
// one tenant can write another tenant's user id, or any id at all, into a trail
// that is append-only and never correctable.
//
// A system-scoped row (empty tenant) has no organization to place a subject in,
// so there is no subject it could verify and none it will record.
//
// A failed read is returned, not treated as "not a member": it proves nothing
// either way, and audit_events_no_update means a row written under a guessed
// actor can never be put right.
func (s *Service) moduleAuditSubjectIsMemberOf(ctx context.Context, tenant, subject string) (bool, error) {
	if tenant == "" {
		return false, nil
	}
	var member bool
	if err := s.store.WithControlPlane(ctx, func(ctx context.Context) error {
		var e error
		member, e = s.store.OrgMemberExists(ctx, tenant, subject)
		return e
	}); err != nil {
		return false, status.Error(codes.Internal, err.Error())
	}
	return member, nil
}

// opaqueAuditEntryID keeps an entry id the row can carry and drops one that is a
// locator rather than an identifier.
//
// audit_events.resource_id is text, so the column accepts whatever a module
// sends (entry_id is capped at 255 bytes and constrained no further). Storing it
// as given is right — that is what keeps a document entry's ULID — but it
// replaced an implicit constraint (a UUID or nothing) with none at all, and this
// is the one identifier field on the row that no declaration mechanism covers:
// a payload field declares PII and RedactPayload strips it on the CSV download,
// the JSON download and the S3 JSONL exporter, while resource_id goes out
// verbatim. audit_events is also append-only — audit_events_no_update and
// audit_events_no_delete — with a 365-day retention, so a value written here can
// never be corrected or erased.
//
// A path separator or an "@" is what separates a locator from an identifier: a
// ULID, a UUID, a content digest, a provider object id and a numeric id carry
// neither, while "clients/jane.doe@example.com/2026-Q1.pdf" carries both and is
// record content rather than a name for the record. Whitespace and control
// characters are the same signal. Such a value is dropped to no resource id —
// which is exactly what the writer used to do to it — and never refuses the
// emit, so the event itself still lands. A producer with a path, a filename or
// an address to record has a declared payload field for it, which is the field
// the redaction machinery can actually reach.
func opaqueAuditEntryID(ctx context.Context, entryID string) string {
	if entryID == "" {
		return ""
	}
	for _, r := range entryID {
		if r == '/' || r == '\\' || r == '@' || r <= ' ' || r == 0x7f {
			wool.Get(ctx).In("opaqueAuditEntryID").Warn(
				"module audit entry id is a locator, not an identifier; the row records no resource id",
				wool.Field("entry_id", entryID))
			return ""
		}
	}
	return entryID
}

// validateModuleAuditEvent checks one module-emitted event against the schema
// that governs its type. A code-owned type is checked against the catalog, as
// it always was. Any other type must be one a registered solution declared, and
// then three things must hold:
//
//   - the event is emitted as that solution: the `solution` scope — stamped into
//     the payload and written as the row's resource — names the type's owner,
//     so a solution can never emit, or be credited with, another's type;
//   - the calling principal may publish into the type's namespace
//     (the module registry's `namespaces`), the same composition-declared authority
//     domain-event publishing already requires, so the `solution` label alone —
//     which the caller supplies — authorizes nothing;
//   - the payload matches the declared fields.
//
// Attribution is unchanged by the type's origin: the row is written exactly as
// a catalog type's is.
func (s *Service) validateModuleAuditEvent(ctx context.Context, grant ModulePrincipalGrant, eventType EventType, solution string, payload map[string]any) error {
	if _, registered := LookupAuditEvent(eventType); registered {
		if err := ValidatePayload(eventType, payload); err != nil {
			return status.Error(codes.InvalidArgument, err.Error())
		}
		return nil
	}
	unregistered := status.Errorf(codes.InvalidArgument, "audit: unregistered event type %q", eventType)
	// A type no solution could have declared is refused before any read.
	if !isDeclarableAuditEventType(eventType) {
		return unregistered
	}
	declared, err := s.lookupDeclaredAuditEventType(ctx, eventType)
	if err != nil {
		return status.Error(codes.Internal, "audit: cannot resolve declared event type")
	}
	if declared == nil {
		return unregistered
	}
	if declared.SolutionID != solution {
		return status.Errorf(codes.PermissionDenied,
			"audit: event type %q is declared by another solution", eventType)
	}
	if !grant.allowsNamespace(declared.Namespace) {
		return status.Errorf(codes.PermissionDenied,
			"audit: principal may not emit into namespace %q", declared.Namespace)
	}
	if err := validatePayloadFields(eventType, declared.validationFields(), payload); err != nil {
		return status.Error(codes.InvalidArgument, err.Error())
	}
	return nil
}

// ---------------------------------------------------------------------------
// Subject visibility
// ---------------------------------------------------------------------------

// ModuleSubjectVisibilityMaxSet bounds a viewer's whole set. The set is read and
// returned as one value on purpose (see ModuleListSubjectVisibility), so the cap
// is what keeps one response bounded in memory and under the transport's message
// limit; at a uuid per entry this is well inside it. It is exported because it
// is a bound on the surface's contract, not a private tuning knob: a tenant past
// it gets a refusal a consumer has to handle.
const ModuleSubjectVisibilityMaxSet = 10000

// ModuleSubjectVisibilityGrant is one entry of a viewer's visible-subject set.
// ExpiresAt zero is an open-ended grant: the host's hierarchy is team
// membership, which carries no end of its own, so today every entry is
// open-ended. The consuming module evaluates the instant at the moment of the
// read, which is why the host writes it rather than expiring entries on a timer.
type ModuleSubjectVisibilityGrant struct {
	VisibleSubjectID string
	ExpiresAt        time.Time
}

// ModuleListSubjectVisibility reports the other subjects whose rows a viewer may
// read in a tenant — the tenant's team tree projected onto that viewer. A module
// enforcing row visibility by owner composes the set into its read predicate; it
// never derives the set itself, because a module that grew a subject hierarchy
// would be holding a permission vocabulary.
//
// The WHOLE set comes back from ONE transaction, and that is the contract rather
// than an implementation detail. The consuming operation is a bulk replace of a
// viewer's whole set, so a set assembled from pages read in separate
// transactions could carry an entry revoked between two of them: the module
// would reinstate an authority an administrator had already withdrawn, and with
// no invalidation signal to correct it the stale grant would stand until the
// consumer's next refresh. A tenant whose hierarchy puts more than
// ModuleSubjectVisibilityMaxSet subjects under one viewer is therefore refused
// outright — a legible failure an operator can act on — rather than answered
// with a set that was never true at any instant.
//
// Authority is the caller's registered principal and its bound tenant, plus the
// viewer's membership of that tenant: without the membership check a module
// bound to one tenant could name a subject in another and learn whether that
// subject has colleagues.
func (s *Service) ModuleListSubjectVisibility(ctx context.Context, caller ModuleCaller, tenant, viewer string) ([]ModuleSubjectVisibilityGrant, error) {
	ctx, releaseAuthority, fenceErr := s.BeginModuleAuthorityUse(ctx)
	if fenceErr != nil {
		return nil, fenceErr
	}
	defer releaseAuthority()

	grant, err := s.moduleCapability(ctx, caller)
	if err != nil {
		return nil, err
	}
	if err := authorizeTenant(caller, grant, tenant); err != nil {
		return nil, err
	}
	if err := s.requireTenantMember(ctx, tenant, viewer); err != nil {
		return nil, err
	}

	var subjects []string
	// One entry over the cap distinguishes a set that fits from one that does not.
	if err := s.store.WithOrgTx(ctx, tenant, func(ctx context.Context) error {
		out, e := s.store.ListVisibleSubjects(ctx, tenant, viewer, ModuleSubjectVisibilityMaxSet+1)
		subjects = out
		return e
	}); err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	if len(subjects) > ModuleSubjectVisibilityMaxSet {
		return nil, moduleRefusal(codes.FailedPrecondition, ModuleSubjectVisibilitySetTooLargeReason,
			fmt.Sprintf("viewer %s sees more than %d subjects in tenant %s; the per-viewer visibility set cannot be served whole",
				viewer, ModuleSubjectVisibilityMaxSet, tenant))
	}

	grants := make([]ModuleSubjectVisibilityGrant, 0, len(subjects))
	for _, subject := range subjects {
		grants = append(grants, ModuleSubjectVisibilityGrant{VisibleSubjectID: subject})
	}
	return grants, nil
}

// ---------------------------------------------------------------------------
// Record placement
// ---------------------------------------------------------------------------

// ModulePlaceRecord binds one of the calling module's records to a node of the
// tenant's scope tree and returns that node's id. Placement is what makes a
// record resolvable at all: CheckAccess and ListAccessibleScopes read a record's
// true scope from its own registered node and accept no caller-supplied path, so
// a record that was never placed is denied to every subject.
//
// The authority bound is the resource vocabulary the composition declared for
// this principal. A module may place a record only under a resource type its own
// grant names, so it can neither introduce a type it holds no grant for nor
// re-point a record another module owns.
func (s *Service) ModulePlaceRecord(ctx context.Context, caller ModuleCaller, tenant, scopePath, kind, label, resourceType, resourceID string) (string, error) {
	ctx, releaseAuthority, fenceErr := s.BeginModuleAuthorityUse(ctx)
	if fenceErr != nil {
		return "", fenceErr
	}
	defer releaseAuthority()

	grant, err := s.moduleCapability(ctx, caller)
	if err != nil {
		return "", err
	}
	if !grant.allowsResource(resourceType) {
		return "", status.Errorf(codes.PermissionDenied, "principal %s may not place records of resource type %q", caller.PrincipalID, resourceType)
	}
	if err := authorizeTenant(caller, grant, tenant); err != nil {
		return "", err
	}

	offered := &gen.ScopeNode{
		Id:           NewIDString(),
		OrgId:        tenant,
		ScopePath:    scopePath,
		Kind:         kind,
		Label:        label,
		ResourceType: resourceType,
		ResourceId:   resourceID,
	}
	var nodeID string
	if err := s.store.WithOrgTx(ctx, tenant, func(ctx context.Context) error {
		placed, err := s.store.PlaceRecordNode(ctx, offered)
		if err != nil {
			return err
		}
		nodeID = placed.Id
		if placed.Id != offered.Id {
			// Already placed — the retry this surface's at-least-once contract
			// expects, unless the caller named a different path. A record resolves
			// through exactly one node, so moving it would silently rewrite who can
			// reach it; that is an authorization change, not a placement.
			if placed.ScopePath != scopePath {
				return status.Errorf(codes.FailedPrecondition, "record is already placed at scope %q", placed.ScopePath)
			}
			return nil
		}
		return s.emitTx(ctx, caller.PrincipalID, "agent", EventScopeNodeRegistered, "scope_node", placed.Id, tenant,
			map[string]any{"scope_path": placed.ScopePath, "kind": placed.Kind})
	}); err != nil {
		return "", err
	}
	return nodeID, nil
}

// ---------------------------------------------------------------------------
// Datasource blobs
// ---------------------------------------------------------------------------

// ModuleFetchDatasourceBlob returns the bytes of a GitHub blob referenced by a
// datasource change set, so a consuming module can pull the content a delivery
// omitted inline. Deprecated in favour of ModuleFetchDatasourceFiles, which
// serves a whole change set in one call. It supersedes the signed content ticket: the module already
// claims the datasource queue to receive the change set, and claiming that queue
// is an inherently cross-tenant inbox operation (every tenant's ingest jobs land
// on it), so a principal trusted to claim it is trusted to fetch the blobs those
// jobs reference — no per-blob ticket is minted.
//
// Authorization is the caller's datasource-queue grant plus the source row's own
// org, NOT a request-supplied tenant: the source is loaded by id and the fetch
// is authorized against that source's org, so a cross-tenant claimer reaches any
// source while a hypothetical org-bound principal reaches only its own. The blob
// is read from the source's repository mirror, fetched with the source's
// decrypted token when the mirror lacks it; the token never leaves accounts, and
// anything over maxContentTicketBytes is refused rather than buffered.
func (s *Service) ModuleFetchDatasourceBlob(ctx context.Context, caller ModuleCaller, sourceID, blobSHA string) ([]byte, string, error) {
	ctx, releaseAuthority, fenceErr := s.BeginModuleAuthorityUse(ctx)
	if fenceErr != nil {
		return nil, "", fenceErr
	}
	defer releaseAuthority()

	w := wool.Get(ctx).In("ModuleFetchDatasourceBlob")
	grant, err := s.moduleCapability(ctx, caller)
	if err != nil {
		return nil, "", err
	}
	if !grant.allowsQueue(DatasourceIngestQueue) {
		return nil, "", status.Errorf(codes.PermissionDenied, "principal %s may not fetch datasource blobs: the %q queue grant is required", caller.PrincipalID, DatasourceIngestQueue)
	}
	if s.datasourceCipher == nil || s.newGitHubClient == nil {
		return nil, "", status.Error(codes.FailedPrecondition, "datasource connector is not configured")
	}
	source, err := s.store.GetDatasourceSourceByID(ctx, sourceID)
	if err != nil {
		return nil, "", status.Error(codes.Internal, w.Wrapf(err, "load source").Error())
	}
	if source == nil || source.Provider != DatasourceProviderGitHub {
		return nil, "", status.Errorf(codes.NotFound, "datasource source %s not found", sourceID)
	}
	if err := authorizeTenant(caller, grant, source.OrgID); err != nil {
		return nil, "", err
	}
	client, err := s.githubClientForSource(ctx, source)
	if err != nil {
		return nil, "", datasourceCredentialStatus(w, err)
	}
	// Trust boundary: blobSHA is caller-supplied and NOT re-validated against the
	// change set that referenced it. Authorization is enforced at the repository
	// grain — the caller is authorized against source.OrgID, and the SHA is read
	// only from that source's own repo (source.Repo) with that source's own token,
	// so a module can never reach another tenant's repository through this call.
	// Within the authorized repo, a git blob SHA is a content-addressed,
	// unguessable (SHA-1/-256) capability that accounts only ever hands a module
	// via an in-scope change-set payload, so an in-scope caller cannot fabricate a
	// SHA for out-of-scope content it was not already given. FetchDatasourceFiles,
	// which names a version, holds each file to the source's scope at it.
	content, err := s.readDatasourceBlob(ctx, source, client, blobSHA, maxContentTicketBytes)
	if err != nil {
		if errors.Is(err, github.ErrFileTooLarge) {
			return nil, "", status.Errorf(codes.FailedPrecondition, "blob exceeds the %d-byte fetch limit", maxContentTicketBytes)
		}
		return nil, "", datasourceGitHubStatus(w, err, "fetch blob")
	}
	// Record the data access on the source's own tenant spine. Each fetch is a
	// distinct access event (no idempotency key), and a transient audit-write
	// failure must not fail the read the module needs, so this is the
	// fire-and-forget emit rather than a transactional one.
	s.emit(ctx, caller.PrincipalID, "agent", EventDatasourceBlobFetched, "datasource", source.ID, source.OrgID,
		map[string]any{"repo": source.Repo, "blob_sha": blobSHA, "bytes": len(content)})
	return content, http.DetectContentType(content), nil
}

// Domain events (pub/sub, issue #493)
// ---------------------------------------------------------------------------

// moduleTx surfaces the ambient pgx transaction the Store opened for this
// request (WithOrgTx / WithControlPlane both carry it on ctx) so the events
// transport can join it — the transactional-outbox rule. It is typed as the
// port's opaque TxHandle, so the business layer never imports the concrete
// driver; a nil handle (no active tx) makes the transport open its own, which
// is only the test/simple-caller path, never a tenant publish.
func moduleTx(ctx context.Context) events.TxHandle {
	if tx := storetx.Tx(ctx); tx != nil {
		return tx
	}
	return nil
}

// mapPublishError narrows the transport's sentinel publish errors to gRPC codes:
// a reused id carrying a different fact is a caller contract violation, and an
// unroutable envelope is invalid input; anything else is an internal fault.
func mapPublishError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, events.ErrIdempotencyConflict):
		return status.Error(codes.FailedPrecondition, "event id reused with a different envelope")
	case errors.Is(err, events.ErrInvalidEnvelope):
		return status.Error(codes.InvalidArgument, "event envelope is not routable: id, type, and source are required")
	default:
		return status.Error(codes.Internal, err.Error())
	}
}

// ModulePublishEvent appends one domain event to the transactional outbox for
// the caller's tenant and returns the accepted envelope id. Authority is
// namespace + tenant: the event type's namespace (the segment before the first
// dot) must be one the principal declares, and the event is published for a
// tenant the caller may act on, and the type must be declared in the composed
// catalog. The insert joins the WithOrgTx transaction so
// the security-definer publish gate re-checks tenant == current_org under the
// app_tenant role; the relay fans the event out to matching subscriptions after
// commit. Publishing is deliberately not audited per-event — the durable event
// of record is itself the trail — so only subscription changes and replays emit
// audit events.
func (s *Service) ModulePublishEvent(ctx context.Context, caller ModuleCaller, tenant string, envelope *events.EventEnvelope) (string, error) {
	ctx, releaseAuthority, fenceErr := s.BeginModuleAuthorityUse(ctx)
	if fenceErr != nil {
		return "", fenceErr
	}
	defer releaseAuthority()

	grant, err := s.moduleCapability(ctx, caller)
	if err != nil {
		return "", err
	}
	if s.eventTransport == nil {
		return "", status.Error(codes.Internal, "event transport is not configured")
	}
	if envelope == nil {
		return "", status.Error(codes.InvalidArgument, "envelope is required")
	}
	if tenant == "" {
		return "", status.Error(codes.InvalidArgument, "tenant is required")
	}
	if err := authorizeTenant(caller, grant, tenant); err != nil {
		return "", err
	}
	namespace := eventcatalog.Namespace(envelope.GetType())
	if !grant.allowsNamespace(namespace) {
		return "", status.Errorf(codes.PermissionDenied, "principal %s may not publish events in namespace %q", caller.PrincipalID, namespace)
	}
	// The authorized tenant wins over any tenant id the client wrote into the
	// envelope: a caller cannot smuggle another tenant's scope past the namespace
	// gate. The DB gate re-checks it under the app_tenant role regardless.
	envelope.TenantId = tenant
	// Publish authority (the namespace grant) is deployment configuration, while
	// the catalog is compiled into this binary, so the two can disagree: a
	// principal may hold a namespace whose types this build was never composed
	// with. Refusing the publish is the only way that disagreement is visible.
	// Accepting it would silently drop the type's whole contract — its declared
	// partition, its visibility, its retention — and the producer that declared
	// it needs ordering would get none, with nothing anywhere reporting why.
	declared, inCatalog := eventcatalog.LookupPublished(envelope.GetType())
	if !inCatalog {
		return "", status.Errorf(codes.FailedPrecondition, "event type %q is not declared in this deployment's event catalog; add it to the module's events contribution and recompose", envelope.GetType())
	}
	if resourceType, missing := missingFollowableSubject(envelope); missing {
		return "", status.Errorf(codes.InvalidArgument,
			"event type %q is declared followable for resource type %q, so its subject must carry the resource id",
			envelope.GetType(), resourceType)
	}
	// The declared partition template is the ordering domain, and it is what a
	// caller that omits the key gets. Ordering is not free — publish_domain_event
	// holds a transaction-scoped advisory lock on the partition until the
	// producing transaction commits — so a type that declares no partition
	// publishes unordered rather than inheriting one it never promised. A key the
	// caller set deliberately (e.g. per-aggregate ordering within a tenant) wins
	// over the declaration.
	if envelope.GetPartitionKey() == "" {
		envelope.PartitionKey = eventcatalog.ResolvePartition(declared.Partition, tenant, envelope.GetBoundaryId())
	}

	if err := s.store.WithOrgTx(ctx, tenant, func(ctx context.Context) error {
		return s.eventTransport.Publish(ctx, moduleTx(ctx), envelope)
	}); err != nil {
		return "", mapPublishError(err)
	}
	return envelope.GetId(), nil
}

// followableLookup is the catalog consulted by the exact-target guard below,
// indirected through a var so a test can install a declaration. No composed
// contribution declares a followable resource yet, so without this seam the
// guard has no reachable failing path at all — and a guard nothing can exercise
// is one that can be inverted, or deleted outright, with every test still green.
var followableLookup = eventcatalog.LookupFollowable

// missingFollowableSubject reports the resource type an envelope should have
// targeted and did not, for a type some contribution declared followable: the
// envelope subject carries the resource id the host matches a follow on.
// Publishing without one fails nowhere downstream — it matches no follower and
// delivers nothing, which is indistinguishable from a resource nobody follows —
// so the publish is refused here instead.
//
// This binds the module publish path only, which is the one that can reach it.
// The first-party lifecycle producer cannot: every EventType it emits is
// saas.*-prefixed (audit_registry.go) while the catalog declares the unprefixed
// domain types, and compose refuses a follows declaration in the reserved saas
// namespace — so no lifecycle event can ever resolve to a followable resource.
func missingFollowableSubject(envelope *events.EventEnvelope) (string, bool) {
	if envelope.GetSubject() != "" {
		return "", false
	}
	declared, followable := followableLookup(envelope.GetType())
	if !followable {
		return "", false
	}
	return declared.ResourceType, true
}

// ModuleSubscribe creates, or idempotently re-affirms, a durable subscription
// delivering events matching typePattern onto queue for the calling principal.
// Authority is the queue grant plus two visibility rules. A solution principal
// may never subscribe a pattern that matches an internal published event, so
// internal events stay intra-platform; and it may never subscribe the platform's
// own namespace, whose types are the audit spine published for outbound webhook
// delivery — the compliance record of every action in the tenant, including the
// ones taken against the module itself. A re-subscribe of the same (principal,
// pattern, queue) returns the existing live row and emits no second audit event.
func (s *Service) ModuleSubscribe(ctx context.Context, caller ModuleCaller, typePattern, queue, delivery string) (*EventSubscription, error) {
	ctx, releaseAuthority, fenceErr := s.BeginModuleAuthorityUse(ctx)
	if fenceErr != nil {
		return nil, fenceErr
	}
	defer releaseAuthority()

	grant, err := s.moduleCapability(ctx, caller)
	if err != nil {
		return nil, err
	}
	if !grant.allowsQueue(queue) {
		return nil, status.Errorf(codes.PermissionDenied, "principal %s may not use queue %q", caller.PrincipalID, queue)
	}
	// An internal-visibility event is never delivered to a tenant-scoped
	// subscriber: reject a pattern that would match any internal published type.
	for _, internalType := range eventcatalog.InternalPublishedTypes() {
		if events.Matches(typePattern, internalType) {
			return nil, status.Errorf(codes.PermissionDenied, "type pattern %q matches internal event %q, which is not subscribable", typePattern, internalType)
		}
	}
	// The platform namespace is external so an org's own endpoints may receive it
	// over a webhook the org configured. That is a tenant's grant over its own
	// records, not a capability a module inherits by declaring a queue.
	if eventcatalog.Namespace(typePattern) == auditEventsNamespace {
		return nil, status.Errorf(codes.PermissionDenied, "type pattern %q is in the platform namespace, which is not subscribable", typePattern)
	}
	// Ordered delivery is only meaningful over a type that declares a partition;
	// without one the relay hands deliveries out unordered and says nothing. A
	// subscriber that asked for FIFO has to be told here, at subscribe time,
	// rather than discovering the reordering in production.
	if delivery == string(events.DeliveryOrdered) {
		for _, unorderedType := range eventcatalog.UnorderedPublishedTypesInNamespace(eventcatalog.Namespace(typePattern)) {
			if events.Matches(typePattern, unorderedType) {
				return nil, status.Errorf(codes.FailedPrecondition, "type pattern %q matches event %q, which declares no partition; ordered delivery cannot be provided for it", typePattern, unorderedType)
			}
		}
	}

	var created *EventSubscription
	if err := s.store.WithControlPlane(ctx, func(ctx context.Context) error {
		sub, inserted, e := s.store.CreateEventSubscription(ctx, &EventSubscription{
			SubscriberPrincipalID: caller.PrincipalID,
			TypePattern:           typePattern,
			Queue:                 queue,
			Delivery:              delivery,
			CreatedBy:             caller.PrincipalID,
		})
		if e != nil {
			return e
		}
		created = sub
		if !inserted {
			return nil // idempotent re-affirm of an existing subscription: no new audit event
		}
		return s.emitTx(ctx, caller.PrincipalID, "agent", EventEventSubscriptionCreated, "event_subscription", sub.ID, "", map[string]any{
			"subscription_id":         sub.ID,
			"subscriber_principal_id": sub.SubscriberPrincipalID,
			"type_pattern":            sub.TypePattern,
			"queue":                   sub.Queue,
		})
	}); err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	return created, nil
}

// ModuleUnsubscribe revokes one of the caller's own subscriptions. The revoke is
// scoped by subscriber principal, so a caller can only revoke what it owns;
// revoking an unknown or already-revoked subscription is NotFound and emits no
// audit event.
func (s *Service) ModuleUnsubscribe(ctx context.Context, caller ModuleCaller, subscriptionID string) error {
	ctx, releaseAuthority, fenceErr := s.BeginModuleAuthorityUse(ctx)
	if fenceErr != nil {
		return fenceErr
	}
	defer releaseAuthority()

	if _, err := s.moduleCapability(ctx, caller); err != nil {
		return err
	}
	var revoked bool
	if err := s.store.WithControlPlane(ctx, func(ctx context.Context) error {
		ok, e := s.store.RevokeEventSubscription(ctx, subscriptionID, caller.PrincipalID)
		if e != nil {
			return e
		}
		revoked = ok
		if !ok {
			return nil
		}
		return s.emitTx(ctx, caller.PrincipalID, "agent", EventEventSubscriptionRevoked, "event_subscription", subscriptionID, "", map[string]any{
			"subscription_id": subscriptionID,
		})
	}); err != nil {
		return status.Error(codes.Internal, err.Error())
	}
	if !revoked {
		return status.Errorf(codes.NotFound, "subscription %s not found for principal %s", subscriptionID, caller.PrincipalID)
	}
	return nil
}

// ModuleListSubscriptions returns the calling principal's live subscriptions.
func (s *Service) ModuleListSubscriptions(ctx context.Context, caller ModuleCaller) ([]*EventSubscription, error) {
	ctx, releaseAuthority, fenceErr := s.BeginModuleAuthorityUse(ctx)
	if fenceErr != nil {
		return nil, fenceErr
	}
	defer releaseAuthority()

	if _, err := s.moduleCapability(ctx, caller); err != nil {
		return nil, err
	}
	var subscriptions []*EventSubscription
	if err := s.store.WithControlPlane(ctx, func(ctx context.Context) error {
		var e error
		subscriptions, e = s.store.ListEventSubscriptions(ctx, caller.PrincipalID)
		return e
	}); err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	return subscriptions, nil
}

// ModuleReplayEvents re-delivers durable events of one type for the caller's
// tenant, created at or after since, only to the caller's own subscriptions.
// Each redelivery carries a fresh idempotency key so a consumer that already
// acknowledged the event still receives the replay. The replay itself is
// audited (a control-plane action) but the individual redeliveries are not.
func (s *Service) ModuleReplayEvents(ctx context.Context, caller ModuleCaller, tenant, eventType string, since time.Time) (int, error) {
	ctx, releaseAuthority, fenceErr := s.BeginModuleAuthorityUse(ctx)
	if fenceErr != nil {
		return 0, fenceErr
	}
	defer releaseAuthority()

	grant, err := s.moduleCapability(ctx, caller)
	if err != nil {
		return 0, err
	}
	if s.eventTransport == nil {
		return 0, status.Error(codes.Internal, "event transport is not configured")
	}
	if tenant == "" {
		return 0, status.Error(codes.InvalidArgument, "tenant is required")
	}
	if err := authorizeTenant(caller, grant, tenant); err != nil {
		return 0, err
	}
	redelivered, err := s.eventTransport.Replay(ctx, events.ReplaySelector{
		Type:                  eventType,
		TenantID:              tenant,
		Since:                 since,
		SubscriberPrincipalID: caller.PrincipalID,
	})
	if err != nil {
		return 0, status.Error(codes.Internal, err.Error())
	}
	if err := s.store.WithControlPlane(ctx, func(ctx context.Context) error {
		return s.emitTx(ctx, caller.PrincipalID, "agent", EventEventReplayed, "domain_event", eventType, "", map[string]any{
			"type":        eventType,
			"redelivered": redelivered,
		})
	}); err != nil {
		return 0, status.Error(codes.Internal, err.Error())
	}
	return redelivered, nil
}

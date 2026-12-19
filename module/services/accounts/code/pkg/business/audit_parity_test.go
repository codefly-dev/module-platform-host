package business

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// eventsEmittedOutsideRPC is the deliberate classification of every registered
// event no proto method policy declares: background jobs, the waitlist state
// machine, the role-catalog reconciler, and the module-facing EmitAuditEvent a
// consuming solution calls. Adding an event forces a choice — declare it on the
// RPC that emits it, or list it here — so the catalog can never grow a name
// nothing can reach.
var eventsEmittedOutsideRPC = []EventType{
	EventActivationAchieved,
	// Teams fed by identity-provider groups (identity_provider_groups.go):
	// mapped and applied through the business service, which no RPC serves
	// yet.
	EventTeamIdentityProviderGroupMapped, EventTeamIdentityProviderGroupUnmapped, EventTeamIdentityProviderGroupsApplied, EventTeamIdentityProviderGroupsRebaselined,
	// Work nobody is present for (authority_core_unattended.go): the host
	// operator's acts on synthetic identities and agent tool declarations,
	// through the business service, which no RPC serves.
	EventAuthoritySyntheticIdentityConfigured, EventAuthoritySyntheticIdentityRemoved,
	EventAuthorityAgentToolsDeclared, EventAuthorityAgentToolsWithdrawn,
	// An uninstall forgets the installation's access grants in the core's
	// own transaction (journalAuthorityAndAccess): no method's own event.
	EventAuthorityAccessForgotten,
	// A refusal of the authority core, written by its decision hook
	// (recordAuthorityDecision) on whichever question the core refused: an
	// Issue, a Check or a ListResources of the host interface. It is no
	// method's own event: a method policy declares what a call records when it
	// succeeds, and this is what the core records when it says no.
	EventAuthorityDecisionRefused,
	// The mesh authorizer records its decision before admitting the call.
	EventAuthorityMeshDecision,
	// The daily audit archive's receipt: written by a leased job the host's own
	// sweep enqueues, with no request behind it. There is deliberately no RPC
	// that archives a day — a scheduled, idempotent export is not something a
	// caller asks for.
	EventAuditArchiveExported,
	// The authority core journals an uninstall in its own transaction; the
	// host interfaces declare no uninstall RPC (codefly.dev/installation has
	// none), so the host's own teardown is its one caller today.
	EventAuthorityInstallationUninstalled,
	// A delivery re-converges an installation's consent on the new
	// generation, or leaves it offering an upgrade: the core journals either
	// in the composition transaction, whose RPC emits no audit of its own
	// (the delivery path records the applied binding itself).
	EventAuthorityInstallationReconverged,
	EventAuthorityInstallationUpgradeAvailable,
	EventAuthorityInstallationReachAdopted,
	// A delivery of a module a declared reach walks through journals what it
	// left unreached, or reached again, in the composition transaction.
	EventAuthorityInstallationReachUnreached,
	EventAuthorityInstallationReachRestored,
	// The declared-presence reconcile pass emits this: delivery declares a
	// generation and the host applies it, with no request behind it (#952).
	EventSolutionHostBindingApplied,
	// The delivery endpoint emits this for a release-signed module envelope:
	// an HTTP delivery, not an RPC, with no person behind it.
	EventModuleEnvelopeDelivered,
	// The reconciler tombstones declared presence outside an RPC.
	EventSolutionRegistrationDeleted,
	// saas.approval.approved, .denied and .decision_recorded are declared by
	// ApprovalReviewService.DecideApprovalReview.
	EventApprovalAsked,
	EventApprovalCancelled,
	EventApprovalEscalated,
	EventApprovalTimeout,
	// Retired, and emitted by nothing now: magic-link sign-in and the
	// database-backed flag inventory are deleted. The two types stay registered
	// because a journal may hold rows of them and consumers keep a copy of this
	// registry; removing a name would orphan both.
	EventAuthMagicLinkLogin,
	EventFeatureFlagUpdated,
	EventAuthSSOJitProvisioned,
	EventBillingCheckoutStarted,
	EventBillingFreePlan,
	EventDatasourceBlobFetched,
	EventDatasourceFilesFetched,
	EventDatasourceBranchDeleted,
	EventDatasourceChangeSetCompiled,
	// SyncDatasourceSource emits this only when replacing a credential; the
	// RPC policy declares the sync-request event common to every invocation.
	EventDatasourceForcePushReconciled,
	EventDatasourceSnapshotTooLarge,
	EventDatasourceSyncCompleted,
	EventDatasourceSyncFailed,
	// The App-level installation reconciler emits these from its leased job:
	// the transition originates in a third party's GitHub account, not in any
	// request a tenant made.
	EventDatasourceSourceAccessLost,
	EventDatasourceSourceAccessRestored,
	EventDatasourceSourceRecovered,
	EventDocumentArchived,
	// A document module reports these through EmitAuditEvent: the `saas`
	// namespace is the host's, so a module cannot declare them itself.
	EventDocumentConfirmed,
	EventDocumentExtractorRevised,
	EventDocumentReadUnscoped,
	EventDocumentSearchUnscoped,
	// A document module's operator redrive reports this through EmitAuditEvent.
	EventDocumentDeadLetterRedriven,
	EventDocumentDeleted,
	EventDocumentEffectCommitted,
	EventDocumentFrozen,
	EventDocumentIngestSkippedStale,
	EventDocumentIngested,
	EventDocumentKnowledgePublished,
	EventDocumentOwnershipTransferred,
	EventDocumentPayloadConflict,
	EventDocumentProductionCommitted,
	// Module-authenticated document readers emit these observations.
	EventDocumentRead,
	EventDocumentSearch,
	EventDocumentQuarantineReleased,
	EventDocumentQuarantined,
	EventDocumentRenamed,
	EventDocumentSnapshotCommitted,
	EventDocumentSnapshotSkippedStale,
	EventDocumentSubscribed,
	EventDocumentUnarchived,
	EventDocumentUnfrozen,
	EventDocumentUnsubscribed,
	EventDocumentVersionMinted,
	// Domain-event pub/sub (issue #493). These are emitted inside the producer's
	// transaction through emitTx rather than by the declarative RPC emission, so
	// the audit record commits or rolls back with the subscription change itself;
	// the RPCs correspondingly declare AUDIT_EMISSION_NONE. Subscription creation
	// also happens with no RPC in the picture at all, when install materializes a
	// catalog `consumes` entry (events_materialize.go).
	EventEventReplayed,
	EventEventSubscriptionCreated,
	EventEventSubscriptionRevoked,
	EventGDPRDeletionDone,
	EventUserCreated,
	EventWaitlistApproved,
	EventWaitlistConverted,
	EventWaitlistJoined,
	EventWaitlistPending,
	EventWaitlistRejected,
	EventWaitlistVerified,
}

// policyDeclaredEvents collects every audit event named by a method policy on
// the same descriptor set rpc_policy.go lints, so the proto declarations and the
// Go catalog are read from one place rather than maintained as two lists.
func policyDeclaredEvents() map[EventType][]string {
	declared := make(map[EventType][]string)
	for _, service := range accountServiceDescriptors() {
		for i := 0; i < service.Methods().Len(); i++ {
			method := service.Methods().Get(i)
			policy, _ := descriptorMethodPolicy(method)
			for _, event := range policy.GetAudit().GetEvents() {
				full := string(service.FullName()) + "/" + string(method.Name())
				declared[EventType(event)] = append(declared[EventType(event)], full)
			}
		}
	}
	return declared
}

// A method policy declaring an event the catalog does not know is a name that
// can never be emitted: it passes the auditEventName format check, so nothing
// else catches it, and the webhook subscriptions a customer creates against it
// silently never fire.
func TestAuditPolicyEventsAreRegistered(t *testing.T) {
	declared := policyDeclaredEvents()
	require.NotEmpty(t, declared, "expected the accounts descriptors to declare audit events")
	for event, methods := range declared {
		_, ok := auditEventIndex[event]
		require.Truef(t, ok,
			"method policy on %v declares audit event %q, which is not in the registry", methods, event)
	}
}

// The reverse direction: the catalog is exactly the events some RPC declares
// plus the ones emitted outside the RPC path, and the two sets are disjoint.
func TestEveryRegisteredEventIsReachable(t *testing.T) {
	declared := policyDeclaredEvents()

	outside := make(map[EventType]struct{}, len(eventsEmittedOutsideRPC))
	for _, event := range eventsEmittedOutsideRPC {
		_, dup := outside[event]
		require.Falsef(t, dup, "duplicate entry %q in eventsEmittedOutsideRPC", event)
		outside[event] = struct{}{}
		_, registered := auditEventIndex[event]
		require.Truef(t, registered, "eventsEmittedOutsideRPC lists %q, which is not in the registry", event)
		require.NotContainsf(t, declared, event,
			"%q is declared by a method policy, so it must not also be listed as emitted outside RPC", event)
	}

	for _, d := range auditEventCatalog {
		_, byPolicy := declared[d.Type]
		_, byOther := outside[d.Type]
		require.Truef(t, byPolicy || byOther,
			"registered event %q is emitted by nothing: declare it on the RPC that emits it "+
				"or add it to eventsEmittedOutsideRPC", d.Type)
	}
}

package business

import (
	"google.golang.org/protobuf/reflect/protoreflect"

	// The interface descriptors must be linked for RPCPolicies and the catalog
	// generators to see them; the policy sidecar below is what names them.
	_ "accounts/pkg/gen/host/access/v1"
	_ "accounts/pkg/gen/host/artifact/v1"
	_ "accounts/pkg/gen/host/audit/v1"
	_ "accounts/pkg/gen/host/authority/v1"
	_ "accounts/pkg/gen/host/composition/v1"
	_ "accounts/pkg/gen/host/installation/v1"
	_ "accounts/pkg/gen/host/notification/v1"
	_ "accounts/pkg/gen/host/session/v1"
	policyv1 "accounts/pkg/gen/saas/policy/v1"
)

// InterfaceMethodPolicies is the host's policy for the methods of the published
// host interfaces (codefly.dev/authority, composition,
// installation, session). Those protos carry no saas.policy option on purpose:
// exposure, tenancy, audit and rate limits are how THIS implementation guards an
// operation, not what a caller is promised, and the same interface is served by
// the mini gateway with none of them. So the policy lives beside the
// implementation, keyed by full method, and RPCPolicies reads it when the
// descriptor carries no option. A method of these packages that is missing here
// is a policy error like a missing option, and the interceptor refuses it.
// HostIssueMethod is the interface's issue, one of the two methods whose
// authentication is carried by the request's shape rather than by a bearer
// alone. A person is the signed-in bearer; a workload is the credential in the
// request; a child hop, or an issue from a delegation, is the actor's credential
// (with the parent token). The interceptor lets a bearer-less call reach the
// adapter, which authenticates the shape and refuses a bearer-less person by
// name; a bearer, when present, is verified as on every other method.
const HostIssueMethod = "/host.authority.v1.AuthorityService/Issue"

// HostGetDelegationMethod is the other: a delegation is read by its grantor's
// bearer or by its module's workload credential in the request.
const HostGetDelegationMethod = "/host.authority.v1.AuthorityService/GetDelegation"

// ShapeAuthenticated reports whether a bearer-less call to method reaches its
// adapter, which authenticates the request's shape itself.
func ShapeAuthenticated(method string) bool {
	return method == HostIssueMethod || method == HostGetDelegationMethod
}

// HostApplyManifestMethod is the composition interface's delivery.
const HostApplyManifestMethod = "/host.composition.v1.CompositionService/ApplyManifest"

// HostRegisterAdmissionKeyMethod is the hop registering the public key it
// signs call admissions with.
const HostRegisterAdmissionKeyMethod = "/host.authority.v1.AuthorityService/RegisterAdmissionKey"

// The installation-owned resource methods (authority 0.3.0), each called by a
// kind's serving module with its workload credential, decided by the
// authority core.
const (
	HostAttachResourceMethod    = "/host.authority.v1.AuthorityService/AttachResource"
	HostDetachResourceMethod    = "/host.authority.v1.AuthorityService/DetachResource"
	HostAuthorizeTransferMethod = "/host.authority.v1.AuthorityService/AuthorizeTransfer"
)

// servedInClusterOnly are the procedures this module serves on its own
// listener and never routes at the gateway edge. Each authenticates in the
// request itself, and its caller is an in-cluster workload that reaches
// accounts directly, so routing it through the edge would put its credential
// across the perimeter for no gain.
//
//   - ApplyManifest takes the module's `delivery` service account token and
//     the signed carrier, exactly as the HTTP delivery route does, which is
//     kept off the gateway for the same reason (work.go): delivery is
//     in-cluster and never the public edge.
//   - RegisterAdmissionKey takes the hop's workload credential; the hop runs
//     in the cell and calls accounts directly.
//   - AttachResource, DetachResource and AuthorizeTransfer take the serving
//     module's workload credential, from inside the cell.
//
// Their exposure stays public on the Connect listener, where each in-cluster
// caller presents its own credential; an internal exposure would refuse it
// there and leave only the private listener, which asks the shared internal
// token.
var servedInClusterOnly = map[string]struct{}{
	// Only the module edge holds the workload credential for app calls.
	"/host.authority.v1.AuthorityService/AppAccess":       {},
	"/host.authority.v1.AuthorityService/ChangeAppAccess": {},
	"/host.authority.v1.AuthorityService/IssueForApp":     {},

	HostApplyManifestMethod:        {},
	HostRegisterAdmissionKeyMethod: {},
	HostAttachResourceMethod:       {},
	HostDetachResourceMethod:       {},
	HostAuthorizeTransferMethod:    {},
}

// ServedInClusterOnly reports whether procedure is served on this module's own
// listener only, so the gateway route catalog must never carry it.
func ServedInClusterOnly(procedure string) bool {
	_, ok := servedInClusterOnly[procedure]
	return ok
}

// credentialInRequest lists the interface procedures a workload calls with
// its proof in the request itself: the capability being checked, a workload
// credential, or (Keys) nothing, because it answers public keys. No session
// names their caller, and one person's action costs one such call per hop it
// crosses, so they are budgeted as machine traffic and never from the budget
// an anonymous visitor's address is given.
var credentialInRequest = map[string]struct{}{
	"/host.authority.v1.AuthorityService/Check":         {},
	"/host.authority.v1.AuthorityService/Keys":          {},
	"/host.authority.v1.AuthorityService/ListResources": {},
	HostRegisterAdmissionKeyMethod:                      {},
	HostAttachResourceMethod:                            {},
	HostDetachResourceMethod:                            {},
	HostAuthorizeTransferMethod:                         {},
	HostApplyManifestMethod:                             {},
	"/host.installation.v1.InstallationService/Current": {},
	"/host.access.v1.AccessService/Grant":               {},
	"/host.access.v1.AccessService/Revoke":              {},
	"/host.access.v1.AccessService/ListGrants":          {},
	"/host.access.v1.AccessService/Forget":              {},
	"/host.access.v1.AccessService/Check":               {},
	"/host.access.v1.AccessService/CheckBatch":          {},
	"/host.access.v1.AccessService/ListViewerGrants":    {},
	"/host.artifact.v1.ArtifactService/Approve":         {},
	"/host.artifact.v1.ArtifactService/Authorize":       {},
	"/host.artifact.v1.ArtifactService/Revoke":          {},
	// The audit and notification interfaces, each called by a composed
	// module with its workload credential.
	"/host.audit.v1.AuditService/DeclareEventTypes":             {},
	"/host.audit.v1.AuditService/Emit":                          {},
	"/host.notification.v1.NotificationService/NotifyUser":      {},
	"/host.notification.v1.NotificationService/NotifyOrgAdmins": {},
}

// CredentialInRequest reports whether procedure is one a workload calls with
// its proof in the request, with no session naming the caller.
func CredentialInRequest(procedure string) bool {
	_, ok := credentialInRequest[procedure]
	return ok
}

func InterfaceMethodPolicies() map[string]*policyv1.MethodPolicy {
	authenticatedMint := func(event string) *policyv1.MethodPolicy {
		return &policyv1.MethodPolicy{
			Exposure:            policyv1.Exposure_EXPOSURE_AUTHENTICATED,
			Tenant:              policyv1.TenantRequirement_TENANT_REQUIREMENT_ORG_MEMBER,
			Mfa:                 policyv1.MFARequirement_MFA_REQUIREMENT_NONE,
			Audit:               &policyv1.AuditPolicy{Events: []string{event}, Emission: policyv1.AuditEmission_AUDIT_EMISSION_SUCCESS},
			Idempotency:         policyv1.IdempotencyRequirement_IDEMPOTENCY_REQUIREMENT_FORBIDDEN,
			RateLimit:           policyv1.RateLimitClass_RATE_LIMIT_CLASS_SENSITIVE,
			RequestSensitivity:  policyv1.Sensitivity_SENSITIVITY_CONFIDENTIAL,
			ResponseSensitivity: policyv1.Sensitivity_SENSITIVITY_SECRET,
			PlatformRole:        policyv1.PlatformRoleRequirement_PLATFORM_ROLE_REQUIREMENT_NONE,
			Impersonation:       policyv1.ImpersonationRequirement_IMPERSONATION_REQUIREMENT_FORBIDDEN,
		}
	}
	read := func(exposure policyv1.Exposure, tenant policyv1.TenantRequirement, sensitivity policyv1.Sensitivity) *policyv1.MethodPolicy {
		return &policyv1.MethodPolicy{
			Exposure: exposure, Tenant: tenant,
			Mfa:                 policyv1.MFARequirement_MFA_REQUIREMENT_NONE,
			Audit:               &policyv1.AuditPolicy{Emission: policyv1.AuditEmission_AUDIT_EMISSION_NONE},
			Idempotency:         policyv1.IdempotencyRequirement_IDEMPOTENCY_REQUIREMENT_OPTIONAL,
			RateLimit:           policyv1.RateLimitClass_RATE_LIMIT_CLASS_STANDARD_READ,
			RequestSensitivity:  sensitivity,
			ResponseSensitivity: sensitivity,
			PlatformRole:        policyv1.PlatformRoleRequirement_PLATFORM_ROLE_REQUIREMENT_NONE,
			Impersonation:       impersonationFor(exposure),
		}
	}
	sessionMint := func(event string) *policyv1.MethodPolicy {
		p := authenticatedMint(event)
		p.Tenant = policyv1.TenantRequirement_TENANT_REQUIREMENT_NONE
		return p
	}
	adminWrite := func(event string) *policyv1.MethodPolicy {
		p := authenticatedMint(event)
		p.Tenant = policyv1.TenantRequirement_TENANT_REQUIREMENT_ORG_ADMIN
		p.RateLimit = policyv1.RateLimitClass_RATE_LIMIT_CLASS_STANDARD_WRITE
		p.ResponseSensitivity = policyv1.Sensitivity_SENSITIVITY_CONFIDENTIAL
		return p
	}
	// A role change is an administrator's or the installation's installer's,
	// at the organization the session was opened at: the core decides both,
	// answering another organization's installation and an absent one alike,
	// so the perimeter adds no tenant floor that would answer differently.
	// The core journals the change in its own transaction.
	roleChange := func(event EventType) *policyv1.MethodPolicy {
		p := adminWrite(string(event))
		p.Tenant = policyv1.TenantRequirement_TENANT_REQUIREMENT_NONE
		return p
	}
	// A workload's call authenticated by the credential in its request, from
	// inside the cell (ServedInClusterOnly).
	workloadCall := func(request policyv1.Sensitivity) *policyv1.MethodPolicy {
		return &policyv1.MethodPolicy{
			Exposure: policyv1.Exposure_EXPOSURE_PUBLIC, Tenant: policyv1.TenantRequirement_TENANT_REQUIREMENT_NONE,
			Mfa:                 policyv1.MFARequirement_MFA_REQUIREMENT_NONE,
			Audit:               &policyv1.AuditPolicy{Emission: policyv1.AuditEmission_AUDIT_EMISSION_NONE},
			Idempotency:         policyv1.IdempotencyRequirement_IDEMPOTENCY_REQUIREMENT_OPTIONAL,
			RateLimit:           policyv1.RateLimitClass_RATE_LIMIT_CLASS_AUTHENTICATION,
			RequestSensitivity:  request,
			ResponseSensitivity: policyv1.Sensitivity_SENSITIVITY_INTERNAL,
			PlatformRole:        policyv1.PlatformRoleRequirement_PLATFORM_ROLE_REQUIREMENT_NONE,
		}
	}
	// A resource change is journaled by the core in the transaction that makes it.
	resourceChange := func(event EventType) *policyv1.MethodPolicy {
		p := workloadCall(policyv1.Sensitivity_SENSITIVITY_SECRET)
		p.Audit = &policyv1.AuditPolicy{Events: []string{string(event)}, Emission: policyv1.AuditEmission_AUDIT_EMISSION_SUCCESS}
		return p
	}
	accessChange := func(event EventType) *policyv1.MethodPolicy {
		p := workloadCall(policyv1.Sensitivity_SENSITIVITY_SECRET)
		p.Audit = &policyv1.AuditPolicy{Events: []string{string(event)}, Emission: policyv1.AuditEmission_AUDIT_EMISSION_SUCCESS}
		return p
	}
	// A module's own record, filed through the audit or the notification
	// interface: the journal row is written in the transaction that makes it.
	moduleRecord := func(event EventType) *policyv1.MethodPolicy {
		p := workloadCall(policyv1.Sensitivity_SENSITIVITY_SECRET)
		p.Audit = &policyv1.AuditPolicy{Events: []string{string(event)}, Emission: policyv1.AuditEmission_AUDIT_EMISSION_SUCCESS}
		return p
	}
	// An artifact consent or its withdrawal is a mutation the decision records
	// in the audit journal (saas.module.executable_artifact_decision).
	artifactConsent := func() *policyv1.MethodPolicy {
		p := workloadCall(policyv1.Sensitivity_SENSITIVITY_SECRET)
		p.Audit = &policyv1.AuditPolicy{Events: []string{string(EventExecutableArtifactDecision)}, Emission: policyv1.AuditEmission_AUDIT_EMISSION_SUCCESS}
		return p
	}
	admissionKeyRegistration := workloadCall(policyv1.Sensitivity_SENSITIVITY_SECRET)
	admissionKeyRegistration.Audit = &policyv1.AuditPolicy{
		Events: []string{string(EventHopAdmissionKeyPublished)}, Emission: policyv1.AuditEmission_AUDIT_EMISSION_SUCCESS,
	}
	return map[string]*policyv1.MethodPolicy{
		// Every issue is recorded before it is handed out: a child hop as a child
		// session, every other shape as a task started.
		"/host.authority.v1.AuthorityService/Issue": func() *policyv1.MethodPolicy {
			p := authenticatedMint(string(EventWorkContextTaskStarted))
			p.Audit.Events = append(p.Audit.Events, string(EventWorkContextChildSession))
			return p
		}(),
		// Check is authenticated by the token it checks: the caller is whoever holds it,
		// and the answer says nothing the token does not already carry but its standing.
		"/host.authority.v1.AuthorityService/Check": read(policyv1.Exposure_EXPOSURE_PUBLIC, policyv1.TenantRequirement_TENANT_REQUIREMENT_NONE, policyv1.Sensitivity_SENSITIVITY_CONFIDENTIAL),
		"/host.authority.v1.AuthorityService/Keys":  read(policyv1.Exposure_EXPOSURE_PUBLIC, policyv1.TenantRequirement_TENANT_REQUIREMENT_NONE, policyv1.Sensitivity_SENSITIVITY_PUBLIC),
		// The hop proves itself with its workload credential and only a public
		// key travels. A key's first publication is audited in the transaction
		// that publishes it; its renewal every lease is not an event.
		HostRegisterAdmissionKeyMethod: admissionKeyRegistration,
		HostAttachResourceMethod:       resourceChange(EventAuthorityResourceAttached),
		HostDetachResourceMethod:       resourceChange(EventAuthorityResourceDetached),
		HostAuthorizeTransferMethod:    resourceChange(EventAuthorityResourceTransferred),
		// ListResources is authenticated by the capability it is asked about, like Check.
		"/host.authority.v1.AuthorityService/ListResources": read(policyv1.Exposure_EXPOSURE_PUBLIC, policyv1.TenantRequirement_TENANT_REQUIREMENT_NONE, policyv1.Sensitivity_SENSITIVITY_CONFIDENTIAL),
		// A delegation names no organisation: it is the bearer's, so the floor is
		// the authenticated caller and the organisation is the session's.
		"/host.authority.v1.AuthorityService/AppAccess":        read(policyv1.Exposure_EXPOSURE_AUTHENTICATED, policyv1.TenantRequirement_TENANT_REQUIREMENT_NONE, policyv1.Sensitivity_SENSITIVITY_CONFIDENTIAL),
		"/host.authority.v1.AuthorityService/ChangeAppAccess":  sessionMint(string(EventAuthorityAppAccessChanged)),
		"/host.authority.v1.AuthorityService/IssueForApp":      sessionMint(string(EventWorkContextChildSession)),
		"/host.authority.v1.AuthorityService/Delegate":         sessionMint(string(EventModuleDelegationGranted)),
		"/host.authority.v1.AuthorityService/RevokeDelegation": sessionMint(string(EventModuleDelegationRevoked)),
		// The kill switches. The caller is a signed-in administrator and the
		// core decides whether they administer the organisation the subject is
		// in: the perimeter adds no tenant floor, which would be a second
		// place deciding it and would name the organisation before the core
		// read it from the session. The history is the same administrator's.
		"/host.authority.v1.AuthorityService/Suspend":         sessionMint(string(EventAuthoritySuspensionPlaced)),
		"/host.authority.v1.AuthorityService/Resume":          sessionMint(string(EventAuthoritySuspensionLifted)),
		"/host.authority.v1.AuthorityService/ListSuspensions": read(policyv1.Exposure_EXPOSURE_AUTHENTICATED, policyv1.TenantRequirement_TENANT_REQUIREMENT_NONE, policyv1.Sensitivity_SENSITIVITY_CONFIDENTIAL),
		"/host.authority.v1.AuthorityService/GetDelegation":   read(policyv1.Exposure_EXPOSURE_AUTHENTICATED, policyv1.TenantRequirement_TENANT_REQUIREMENT_NONE, policyv1.Sensitivity_SENSITIVITY_CONFIDENTIAL),
		// Authentication belongs to signed delivery and its workload credential.
		// In-cluster only (ServedInClusterOnly): never routed at the gateway.
		HostApplyManifestMethod: {
			Exposure: policyv1.Exposure_EXPOSURE_PUBLIC, Tenant: policyv1.TenantRequirement_TENANT_REQUIREMENT_NONE,
			Mfa: policyv1.MFARequirement_MFA_REQUIREMENT_NONE,
			// The delivery path this will route into emits saas.solution.host_binding_applied itself (outside RPC); declaring it here too would double it.
			Audit:               &policyv1.AuditPolicy{Emission: policyv1.AuditEmission_AUDIT_EMISSION_NONE},
			Idempotency:         policyv1.IdempotencyRequirement_IDEMPOTENCY_REQUIREMENT_OPTIONAL,
			RateLimit:           policyv1.RateLimitClass_RATE_LIMIT_CLASS_AUTHENTICATION,
			RequestSensitivity:  policyv1.Sensitivity_SENSITIVITY_SECRET,
			ResponseSensitivity: policyv1.Sensitivity_SENSITIVITY_INTERNAL,
			PlatformRole:        policyv1.PlatformRoleRequirement_PLATFORM_ROLE_REQUIREMENT_NONE,
		},
		// A member's to ask: the core admits an organization administrator, and
		// a module page's installer-role holder approving its update (its
		// approver), and refuses anyone else.
		"/host.installation.v1.InstallationService/Install": func() *policyv1.MethodPolicy {
			p := adminWrite(string(EventAuthorityInstallationRequested))
			p.Tenant = policyv1.TenantRequirement_TENANT_REQUIREMENT_ORG_MEMBER
			p.Audit.Events = append(p.Audit.Events, string(EventAuthorityInstallationActivated), string(EventAuthorityInstallationUpgraded))
			return p
		}(),
		// A module authenticates by its workload credential and a current parent
		// addressed to it; it reads its own installation's metadata and nothing more.
		"/host.installation.v1.InstallationService/Current": workloadCall(policyv1.Sensitivity_SENSITIVITY_SECRET),
		// The audit and notification interfaces: a composed module proves
		// itself by its workload credential in the request and names an
		// organization where it is installed. Each call that changes
		// something is one row of the audit journal (host_services.go).
		"/host.audit.v1.AuditService/DeclareEventTypes":             moduleRecord(EventModuleAuditTypesDeclared),
		"/host.audit.v1.AuditService/Emit":                          moduleRecord(EventModuleEventFiled),
		"/host.notification.v1.NotificationService/NotifyUser":      moduleRecord(EventModuleNotificationRequested),
		"/host.notification.v1.NotificationService/NotifyOrgAdmins": moduleRecord(EventModuleNotificationRequested),
		// The artifact interface: a module proves itself by its workload
		// credential and presents a parent capability addressed to it; consent
		// is the person's, decided by accounts' one artifact decision.
		// The access interface: the module serving a kind proves itself by its
		// workload credential and forwards the Work Context of whoever asks,
		// both in the request; who may grant, revoke, read or forget is the
		// shared access core's decision. A grant made, revoked or forgotten
		// is recorded in the audit journal in the transaction that writes it.
		"/host.access.v1.AccessService/Grant":                      accessChange(EventAuthorityAccessGranted),
		"/host.access.v1.AccessService/Revoke":                     accessChange(EventAuthorityAccessRevoked),
		"/host.access.v1.AccessService/Forget":                     accessChange(EventAuthorityAccessRevoked),
		"/host.access.v1.AccessService/ListGrants":                 workloadCall(policyv1.Sensitivity_SENSITIVITY_SECRET),
		"/host.access.v1.AccessService/Check":                      workloadCall(policyv1.Sensitivity_SENSITIVITY_SECRET),
		"/host.access.v1.AccessService/CheckBatch":                 workloadCall(policyv1.Sensitivity_SENSITIVITY_SECRET),
		"/host.access.v1.AccessService/ListViewerGrants":           workloadCall(policyv1.Sensitivity_SENSITIVITY_SECRET),
		"/host.artifact.v1.ArtifactService/Approve":                artifactConsent(),
		"/host.artifact.v1.ArtifactService/Authorize":              workloadCall(policyv1.Sensitivity_SENSITIVITY_SECRET),
		"/host.artifact.v1.ArtifactService/Revoke":                 artifactConsent(),
		"/host.installation.v1.InstallationService/Review":         read(policyv1.Exposure_EXPOSURE_AUTHENTICATED, policyv1.TenantRequirement_TENANT_REQUIREMENT_ORG_MEMBER, policyv1.Sensitivity_SENSITIVITY_CONFIDENTIAL), // the core answers an administrator, and a module page's installer-role holder for its update
		"/host.installation.v1.InstallationService/GrantRole":      roleChange(EventAuthorityRoleGranted),
		"/host.installation.v1.InstallationService/RevokeRole":     roleChange(EventAuthorityRoleRevoked),
		"/host.installation.v1.InstallationService/ListRoleGrants": read(policyv1.Exposure_EXPOSURE_AUTHENTICATED, policyv1.TenantRequirement_TENANT_REQUIREMENT_NONE, policyv1.Sensitivity_SENSITIVITY_CONFIDENTIAL),
		"/host.installation.v1.InstallationService/List":           read(policyv1.Exposure_EXPOSURE_AUTHENTICATED, policyv1.TenantRequirement_TENANT_REQUIREMENT_ORG_ADMIN, policyv1.Sensitivity_SENSITIVITY_CONFIDENTIAL), // an administrator's read; a member's own view is ListHeld
		// A member's navigation: their own holdings. The core refuses a caller
		// who is not a member of the organization they act at and answers a
		// member holding nothing an empty list, so the perimeter adds no tenant
		// floor that would refuse where the interface answers.
		"/host.installation.v1.InstallationService/ListHeld": read(policyv1.Exposure_EXPOSURE_AUTHENTICATED, policyv1.TenantRequirement_TENANT_REQUIREMENT_NONE, policyv1.Sensitivity_SENSITIVITY_CONFIDENTIAL),
		// The setup read beside the installation interface. Listing what is on
		// offer is an administrator's read. Reviewing one offer is the core's to
		// decide (an administrator, and whoever else it lets read what the
		// solution they use grants), so the perimeter adds no tenant floor that
		// would answer differently, as for the role grants.
		"/host.installation.v1.OfferService/ListOffers":  read(policyv1.Exposure_EXPOSURE_AUTHENTICATED, policyv1.TenantRequirement_TENANT_REQUIREMENT_ORG_ADMIN, policyv1.Sensitivity_SENSITIVITY_CONFIDENTIAL),
		"/host.installation.v1.OfferService/ReviewOffer": read(policyv1.Exposure_EXPOSURE_AUTHENTICATED, policyv1.TenantRequirement_TENANT_REQUIREMENT_NONE, policyv1.Sensitivity_SENSITIVITY_CONFIDENTIAL),
		// Current is the caller's own session: authenticated by the bearer it
		// describes, organisation-less like the session itself may be.
		"/host.session.v1.SessionService/Current": read(policyv1.Exposure_EXPOSURE_AUTHENTICATED, policyv1.TenantRequirement_TENANT_REQUIREMENT_NONE, policyv1.Sensitivity_SENSITIVITY_CONFIDENTIAL),
		// End ends the caller's own session and every role view and cast opened
		// from it: the bearer it is called with decides which, organisation-less
		// like the session itself may be. Recorded when it ends one; a retry
		// finds no open session and is refused, so it is not idempotent.
		"/host.session.v1.SessionService/End": func() *policyv1.MethodPolicy {
			p := authenticatedMint(string(EventAuthoritySessionEnded))
			p.Tenant = policyv1.TenantRequirement_TENANT_REQUIREMENT_NONE
			p.RateLimit = policyv1.RateLimitClass_RATE_LIMIT_CLASS_STANDARD_WRITE
			p.ResponseSensitivity = policyv1.Sensitivity_SENSITIVITY_CONFIDENTIAL
			return p
		}(),
		// OpenRoleView mints a session (a bearer), so its response is secret and its
		// retry is not idempotent. Any member opens one: the core decides which roles
		// the caller acts as, and journals the view in its own transaction.
		"/host.session.v1.SessionService/OpenRoleView": func() *policyv1.MethodPolicy {
			p := authenticatedMint(string(EventAuthorityRoleViewOpened))
			p.Tenant = policyv1.TenantRequirement_TENANT_REQUIREMENT_NONE
			p.RateLimit = policyv1.RateLimitClass_RATE_LIMIT_CLASS_STANDARD_WRITE
			return p
		}(),
		// OpenTeamCast mints a session too, and is journalled by the core as the
		// same event with the team it names. The perimeter adds no tenant floor:
		// who may act as a team is the core's one rule (whoever could grant its
		// roles), and a floor here would be a second place that decides it.
		"/host.session.v1.SessionService/OpenTeamCast": func() *policyv1.MethodPolicy {
			p := authenticatedMint(string(EventAuthorityRoleViewOpened))
			p.Tenant = policyv1.TenantRequirement_TENANT_REQUIREMENT_NONE
			p.RateLimit = policyv1.RateLimitClass_RATE_LIMIT_CLASS_STANDARD_WRITE
			return p
		}(),
		// The teams a person may act as: their own session's read, decided by
		// the core's one rule like OpenTeamCast, so the perimeter adds no tenant
		// floor that would be a second place deciding it.
		"/host.session.v1.SessionService/ListCastableTeams": read(policyv1.Exposure_EXPOSURE_AUTHENTICATED, policyv1.TenantRequirement_TENANT_REQUIREMENT_NONE, policyv1.Sensitivity_SENSITIVITY_CONFIDENTIAL),
		// The sign-in page reads it before anyone signs in; it answers none
		// unless fixture sign-in is enabled, and then the tokens SignIn takes.
		"/host.session.v1.SessionService/ListFixturePeople": {
			Exposure: policyv1.Exposure_EXPOSURE_PUBLIC, Tenant: policyv1.TenantRequirement_TENANT_REQUIREMENT_NONE,
			Mfa:                 policyv1.MFARequirement_MFA_REQUIREMENT_NONE,
			Audit:               &policyv1.AuditPolicy{Emission: policyv1.AuditEmission_AUDIT_EMISSION_NONE},
			Idempotency:         policyv1.IdempotencyRequirement_IDEMPOTENCY_REQUIREMENT_OPTIONAL,
			RateLimit:           policyv1.RateLimitClass_RATE_LIMIT_CLASS_AUTHENTICATION,
			RequestSensitivity:  policyv1.Sensitivity_SENSITIVITY_PUBLIC,
			ResponseSensitivity: policyv1.Sensitivity_SENSITIVITY_SECRET,
			PlatformRole:        policyv1.PlatformRoleRequirement_PLATFORM_ROLE_REQUIREMENT_NONE,
		},
		// The fixture membership calls are published with the session
		// interface and not served here: this host signs real people in, and
		// both answer Unimplemented. They are declared so the perimeter holds
		// them as it would an administrator's call if they ever were served.
		"/host.session.v1.SessionService/AddFixtureTeamMember":    read(policyv1.Exposure_EXPOSURE_AUTHENTICATED, policyv1.TenantRequirement_TENANT_REQUIREMENT_ORG_ADMIN, policyv1.Sensitivity_SENSITIVITY_CONFIDENTIAL),
		"/host.session.v1.SessionService/RemoveFixtureTeamMember": read(policyv1.Exposure_EXPOSURE_AUTHENTICATED, policyv1.TenantRequirement_TENANT_REQUIREMENT_ORG_ADMIN, policyv1.Sensitivity_SENSITIVITY_CONFIDENTIAL),
		"/host.session.v1.SessionService/SignIn": {
			Exposure: policyv1.Exposure_EXPOSURE_PUBLIC, Tenant: policyv1.TenantRequirement_TENANT_REQUIREMENT_NONE,
			Mfa:                 policyv1.MFARequirement_MFA_REQUIREMENT_NONE,
			Audit:               &policyv1.AuditPolicy{Events: []string{"saas.auth.login"}, Emission: policyv1.AuditEmission_AUDIT_EMISSION_SUCCESS},
			Idempotency:         policyv1.IdempotencyRequirement_IDEMPOTENCY_REQUIREMENT_FORBIDDEN,
			RateLimit:           policyv1.RateLimitClass_RATE_LIMIT_CLASS_AUTHENTICATION,
			RequestSensitivity:  policyv1.Sensitivity_SENSITIVITY_SECRET,
			ResponseSensitivity: policyv1.Sensitivity_SENSITIVITY_SECRET,
			PlatformRole:        policyv1.PlatformRoleRequirement_PLATFORM_ROLE_REQUIREMENT_NONE,
		},
	}
}

// impersonationFor: impersonation is a statement about a user identity, so only
// an authenticated policy says anything about it.
func impersonationFor(exposure policyv1.Exposure) policyv1.ImpersonationRequirement {
	if exposure == policyv1.Exposure_EXPOSURE_AUTHENTICATED {
		return policyv1.ImpersonationRequirement_IMPERSONATION_REQUIREMENT_FORBIDDEN
	}
	return policyv1.ImpersonationRequirement_IMPERSONATION_REQUIREMENT_UNSPECIFIED
}

// ServiceAPIPackage is this service's own protobuf package; every other package
// it serves is a published interface it implements.
const ServiceAPIPackage = "saas.accounts.v1"

// implementedHere reports whether this service serves a descriptor. Every
// accounts service is served; of the interface packages, InstallableService is
// the solution's side of the installation interface, so it is not served here.
// OfferService, the setup read beside InstallationService, is: every host
// answers it from the same core, so a solution's setup reads the same here and
// on the local authority.
func implementedHere(service protoreflect.ServiceDescriptor) bool {
	return string(service.FullName()) != "host.installation.v1.InstallableService"
}

// interfacePackage reports whether a proto package is one of the published host
// interfaces this service implements.
func interfacePackage(name string) bool {
	switch name {
	case "host.access.v1", "host.artifact.v1", "host.audit.v1", "host.authority.v1", "host.composition.v1", "host.installation.v1", "host.notification.v1", "host.session.v1":
		return true
	}
	return false
}

// interfaceDescriptions are the one-line descriptions the catalog requires for
// every served procedure, keyed as rpcDescriptions is: "Service/Method".
var interfaceDescriptions = map[string]string{
	"AuthorityService/Issue":                 "Issue a Work Context for one owner shape, one audience and the scopes asked for, bounded by what the owner holds.",
	"AuthorityService/Suspend":               "Suspend a person, an agent or an installation of the administrator's organisation: nothing is issued to it or admitted from it until the suspension is lifted.",
	"AuthorityService/Resume":                "Lift the standing suspension of the subject named; what it stopped is issued and admitted again.",
	"AuthorityService/ListSuspensions":       "List an organisation's kill-switch history for one of its administrators: every suspension, standing or lifted, oldest first.",
	"AuthorityService/Check":                 "Verify a presented Work Context for the audience the caller is, re-checking the revision and the seal live.",
	"AuthorityService/Keys":                  "Return the issuer and the public keys a verifier pins: the Work Context keys and, apart from them, the hop's admission keys.",
	"AuthorityService/RegisterAdmissionKey":  "Publish the hop's admission public key in Keys for one lease; only the hop's workload registers one.",
	"AuthorityService/AttachResource":        "Record that one resource created through an installation belongs to it; the kind's serving module asks.",
	"AuthorityService/DetachResource":        "Release one deleted resource from the installation that owns it; the kind's serving module asks.",
	"AuthorityService/AuthorizeTransfer":     "Decide whether an existing resource may join an installed solution's principal, and record it.",
	"CompositionService/ApplyManifest":       "Deliver one module instance's manifest at one generation; the ceiling is the manifest.",
	"AccessService/Grant":                    "Give one subject actions on one collection, document or exact version, or refresh the grant it already holds there.",
	"AccessService/Revoke":                   "End one subject's grant on one reference; a grant that does not exist is not found.",
	"AccessService/ListGrants":               "List the grants on one reference for its owner or an administrator of it.",
	"AccessService/Forget":                   "End every grant on a reference the module serving its kind removed.",
	"AccessService/Check":                    "Decide one action on one placed resource for the viewer and every actor of the forwarded Work Context.",
	"AccessService/CheckBatch":               "Decide one action on many placed resources, in request order, from one state of the grants.",
	"AccessService/ListViewerGrants":         "Page the references the viewer of the forwarded Work Context holds by a direct grant.",
	"AuditService/DeclareEventTypes":         "State the whole set of event types the calling module emits, replacing what it declared before.",
	"AuditService/Emit":                      "File one event of a type the calling module declared in the audit journal of an organization where it is installed.",
	"NotificationService/NotifyUser":         "Tell one member of an organization where the calling module is installed; a person who is no member is answered the same and told nothing.",
	"NotificationService/NotifyOrgAdmins":    "Tell every administrator of an organization where the calling module is installed, without saying who or how many they are.",
	"ArtifactService/Approve":                "Record a person's consent to an exact artifact a module runs, for one installation, under one of its installed artifact policies.",
	"ArtifactService/Authorize":              "Answer whether a standing approval covers an artifact for a run, under the policy's run permission.",
	"ArtifactService/Revoke":                 "Withdraw a person's approval of an artifact, for the person present.",
	"InstallationService/Current":            "Read the authenticated module's own active installation in the tenant of a current parent addressed to it.",
	"InstallationService/Install":            "Install one solution at one organisation under the consent its administrator reviewed; pending until its install step converges.",
	"InstallationService/Review":             "Read the exact authority offer an administrator consents to, without recording consent.",
	"InstallationService/GrantRole":          "Grant a person or a team one of an installed solution's roles.",
	"InstallationService/RevokeRole":         "Revoke one role grant; its subject's capabilities through the installation end.",
	"InstallationService/ListRoleGrants":     "List who holds which role on one installation.",
	"InstallationService/List":               "List what one organisation has installed.",
	"InstallationService/ListHeld":           "List the installations of the caller's organisation they hold a role on, with those roles: their own navigation.",
	"OfferService/ListOffers":                "List the solutions delivered to this host that one organisation's administrator may install.",
	"OfferService/ReviewOffer":               "Read one delivered solution's offer as the core holds it: each role's scopes, the operations and tools they reach, and the permission ceiling; the consent tuple for an administrator alone.",
	"AuthorityService/ListResources":         "Answer which resources of one kind a checked capability covers for one action, from its owner's current grants.",
	"AuthorityService/AppAccess":             "Read the caller's app roles and reviewed installation through the module edge.",
	"AuthorityService/ChangeAppAccess":       "Change one app policy under the caller's current administrative rights.",
	"AuthorityService/IssueForApp":           "Issue a single-use credential for one approved operation from an app.",
	"AuthorityService/Delegate":              "Record a signed-in person's grant to a module, within what they hold.",
	"AuthorityService/RevokeDelegation":      "End a delegation; every capability issued from it is refused from then on.",
	"AuthorityService/GetDelegation":         "Read whether one delegation still stands, for its module or its grantor.",
	"SessionService/SignIn":                  "Open a session for a fixture person by their fixture token.",
	"SessionService/OpenRoleView":            "Open a session that acts as some of the roles the caller holds on one installation; it only narrows.",
	"SessionService/OpenTeamCast":            "Open a session that acts as one team and nothing else, for a caller who could grant that team's roles.",
	"SessionService/Current":                 "Answer the session the caller's bearer belongs to, without the bearer: who it is, when it ends on its own and the grant epoch of what it holds.",
	"SessionService/End":                     "End the caller's session and every role view and cast opened from it; each of those bearers is unauthenticated from then on.",
	"SessionService/ListCastableTeams":       "List the teams the caller may act as now, each with what it holds, by the rule that decides OpenTeamCast.",
	"SessionService/ListFixturePeople":       "List the people fixture sign-in admits, in the fixture's order; none where it is not enabled.",
	"SessionService/AddFixtureTeamMember":    "Put a fixture person in a team on a host run on its fixture; this host does not serve it and answers Unimplemented.",
	"SessionService/RemoveFixtureTeamMember": "Take a fixture person out of a team on a host run on its fixture; this host does not serve it and answers Unimplemented.",
}

func init() {
	for key, description := range interfaceDescriptions {
		if _, taken := rpcDescriptions[key]; taken {
			panic("interface description collides with an accounts procedure: " + key)
		}
		rpcDescriptions[key] = description
	}
}

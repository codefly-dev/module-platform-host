//go:build !pure

package adapters

// What a module this host stopped serving had obtained, anywhere.
//
// A module the store holds in-process that a restarted host no longer lists
// is served nothing at its own audience (host_interface_unlisted_module_test.go).
// That alone leaves standing everything it obtained while it was served, for
// other audiences. This holds the host to refusing each shape of it, at the
// audience it is addressed to, on the same restartable host and composition:
// the module's own capability, its installation's, a hop it made on a
// person's capability, a capability it was issued on a person's delegation,
// and a synthetic identity it minted; and to issuing no hop on any of them,
// to any module. The same shapes obtained through a module the host still
// lists stand throughout, and once the module is listed again by the next
// start, everything it obtained is served again.
//
// The host applies no rule of its own here. The authority core does, in the
// verification every entry point passes through (its unserved-module rule),
// from the one thing this host states: the modules it lists for the
// in-process profile (authority.Config.PermitsInProcess). So a refusal here
// is the core's, made after the capability verified: a forged one is refused
// as unverified and told nothing of which modules this host serves
// (TestAccountsTellsAForgedCapabilityNothingOfAModuleItNoLongerServes).

import (
	"crypto/ed25519"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
	"github.com/codefly-dev/core/workcontext"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"accounts/pkg/business"
	auditv1 "accounts/pkg/gen/host/audit/v1"
	authorityv1 "accounts/pkg/gen/host/authority/v1"
	notificationv1 "accounts/pkg/gen/host/notification/v1"
)

// obtained is one capability a module obtained: where it is addressed, and a
// kind it holds there to list.
type obtained struct{ token, audience, kind string }

// obtainedThrough is each shape of capability module obtains, by name.
func (w unlistedModuleWorld) obtainedThrough(module string) map[string]obtained {
	w.t.Helper()
	t, client := w.t, w.probe.authority()
	credential := &authorityv1.WorkloadCredential{Credential: w.h.credential(module, module)}
	root, err := w.probe.issue(restartSeededToken, module)
	require.NoError(t, err)
	hop, err := client.Issue(w.ctx, &authorityv1.IssueRequest{As: &authorityv1.IssueRequest_ParentToken{ParentToken: root},
		Actor: credential, OperationBindingId: unlistedBinding, Audience: unlistedStore})
	require.NoError(t, err, "%s hops on a person's capability", module)
	own, err := client.Issue(w.ctx, &authorityv1.IssueRequest{As: &authorityv1.IssueRequest_Workload{Workload: credential},
		OperationBindingId: unlistedHeadless, Audience: unlistedVault, OrganizationId: fixtureOrganization})
	require.NoError(t, err, "%s is issued its own capability", module)
	agent, err := client.Issue(w.ctx, &authorityv1.IssueRequest{As: &authorityv1.IssueRequest_Installation{Installation: &authorityv1.InstallationRef{InstallationId: w.installations[module]}},
		Actor: credential, OperationBindingId: unlistedBinding, Audience: unlistedStore})
	require.NoError(t, err, "%s's installation acts for itself", module)
	// A synthetic identity the module's workload mints, which holds the
	// desk's user role: it is addressed to the desk.
	identity := "synthetic:" + module
	p := w.h.process()
	require.NoError(t, p.svc.ConfigureSyntheticIdentityAsOperator(w.ctx, conformanceOperator, domain.SyntheticIdentity{ID: identity, Organization: fixtureOrganization, Minters: []string{module}}))
	_, err = p.core.GrantRoleAsHost(w.ctx, authority.RoleRequest{Organization: fixtureOrganization, InstallationID: installedModule(t, w.ctx, p.core, authority.Person{ID: conformanceAlex, Organization: fixtureOrganization}, restartSeededTarget),
		Role: domain.UserRole, PersonID: identity})
	require.NoError(t, err)
	synthetic, err := client.Issue(w.ctx, &authorityv1.IssueRequest{As: &authorityv1.IssueRequest_Synthetic{Synthetic: &authorityv1.SyntheticIdentityRef{IdentityId: identity}},
		Actor: credential, Audience: restartSeededTarget})
	require.NoError(t, err, "%s mints a synthetic identity", module)
	// What Remi delegates to the module, which it is then issued with nobody
	// present: no session and no parent, the delegation alone.
	_, delegated := w.delegated(module)
	out := map[string]obtained{
		"a hop it made on a person's capability":             {hop.GetToken(), unlistedStore, unlistedRowKind},
		"a capability issued on a person's delegation to it": {delegated, unlistedStore, unlistedRowKind},
		"its own capability":                                 {own.GetToken(), unlistedVault, unlistedBlobKind},
		"its installation's capability":                      {agent.GetToken(), unlistedStore, unlistedRowKind},
		"a synthetic identity it minted":                     {synthetic.GetToken(), restartSeededTarget, restartSeededTarget + ".item"},
	}
	for shape, o := range out {
		decoded, err := workcontext.Decode(o.token)
		require.NoError(t, err)
		require.Contains(t, authority.SourceModules(decoded.Context()), module, "%s names the module it came through", shape)
		require.NotEqual(t, module, o.audience, "%s is addressed to another audience than the module's own", shape)
	}
	return out
}

// delegated is a delegation Remi makes to module, of the rows they read
// through it, and the capability the module's workload is issued on it at the
// store.
func (w unlistedModuleWorld) delegated(module string) (delegation, token string) {
	w.t.Helper()
	client := w.probe.authority()
	// What Remi holds of the store's rows through the module is what a hop
	// the module makes for them carries: that, exactly, is delegated.
	root, err := w.probe.issue(restartSeededToken, module)
	require.NoError(w.t, err)
	hop, err := client.Issue(w.ctx, &authorityv1.IssueRequest{As: &authorityv1.IssueRequest_ParentToken{ParentToken: root},
		Actor: &authorityv1.WorkloadCredential{Credential: w.h.credential(module, module)}, OperationBindingId: unlistedBinding, Audience: unlistedStore})
	require.NoError(w.t, err)
	var rows []*authorityv1.WorkScopeV1
	for _, held := range hop.GetContext().GetAuthorityScopes() {
		if held.GetResourceKind() == unlistedRowKind {
			rows = append(rows, held)
		}
	}
	require.NotEmpty(w.t, rows, "Remi holds none of the store's rows through %s", module)
	d, err := client.Delegate(w.probe.signIn(restartSeededToken), &authorityv1.DelegateRequest{Module: module,
		Scopes: rows, Purpose: "what a module the host stops serving was delegated"})
	require.NoError(w.t, err, "Remi delegates to %s what they hold through it: %v", module, rows)
	out, err := w.onDelegation(module, d.GetDelegationId())
	require.NoError(w.t, err, "%s is issued on Remi's delegation", module)
	return d.GetDelegationId(), out
}

// onDelegation asks, as module's workload, for a capability at the store on
// a delegation made to it.
func (w unlistedModuleWorld) onDelegation(module, delegation string) (string, error) {
	out, err := w.probe.authority().Issue(w.ctx, &authorityv1.IssueRequest{
		As:    &authorityv1.IssueRequest_Delegation{Delegation: &authorityv1.DelegationRef{DelegationId: delegation}},
		Actor: &authorityv1.WorkloadCredential{Credential: w.h.credential(module, module)}, OperationBindingId: unlistedBinding, Audience: unlistedStore})
	return out.GetToken(), err
}

// asks are the three questions asked about a capability at its audience.
func (w unlistedModuleWorld) asks(o obtained) map[string]error {
	client := w.probe.authority()
	_, check := client.Check(w.ctx, &authorityv1.CheckRequest{Token: o.token, Audience: o.audience})
	_, advisory := client.Check(w.ctx, &authorityv1.CheckRequest{Token: o.token, Audience: o.audience, Advisory: true})
	return map[string]error{"Check": check, "the advisory Check": advisory, "ListResources": w.listing(o.token, o.audience, o.kind)}
}

// deeper is the store's own hop, through its binding to the vault, on a
// capability it was handed.
func (w unlistedModuleWorld) deeper(parent string) error {
	_, err := w.probe.authority().Issue(w.ctx, &authorityv1.IssueRequest{As: &authorityv1.IssueRequest_ParentToken{ParentToken: parent},
		Actor: &authorityv1.WorkloadCredential{Credential: w.h.credential(unlistedStore, unlistedStore)}, OperationBindingId: unlistedDeeper, Audience: unlistedVault})
	return err
}

func TestAccountsRefusesEverywhereWhatAModuleItNoLongerServesObtained(t *testing.T) {
	w := composeUnlistedModuleWorld(t)
	refused, stands := w.obtainedThrough(unlistedModule), w.obtainedThrough(listedModule)
	// A person's own capability, which no module obtained.
	own, err := w.probe.issue(restartSeededToken, restartSeededTarget)
	require.NoError(t, err)
	served := func(t *testing.T, when string, through map[string]obtained) {
		t.Helper()
		for shape, o := range through {
			for ask, err := range w.asks(o) {
				require.NoError(t, err, "%s: %s of %s, at %s", when, ask, shape, o.audience)
			}
		}
		require.NoError(t, w.deeper(through["a hop it made on a person's capability"].token), "%s: the store hops on what the module handed it", when)
	}
	served(t, "while the host lists the module", refused)
	served(t, "while the host lists the module", stands)

	w.restartListing(listedModule)
	require.Equal(t, []string{unlistedModule}, w.h.process().svc.RefusedModules())

	t.Run("each shape of what the module obtained is refused at the audience it is addressed to", func(t *testing.T) {
		for shape, o := range refused {
			for ask, err := range w.asks(o) {
				require.True(t, notServedRefusal(err), "%s of %s, at %s, once the host stopped serving the module: %v", ask, shape, o.audience, err)
				require.Contains(t, status.Convert(err).Message(), unlistedModule, "%s of %s names the module", ask, shape)
			}
		}
	})
	t.Run("no hop is issued on what the module obtained, by a module the host serves, to any audience", func(t *testing.T) {
		for _, shape := range []string{"a hop it made on a person's capability", "a capability issued on a person's delegation to it"} {
			err := w.deeper(refused[shape].token)
			require.True(t, notServedRefusal(err), "the store's hop to the vault on %s: %v", shape, err)
			require.Contains(t, status.Convert(err).Message(), unlistedModule)
		}
	})
	t.Run("the same shapes through a module the host lists stand, and so does a person's own capability", func(t *testing.T) {
		served(t, "after the restart", stands)
		require.NoError(t, w.probe.check(own, restartSeededTarget))
	})
	t.Run("listed again by the next start, everything the module obtained is served again", func(t *testing.T) {
		w.restartListing(unlistedModule, listedModule)
		require.Empty(t, w.h.process().svc.RefusedModules())
		served(t, "listed again", refused)
		served(t, "listed again", stands)
	})
}

// A delegation a person made to a module while the host served it is issued
// on by nobody once the host stops serving the module: the delegation stands
// (nobody revoked it), and the module is issued nothing on it, at any
// audience, until the host lists it again. What it was issued on the
// delegation before is refused with the rest
// (TestAccountsRefusesEverywhereWhatAModuleItNoLongerServesObtained).
func TestAccountsIssuesNothingOnADelegationToAModuleItNoLongerServes(t *testing.T) {
	w := composeUnlistedModuleWorld(t)
	toUnlisted, before := w.delegated(unlistedModule)
	toListed, _ := w.delegated(listedModule)
	standing := func(t *testing.T, delegation string) bool {
		t.Helper()
		d, err := w.probe.authority().GetDelegation(w.probe.signIn(restartSeededToken), &authorityv1.GetDelegationRequest{DelegationId: delegation})
		require.NoError(t, err, "the grantor reads their delegation")
		return d.GetActive()
	}
	require.NoError(t, w.probe.check(before, unlistedStore))

	w.restartListing(listedModule)

	t.Run("the module is issued nothing on the delegation, which still stands", func(t *testing.T) {
		_, err := w.onDelegation(unlistedModule, toUnlisted)
		refusedOnAHeldDelegation(t, err, toUnlisted)
		require.True(t, standing(t, toUnlisted), "the delegation was revoked by the host no longer listing its module: it is held, and nobody revoked it")
	})
	t.Run("what it was issued on the delegation before is refused at the store, and the store is issued no hop on it", func(t *testing.T) {
		for ask, err := range w.asks(obtained{before, unlistedStore, unlistedRowKind}) {
			require.True(t, notServedRefusal(err), "%s of what the module was issued on the delegation: %v", ask, err)
		}
		require.True(t, notServedRefusal(w.deeper(before)), "the store hops on what the unlisted module was issued on a delegation")
	})
	t.Run("a delegation to a module the host lists is issued on as before", func(t *testing.T) {
		token, err := w.onDelegation(listedModule, toListed)
		require.NoError(t, err)
		require.NoError(t, w.probe.check(token, unlistedStore))
	})
	t.Run("another module is not issued on the delegation in its place", func(t *testing.T) {
		_, err := w.probe.authority().Issue(w.ctx, &authorityv1.IssueRequest{
			As:    &authorityv1.IssueRequest_Delegation{Delegation: &authorityv1.DelegationRef{DelegationId: toUnlisted}},
			Actor: &authorityv1.WorkloadCredential{Credential: w.h.credential(listedModule, listedModule)}, OperationBindingId: unlistedBinding, Audience: unlistedStore})
		require.Equal(t, codes.PermissionDenied, status.Code(err), "%v", err)
	})
	t.Run("listed again by the next start, the module is issued on the same delegation, and what it held is served", func(t *testing.T) {
		w.restartListing(unlistedModule, listedModule)
		token, err := w.onDelegation(unlistedModule, toUnlisted)
		require.NoError(t, err)
		require.NoError(t, w.probe.check(token, unlistedStore))
		require.NoError(t, w.probe.check(before, unlistedStore))
	})
}

// refusedOnAHeldDelegation holds the answer to a module this host does not
// serve asking for a capability on a delegation that stands: nothing is
// issued, PermissionDenied.
//
// A DEFECT OF THE PINNED CORE, RECORDED AND NOT HIDDEN. Until authority PR 139
// at e3ac1a16 the refusal was the core's own for an unserved module: it named
// the module and that it is not served, and this helper's callers held
// exactly that (notServedRefusal, and the module's name). Since that commit
// the core answers "delegation <id> is revoked or expired", of a delegation
// nobody revoked and that has not expired, which its grantor reads as
// standing on the next line of each caller: issueForDelegation reads the
// delegation again as the module once the capability is signed
// (authority/delegation.go, s.Delegation(ctx, id, nil, &actor)), that read
// now refuses an unserved module, and every error of it but a suspension is
// rewritten to "revoked or expired" before the gate that names the module
// (Service.issued) is reached. The decision the host is told carries the
// same words. The code is right and the reason is false; this host does not
// rewrite the core's reasons. The second assertion pins the false reason so
// that this fails when the core is corrected: hold notServedRefusal and the
// module's name here again then.
func refusedOnAHeldDelegation(t *testing.T, err error, delegation string) {
	t.Helper()
	require.Equal(t, codes.PermissionDenied, status.Code(err), "an issue on the delegation by the unlisted module's workload: %v", err)
	require.Equal(t, "delegation "+delegation+" is revoked or expired", status.Convert(err).Message(),
		"the core's reason changed: if it now names the module and that it is not served, hold that here (notServedRefusal) and delete this record")
}

// reclaimed is token with its claims rewritten and signed again: by key, or,
// with no key, left under the signature the host made for the claims it had.
func reclaimed(t *testing.T, token string, rewrite func(*basev1.WorkContextV1), key ed25519.PrivateKey) string {
	t.Helper()
	payload, signature, found := strings.Cut(token, ".")
	require.True(t, found)
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	require.NoError(t, err)
	claims := &basev1.WorkContextV1{}
	require.NoError(t, proto.Unmarshal(raw, claims))
	if rewrite != nil {
		rewrite(claims)
		raw, err = proto.MarshalOptions{Deterministic: true}.Marshal(claims)
		require.NoError(t, err)
	}
	if key != nil {
		signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, raw))
	}
	return base64.RawURLEncoding.EncodeToString(raw) + "." + signature
}

// A capability nobody at this host signed is refused as unverified, whatever
// module its claims say it came through, and is told nothing of which
// modules this host serves: the rule for an unserved module is applied to a
// capability the core verified, never to claims read off a token before it
// was. Three forgeries of a hop the unlisted module made, each presented at
// the store, where the genuine one is addressed:
//
//   - its claims as they are, under a signature of a key that is not this
//     host's: the claims name the unlisted module, and are nobody's;
//   - its claims rewritten to say it came through the module the host lists,
//     under the signature the host made for the claims it had;
//   - those rewritten claims under a signature of the other key.
//
// Each is refused Unauthenticated at Check, the advisory Check and
// ListResources, and the store is issued no hop on it, with the module
// listed and with it unlisted alike, in words that name neither the module
// nor that it is not served. The genuine one is served while the module is
// listed and refused as not served once it is not: only the rewrite the host
// did not sign would have laundered it, and it does not verify.
func TestAccountsTellsAForgedCapabilityNothingOfAModuleItNoLongerServes(t *testing.T) {
	w := composeUnlistedModuleWorld(t)
	genuine := w.obtainedThrough(unlistedModule)["a hop it made on a person's capability"]
	through := w.obtainedThrough(listedModule)["a hop it made on a person's capability"]
	listedClaims, err := workcontext.Decode(through.token)
	require.NoError(t, err)
	_, foreign, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	// The rewrite: every module the claims name becomes the listed one, as
	// the same hop through the listed module names it, and nothing else of
	// the claims changes.
	launder := func(claims *basev1.WorkContextV1) {
		as := listedClaims.Context().GetActorChain()
		require.Len(t, claims.GetActorChain(), len(as))
		for i, actor := range claims.GetActorChain() {
			if actor.GetPrincipalKind() != "human" {
				actor.PrincipalId = as[i].GetPrincipalId()
			}
		}
	}
	forged := map[string]string{
		"the unlisted module's claims under another key's signature":           reclaimed(t, genuine.token, nil, foreign),
		"claims rewritten to the listed module, under the host's signature":    reclaimed(t, genuine.token, launder, nil),
		"claims rewritten to the listed module, under another key's signature": reclaimed(t, genuine.token, launder, foreign),
	}
	// What each forgery says of itself, read as a host that trusted claims
	// before verifying them would read it.
	names := func(token string) []string {
		decoded, err := workcontext.Decode(token)
		require.NoError(t, err, "the forgery is shaped as a capability: it is refused for its signature, not its form")
		return authority.SourceModules(decoded.Context())
	}
	require.Contains(t, names(forged["the unlisted module's claims under another key's signature"]), unlistedModule)
	for _, rewritten := range []string{"claims rewritten to the listed module, under the host's signature", "claims rewritten to the listed module, under another key's signature"} {
		require.NotContains(t, names(forged[rewritten]), unlistedModule, "%s still names the unlisted module, so it launders nothing", rewritten)
		require.Contains(t, names(forged[rewritten]), listedModule)
	}
	unverified := func(t *testing.T, when string) {
		t.Helper()
		for name, token := range forged {
			answers := w.asks(obtained{token, unlistedStore, unlistedRowKind})
			answers["the store's hop on it"] = w.deeper(token)
			for ask, err := range answers {
				require.Equal(t, codes.Unauthenticated, status.Code(err), "%s: %s of %s: %v", when, ask, name, err)
				message := status.Convert(err).Message()
				require.NotContains(t, message, "is not served", "%s: %s of %s is told a module is not served", when, ask, name)
				require.NotContains(t, message, unlistedModule, "%s: %s of %s is told the module's name", when, ask, name)
			}
		}
	}
	served := func(t *testing.T, when string) {
		t.Helper()
		for ask, err := range w.asks(genuine) {
			require.NoError(t, err, "%s: %s of the genuine hop", when, ask)
		}
		require.NoError(t, w.deeper(genuine.token), "%s: the store hops on the genuine hop", when)
	}
	served(t, "while the host lists the module")
	unverified(t, "while the host lists the module")

	w.restartListing(listedModule)
	t.Run("unlisted, the genuine capability is refused as not served and each forgery as unverified, told nothing", func(t *testing.T) {
		for ask, err := range w.asks(genuine) {
			require.True(t, notServedRefusal(err), "%s of the genuine hop: %v", ask, err)
		}
		require.True(t, notServedRefusal(w.deeper(genuine.token)))
		unverified(t, "with the module unlisted")
	})
	t.Run("listed again, the genuine capability is served and each forgery is still unverified", func(t *testing.T) {
		w.restartListing(unlistedModule, listedModule)
		served(t, "listed again")
		unverified(t, "listed again")
	})
}

// credentialAlone is what a module's workload asks of this host with its
// credential and no capability: the calls in which nothing but the workload
// names the module. Each answers the refusal, nil when it was served.
func (w unlistedModuleWorld) credentialAlone(module, delegation string) map[string]error {
	return w.credentialAloneWith(w.h.credential(module, module), module, delegation)
}

// credentialAloneWith is those calls made with credential, as module's
// workload would make them. The person a notification names is the
// organization's administrator.
func (w unlistedModuleWorld) credentialAloneWith(credential, module, delegation string) map[string]error {
	w.t.Helper()
	actor := &authorityv1.WorkloadCredential{Credential: credential}
	_, read := w.probe.authority().GetDelegation(w.ctx, &authorityv1.GetDelegationRequest{DelegationId: delegation, Actor: actor})
	_, detach := w.probe.authority().DetachResource(w.ctx, &authorityv1.DetachResourceRequest{Actor: actor, OrganizationId: fixtureOrganization,
		ResourceKind: module + ".item", ResourceId: "never-attached"})
	_, declare := auditv1.NewAuditServiceClient(w.probe.wire()).DeclareEventTypes(w.ctx, &auditv1.DeclareEventTypesRequest{ActorCredential: credential,
		Types: []*auditv1.EventType{{Name: "probe.asked"}}})
	_, emit := auditv1.NewAuditServiceClient(w.probe.wire()).Emit(w.ctx, &auditv1.EmitRequest{ActorCredential: credential, OrganizationId: fixtureOrganization,
		Type: "probe.asked", Subject: "probe", IdempotencyKey: business.NewIDString()})
	notifications := notificationv1.NewNotificationServiceClient(w.probe.wire())
	_, notify := notifications.NotifyOrgAdmins(w.ctx, &notificationv1.NotifyOrgAdminsRequest{ActorCredential: credential,
		OrganizationId: fixtureOrganization, Notification: &notificationv1.Notification{Title: "probe", Body: "probe", IdempotencyKey: business.NewIDString()}})
	_, tell := notifications.NotifyUser(w.ctx, &notificationv1.NotifyUserRequest{ActorCredential: credential,
		OrganizationId: fixtureOrganization, PersonId: conformanceAlex, Notification: &notificationv1.Notification{Title: "probe", Body: "probe", IdempotencyKey: business.NewIDString()}})
	return map[string]error{"GetDelegation, of a delegation made to it": read, "DetachResource, of a kind it serves": detach,
		"audit DeclareEventTypes": declare, "audit Emit": emit, "notification NotifyOrgAdmins": notify, "notification NotifyUser": tell}
}

// A module this host does not serve is answered nothing on its workload
// credential alone: the calls in which no capability names the module, only
// the workload that asks. Reading a delegation made to it and releasing a
// resource of a kind it serves are the authority core's entry points, and the
// core refuses them there. Declaring and filing its audit events and asking
// for a notification are this host's own services, which admit a module on
// its credential with nothing for the core to verify: once the credential is
// attested they ask the core its one question (authority.Service.ServedModule,
// in callingModule) and answer its refusal as it stands. This host keeps no
// list of its own and decides nothing of it.
//
// So, with the module no longer listed, each of the six calls is refused
// PermissionDenied, in the core's words, naming the module and that it is not
// served; the same calls by a module the host lists are served; the
// delegation stands and its grantor reads it; and listed again by the next
// start, the module is answered again on the same credential. A credential
// that proves no module is refused as it is with the module listed, and told
// neither its name nor that it is not served.
//
// (Before the core applied the rule here, this test recorded the reverse: all
// five calls it then made were served to the unlisted module. Without the
// question in callingModule, the three audit and notification calls and the
// notification to one person are still served, and this test fails on them:
// seen.)
func TestAModuleThisHostNoLongerServesIsAnsweredNothingOnItsCredentialAlone(t *testing.T) {
	w := composeUnlistedModuleWorld(t)
	toUnlisted, _ := w.delegated(unlistedModule)
	toListed, _ := w.delegated(listedModule)
	served := func(t *testing.T, when, module, delegation string) {
		t.Helper()
		for ask, err := range w.credentialAlone(module, delegation) {
			require.NoError(t, err, "%s: %s by %s's workload", when, ask, module)
		}
	}
	// A credential no workload of this cluster holds: it proves no module.
	unproven := func(t *testing.T, when string) {
		t.Helper()
		for ask, err := range w.credentialAloneWith("no-workload-holds-this-credential", unlistedModule, toUnlisted) {
			require.Error(t, err, "%s: %s on a credential that proves no module", when, ask)
			message := status.Convert(err).Message()
			require.NotContains(t, message, "is not served", "%s: %s on a credential that proves no module is told a module is not served", when, ask)
			require.NotContains(t, message, unlistedModule, "%s: %s on a credential that proves no module is told the module's name", when, ask)
		}
	}
	standing := func(t *testing.T, delegation string) bool {
		t.Helper()
		d, err := w.probe.authority().GetDelegation(w.probe.signIn(restartSeededToken), &authorityv1.GetDelegationRequest{DelegationId: delegation})
		require.NoError(t, err, "the grantor reads their delegation")
		return d.GetActive()
	}
	served(t, "while the host lists the module", unlistedModule, toUnlisted)
	served(t, "while the host lists the module", listedModule, toListed)
	unproven(t, "while the host lists the module")

	w.restartListing(listedModule)
	require.Equal(t, []string{unlistedModule}, w.h.process().svc.RefusedModules())
	t.Run("unlisted, its workload is refused each call, naming the module and that it is not served", func(t *testing.T) {
		for ask, err := range w.credentialAlone(unlistedModule, toUnlisted) {
			require.True(t, notServedRefusal(err), "%s by the unlisted module's workload: %v", ask, err)
			require.Contains(t, status.Convert(err).Message(), unlistedModule, "%s", ask)
		}
	})
	t.Run("the delegation made to it stands, and its grantor reads it", func(t *testing.T) {
		require.True(t, standing(t, toUnlisted), "the delegation was ended by the host no longer listing its module: it is held, and nobody revoked it")
	})
	t.Run("a module the host lists is answered as before", func(t *testing.T) {
		served(t, "with the other module unlisted", listedModule, toListed)
	})
	t.Run("a credential that proves no module is told nothing of the module", func(t *testing.T) {
		unproven(t, "with the module unlisted")
	})
	t.Run("listed again by the next start, the module is answered on the same credential", func(t *testing.T) {
		w.restartListing(unlistedModule, listedModule)
		require.Empty(t, w.h.process().svc.RefusedModules())
		served(t, "listed again", unlistedModule, toUnlisted)
	})
}

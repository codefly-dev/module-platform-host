package business

// The installed content-read class at the access interface. A context of the
// class is a person's own session exchanged by an installed module through a
// binding the envelope marks content_read (AUTHZ.md, "Explicit installed
// content-read delegation"). It is minted and sealed by this host's Work
// Context service, against that service's records, so the authority core
// cannot verify one: the core holds neither the binding ("installed-read/..."
// here) nor the hop's principal (the module's registry id), and it reads the
// revision and the seal from records of its own.
//
// The access core asks who a capability is through access.Authority, and the
// contract makes the class the host's to resolve (access.Config
// .InstalledContentRead). So a context naming the class is verified here by
// the service that minted it, exactly as CheckWorkContextRecordAccess verifies
// one (read back at full strength, then its binding resolved live), and the
// access core decides it: the owner alone must hold the resource, and the
// installed module is no subject of the decision. Every other context is the
// authority core's, untouched.

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	"github.com/codefly-dev/authority/libraries/authority-core/go/scope"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
	corework "github.com/codefly-dev/core/workcontext"
)

// InstalledContentReadVerifier is this host's Work Context service as the
// access interface needs it: the one verifier of the installed content-read
// class.
type InstalledContentReadVerifier interface {
	// VerifyInstalledContentRead reads token back at full strength without
	// spending it and holds it to the class: a person's own session, one hop,
	// the hop's installed content-read binding resolved live now. It answers
	// the verified claims and the scopes the capability holds after its hop.
	VerifyInstalledContentRead(ctx context.Context, token string) (*basev1.WorkContextV1, []*basev1.WorkScopeV1, error)
	// InstalledContentReadLive refuses verified claims of the class whose
	// binding no longer resolves to the one they were issued through.
	InstalledContentReadLive(ctx context.Context, claims *basev1.WorkContextV1) error
}

// SetInstalledContentReadVerifier names the verifier of the installed
// content-read class. Without one a context of the class is the authority
// core's to verify, which refuses it.
func (s *Service) SetInstalledContentReadVerifier(v InstalledContentReadVerifier) {
	s.authorityCoreState().installedReads.Store(&v)
}

func (s *Service) installedContentReadVerifier() InstalledContentReadVerifier {
	if v := s.authorityCoreState().installedReads.Load(); v != nil {
		return *v
	}
	return nil
}

// accessAuthority is what the access core reads of the authority: the
// authority core, and for a context of the installed content-read class this
// host's own verifier.
type accessAuthority struct {
	*authority.Service
	store authority.Store
	s     *Service
}

// namesInstalledContentRead reads, unverified, whether token names a binding
// of the class. It routes the token to the verifier that can read it and
// admits nothing: either verifier then verifies it whole.
func namesInstalledContentRead(token string) bool {
	decoded, err := corework.Decode(token)
	return err == nil && NamesInstalledContentRead(decoded.Context().GetOperationBinding().GetBindingId())
}

// AccessCaller is the authority core's for every context but one of the
// installed content-read class, which this host's Work Context service
// verifies. The module asking is held to the core's rule either way: the one
// module serving every kind named, read from the core's records. The owner
// counts themselves and their teams, as the core counts a person, and holds
// by scope only what the serving module attests they own, when it checks
// owners; the capability's unscoped read is a ceiling, never a selection
// (AUTHZ.md, "No role reads without a grant"). The installed module is named
// as the chain's actor and contributes nothing, so a decision that were not
// owner-alone would deny.
func (a accessAuthority) AccessCaller(ctx context.Context, token string, actor authority.Workload, kinds []string) (authority.AccessCaller, error) {
	verifier := a.s.installedContentReadVerifier()
	if verifier == nil || !namesInstalledContentRead(token) {
		return a.Service.AccessCaller(ctx, token, actor, kinds)
	}
	if len(kinds) == 0 {
		return authority.AccessCaller{}, domain.Malformed("an access question names a resource kind")
	}
	var server domain.Module
	if err := a.store.Read(ctx, func(tx authority.Tx) (err error) {
		server, err = accessServingModule(tx, actor, kinds)
		return err
	}); err != nil {
		return authority.AccessCaller{}, err
	}
	claims, effective, err := verifier.VerifyInstalledContentRead(ctx, token)
	if err != nil {
		return authority.AccessCaller{}, err
	}
	if claims.GetAudience() != server.Name {
		return authority.AccessCaller{}, domain.Refuse("the capability is addressed to %s, not to %s", claims.GetAudience(), server.Name)
	}
	org, owner := claims.GetTenantId(), claims.GetOwnerPrincipalId()
	if actor.Organization != "" && actor.Organization != org {
		return authority.AccessCaller{}, domain.Refuse("workload %s is bound to organization %s, not %s", actor.Module, actor.Organization, org)
	}
	if claims.GetOwnerPrincipalKind() != PrincipalKindHuman || len(claims.GetActorChain()) != 1 {
		return authority.AccessCaller{}, domain.Refuse("an installed content read is a person's own session and one installed module's hop")
	}
	// The serving module and the kill switches are read again in one
	// snapshot after the verification: a redelivery or a suspension between
	// the two is refused, not decided across.
	if err := a.store.Read(ctx, func(tx authority.Tx) error {
		current, err := accessServingModule(tx, actor, kinds)
		if err != nil {
			return err
		}
		if current.Principal != server.Principal || current.Generation != server.Generation {
			return domain.Refuse("serving module changed during the access question")
		}
		return installedReadSuspended(tx, org, owner, claims.GetSeal().GetInstallationId())
	}); err != nil {
		return authority.AccessCaller{}, err
	}
	member, err := a.AccessSubjectExists(ctx, org, domain.AccessSubject{Kind: domain.AccessPerson, ID: owner})
	if err != nil {
		return authority.AccessCaller{}, err
	}
	if !member {
		return authority.AccessCaller{}, domain.Refuse("the owner %s is no longer a member", owner)
	}
	party := authority.AccessParty{Principal: owner}
	if party.Subjects, err = a.AccessSubjectsOf(ctx, org, owner); err != nil {
		return authority.AccessCaller{}, err
	}
	if server.OwnerAware {
		if party.Scopes, err = scope.Owned(effective, owner); err != nil {
			return authority.AccessCaller{}, err
		}
	}
	hop := claims.GetActorChain()[0]
	return authority.AccessCaller{Server: server, Organization: org, Claims: claims, Effective: effective,
		Owner: party, Actors: []authority.AccessParty{{Principal: hop.GetPrincipalId()}}, ExpiresAt: time.Unix(claims.GetExpiresAtUnix(), 0)}, nil
}

// accessServingModule is the module caller proves, which must be the one
// module serving every kind of kinds: the rule the authority core holds an
// access question's caller to (its accessServer), over the same records.
func accessServingModule(tx authority.Tx, caller authority.Workload, kinds []string) (domain.Module, error) {
	m, err := tx.ModuleNamed(caller.Module)
	if errors.Is(err, domain.ErrNotFound) {
		return m, domain.Missing("%v", err)
	}
	if err != nil {
		return m, err
	}
	all, err := tx.Modules()
	if err != nil {
		return m, err
	}
	for _, kind := range kinds {
		var servers []string
		for _, other := range all {
			if slices.ContainsFunc(other.ResourceKinds, func(sc *basev1.WorkScopeV1) bool { return sc.GetResourceKind() == kind }) {
				servers = append(servers, other.Name)
			}
		}
		slices.Sort(servers)
		if !slices.Contains(servers, m.Name) {
			return m, domain.Refuse("%s does not serve %s, so it asks nothing about its resources", m.Name, kind)
		}
		if len(servers) != 1 {
			return m, domain.Refuse("%s is served by %s; an access question needs the kind's one serving module", kind, strings.Join(servers, ", "))
		}
	}
	return m, nil
}

// installedReadSuspended refuses an installed content read while a kill
// switch stands on its organization, its person or the installation of the
// module that exchanged it. The authority core refuses every capability it
// verifies on these; a context of the class is verified here, so it is read
// here. A suspension this host cannot read is never "not suspended".
func installedReadSuspended(tx authority.Tx, org, person, installation string) error {
	st, ok := tx.(authority.SuspensionTx)
	if !ok {
		return nil // a store that keeps no kill switches has suspended nothing
	}
	standing, err := st.StandingSuspensions(org)
	if err != nil {
		return err
	}
	for _, held := range standing {
		switch held.Kind {
		case domain.SubjectOrganization:
			return domain.Suspended(held)
		case domain.SubjectPerson:
			if held.Subject == person {
				return domain.Suspended(held)
			}
		case domain.SubjectInstallation:
			if held.Subject == installation {
				return domain.Suspended(held)
			}
		case domain.SubjectAgent:
			// No agent acts in an installed content read: its owner is a
			// person and its one hop a module's service principal.
		default:
			return domain.Suspended(held)
		}
	}
	return nil
}

// installedContentRead is access.Config.InstalledContentRead: true only for a
// verified context whose installed content-read binding resolves live now, an
// error when the context names the class and its binding does not, and false
// for every other context, which is ordinary delegation.
func (s *Service) installedContentRead(ctx context.Context, wc *basev1.WorkContextV1) (bool, error) {
	if !NamesInstalledContentRead(wc.GetOperationBinding().GetBindingId()) {
		return false, nil
	}
	verifier := s.installedContentReadVerifier()
	if verifier == nil {
		return false, fmt.Errorf("%w: no verifier of the installed content-read class is wired", ErrAccessUnconfigured)
	}
	if err := verifier.InstalledContentReadLive(ctx, wc); err != nil {
		return false, err
	}
	return true, nil
}

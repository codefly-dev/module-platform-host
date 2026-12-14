package business

// The kill switches of the authority core, as this host serves them. An
// organisation's administrator suspends and resumes through the authority
// interface (adapters.HostAuthorityServer.Suspend). What only the host's
// operator may do (suspend an organisation, or hold a subject in every
// organisation, and lift what the operator placed) is here, with the refusal
// this host makes where it signs a person in, which the core cannot reach.

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	"github.com/google/uuid"

	"accounts/pkg/auth"
)

// SuspendAsOperator places a suspension as the host's operator, named by
// operator in the journal: the one path that suspends an organisation or
// holds across every organisation. It is decided, kept and journalled by the
// core (authority.Service.SuspendAsHost); no caller of the authority
// interface reaches it.
func (s *Service) SuspendAsOperator(ctx context.Context, operator string, r authority.SuspendRequest) (domain.Suspension, error) {
	core, err := s.operatorCore(operator)
	if err != nil {
		return domain.Suspension{}, err
	}
	return core.SuspendAsHost(ctx, operator, r)
}

// ResumeAsOperator lifts the standing suspension r names as the host's
// operator, including one an administrator placed.
func (s *Service) ResumeAsOperator(ctx context.Context, operator string, r authority.SuspendRequest) (domain.Suspension, error) {
	core, err := s.operatorCore(operator)
	if err != nil {
		return domain.Suspension{}, err
	}
	return core.ResumeAsHost(ctx, operator, r)
}

// SuspensionsAsOperator is the kill-switch history the operator reads: an
// organisation's, or every one this host keeps when organization is empty.
func (s *Service) SuspensionsAsOperator(ctx context.Context, organization string) ([]domain.Suspension, error) {
	core, err := s.AuthorityCore()
	if err != nil {
		return nil, err
	}
	return core.SuspensionsAsHost(ctx, organization)
}

func (s *Service) operatorCore(operator string) (*authority.Service, error) {
	if strings.TrimSpace(operator) == "" {
		return nil, errors.New("a suspension placed or lifted by the host names the operator who acted")
	}
	return s.AuthorityCore()
}

// refuseSuspendedSignIn refuses to open, or to move to organization, a
// session for a person who is suspended there or whose organisation is: a
// suspended person is given no session to be refused on. It is read from the
// core (authority.Service.SignInRefused) where this host opens a session or
// moves one: sign-in, before any second-factor challenge is begun, and a
// switch of organisation.
// Sessions already open are not ended by a suspension: every operation on
// them is refused by the core. A host that has built no core keeps no
// suspensions and refuses nobody here.
func (s *Service) refuseSuspendedSignIn(ctx context.Context, organization, person uuid.UUID) error {
	core, err := s.AuthorityCore()
	if err != nil {
		return nil
	}
	org := ""
	if organization != uuid.Nil {
		org = organization.String()
	}
	if err := core.SignInRefused(ctx, org, person.String()); err != nil {
		if errors.Is(err, domain.ErrSuspended) {
			return fmt.Errorf("%w: %w", auth.ErrOrganizationAccessDenied, err)
		}
		return fmt.Errorf("read the suspensions before signing in: %w", err)
	}
	return nil
}

// SuspendAsPlatformAdministrator is the operator's entry point to the kill
// switches (PlatformAdminService.SuspendAuthoritySubject): a platform
// super_admin, never an impersonated session, places a suspension as the
// host's operator, named in the suspension and in its journal row by their
// own id. What may be suspended, and where, is the core's decision.
func (s *Service) SuspendAsPlatformAdministrator(ctx context.Context, actorID string, r authority.SuspendRequest) (domain.Suspension, error) {
	if err := s.requirePlatformRole(ctx, actorID, "super_admin"); err != nil {
		return domain.Suspension{}, NewStoreError(err, ErrTypePermission)
	}
	return s.SuspendAsOperator(ctx, actorID, r)
}

// ResumeAsPlatformAdministrator lifts the standing suspension r names, as the
// host's operator (PlatformAdminService.ResumeAuthoritySubject): any one, an
// organisation administrator's included.
func (s *Service) ResumeAsPlatformAdministrator(ctx context.Context, actorID string, r authority.SuspendRequest) (domain.Suspension, error) {
	if err := s.requirePlatformRole(ctx, actorID, "super_admin"); err != nil {
		return domain.Suspension{}, NewStoreError(err, ErrTypePermission)
	}
	return s.ResumeAsOperator(ctx, actorID, r)
}

// SuspensionsForPlatformAdministrator is the kill-switch history a platform
// super_admin reads (PlatformAdminService.ListAuthoritySuspensions): one
// organisation's, or every suspension this host keeps.
func (s *Service) SuspensionsForPlatformAdministrator(ctx context.Context, actorID, organization string) ([]domain.Suspension, error) {
	if err := s.requirePlatformRole(ctx, actorID, "super_admin"); err != nil {
		return nil, NewStoreError(err, ErrTypePermission)
	}
	return s.SuspensionsAsOperator(ctx, organization)
}

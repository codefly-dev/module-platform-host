package adapters

// The kill switches of the authority interface (Suspend, Resume,
// ListSuspensions). Every decision is the shared core's: who administers the
// organisation a subject is in, what a suspension stops and what lifts it.
// This adapter adds the caller (the signed-in person, as every other method
// here takes one) and the wire. The host's operator, who alone suspends an
// organisation or holds across every organisation, is no caller of this
// interface: that path is business.Service.SuspendAsOperator.

import (
	"context"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"

	authorityv1 "accounts/pkg/gen/host/authority/v1"
)

var suspensionSubjectKinds = map[authorityv1.SuspensionSubjectKind]domain.SubjectKind{
	authorityv1.SuspensionSubjectKind_SUSPENSION_SUBJECT_KIND_PERSON:       domain.SubjectPerson,
	authorityv1.SuspensionSubjectKind_SUSPENSION_SUBJECT_KIND_ORGANIZATION: domain.SubjectOrganization,
	authorityv1.SuspensionSubjectKind_SUSPENSION_SUBJECT_KIND_AGENT:        domain.SubjectAgent,
	authorityv1.SuspensionSubjectKind_SUSPENSION_SUBJECT_KIND_INSTALLATION: domain.SubjectInstallation,
}

func suspendRequest(subject *authorityv1.SuspensionSubject, reason string) (authority.SuspendRequest, error) {
	kind, ok := suspensionSubjectKinds[subject.GetKind()]
	if !ok {
		return authority.SuspendRequest{}, domain.Malformed("a suspension names a person, an organization, an agent or an installation")
	}
	return authority.SuspendRequest{Kind: kind, Subject: subject.GetId(), Organization: subject.GetOrganizationId(),
		Generation: subject.GetGeneration(), Reason: reason}, nil
}

func suspensionToWire(su domain.Suspension) *authorityv1.Suspension {
	out := &authorityv1.Suspension{SuspensionId: su.ID, Reason: su.Reason, SuspendedBy: su.SuspendedBy, SuspendedByHost: su.ByHost,
		SuspendedAtUnix: su.SuspendedAt.Unix(), Standing: su.Standing(),
		Subject: &authorityv1.SuspensionSubject{Id: su.Subject, OrganizationId: su.Organization, Generation: su.Generation}}
	for wire, kind := range suspensionSubjectKinds {
		if kind == su.Kind {
			out.Subject.Kind = wire
		}
	}
	if !su.Standing() {
		out.ResumedBy, out.ResumedByHost, out.ResumedAtUnix, out.ResumeReason = su.ResumedBy, su.ResumedByHost, su.ResumedAt.Unix(), su.ResumeReason
	}
	return out
}

func (s *HostAuthorityServer) killSwitch(ctx context.Context, what string, subject *authorityv1.SuspensionSubject, reason string,
	do func(*authority.Service, context.Context, authority.Person, authority.SuspendRequest) (domain.Suspension, error)) (*authorityv1.Suspension, error) {
	core, err := authorityCore()
	if err != nil {
		return nil, err
	}
	person, err := signedInPerson(ctx, what)
	if err != nil {
		return nil, err
	}
	r, err := suspendRequest(subject, reason)
	if err != nil {
		return nil, coreStatus(err)
	}
	su, err := do(core, ctx, person, r)
	if err != nil {
		return nil, coreStatus(err)
	}
	return suspensionToWire(su), nil
}

// Suspend stops a subject of the signed-in administrator's organisation.
func (s *HostAuthorityServer) Suspend(ctx context.Context, req *authorityv1.SuspendRequest) (*authorityv1.SuspendResponse, error) {
	out, err := s.killSwitch(ctx, "suspend", req.GetSubject(), req.GetReason(), (*authority.Service).Suspend)
	if err != nil {
		return nil, err
	}
	return &authorityv1.SuspendResponse{Suspension: out}, nil
}

// Resume lifts the standing suspension of the subject named.
func (s *HostAuthorityServer) Resume(ctx context.Context, req *authorityv1.ResumeRequest) (*authorityv1.ResumeResponse, error) {
	out, err := s.killSwitch(ctx, "resume", req.GetSubject(), req.GetReason(), (*authority.Service).Resume)
	if err != nil {
		return nil, err
	}
	return &authorityv1.ResumeResponse{Suspension: out}, nil
}

// ListSuspensions is an organisation's kill-switch history for one of its
// administrators: lifted and standing, oldest first.
func (s *HostAuthorityServer) ListSuspensions(ctx context.Context, req *authorityv1.ListSuspensionsRequest) (*authorityv1.ListSuspensionsResponse, error) {
	core, err := authorityCore()
	if err != nil {
		return nil, err
	}
	person, err := signedInPerson(ctx, "list suspensions")
	if err != nil {
		return nil, err
	}
	all, err := core.Suspensions(ctx, person, req.GetOrganizationId())
	if err != nil {
		return nil, coreStatus(err)
	}
	out := &authorityv1.ListSuspensionsResponse{Suspensions: make([]*authorityv1.Suspension, 0, len(all))}
	for _, su := range all {
		out.Suspensions = append(out.Suspensions, suspensionToWire(su))
	}
	return out, nil
}

package adapters

// The authority's kill switches on the operator's surface
// (PlatformAdminService): what only the host's operator may do, which no
// caller of the authority interface reaches. A platform super_admin with a
// recent second factor, never an impersonated session, suspends an
// organisation or holds a subject in every organisation, lifts any
// suspension, and reads the history. Every decision is the authority core's
// (business.Service.SuspendAsOperator); the suspension and its journal row
// (saas.authority.suspension_placed, suspension_lifted) commit together and
// name the administrator who acted.

import (
	"context"
	"errors"

	"connectrpc.com/connect"
	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	"accounts/pkg/business"
	gen "accounts/pkg/gen/saas/accounts/v1"
)

var authoritySuspensionSubjectKinds = map[gen.AuthoritySuspensionSubjectKind]domain.SubjectKind{
	gen.AuthoritySuspensionSubjectKind_AUTHORITY_SUSPENSION_SUBJECT_KIND_PERSON:       domain.SubjectPerson,
	gen.AuthoritySuspensionSubjectKind_AUTHORITY_SUSPENSION_SUBJECT_KIND_ORGANIZATION: domain.SubjectOrganization,
	gen.AuthoritySuspensionSubjectKind_AUTHORITY_SUSPENSION_SUBJECT_KIND_AGENT:        domain.SubjectAgent,
	gen.AuthoritySuspensionSubjectKind_AUTHORITY_SUSPENSION_SUBJECT_KIND_INSTALLATION: domain.SubjectInstallation,
}

func authoritySuspendRequest(subject *gen.AuthoritySuspensionSubject, reason string) (authority.SuspendRequest, error) {
	kind, ok := authoritySuspensionSubjectKinds[subject.GetKind()]
	if !ok {
		return authority.SuspendRequest{}, status.Error(codes.InvalidArgument, "a suspension names a person, an organization, an agent or an installation")
	}
	return authority.SuspendRequest{Kind: kind, Subject: subject.GetId(), Organization: subject.GetOrganizationId(),
		Generation: subject.GetGeneration(), Reason: reason}, nil
}

func authoritySuspensionProto(su domain.Suspension) *gen.AuthoritySuspension {
	out := &gen.AuthoritySuspension{SuspensionId: su.ID, Reason: su.Reason, SuspendedBy: su.SuspendedBy, SuspendedByHost: su.ByHost,
		SuspendedAt: timestamppb.New(su.SuspendedAt), Standing: su.Standing(),
		Subject: &gen.AuthoritySuspensionSubject{Id: su.Subject, OrganizationId: su.Organization, Generation: su.Generation}}
	for wire, kind := range authoritySuspensionSubjectKinds {
		if kind == su.Kind {
			out.Subject.Kind = wire
		}
	}
	if !su.Standing() {
		out.ResumedBy, out.ResumedByHost, out.ResumedAt, out.ResumeReason = su.ResumedBy, su.ResumedByHost, timestamppb.New(su.ResumedAt), su.ResumeReason
	}
	return out
}

// authoritySuspensionError maps a refusal of the operator's path: a caller
// who is no platform super_admin, and otherwise the core's own refusal.
func authoritySuspensionError(err error) error {
	var storeErr *business.StoreError
	if errors.As(err, &storeErr) && storeErr.StoreErrorType == business.ErrTypePermission {
		return status.Error(codes.PermissionDenied, "requires platform super_admin role")
	}
	return coreStatus(err)
}

// SuspendAuthoritySubject places an authority suspension as the host's operator.
func (s *PlatformAdminServer) SuspendAuthoritySubject(ctx context.Context, req *gen.SuspendAuthoritySubjectRequest) (*gen.AuthoritySuspension, error) {
	if err := Validate(req); err != nil {
		return nil, err
	}
	actorID, err := requireAuth(ctx)
	if err != nil {
		return nil, err
	}
	if err := requirePlatformRole(ctx, actorID, "super_admin"); err != nil {
		return nil, err
	}
	if err := requireRecentMFA(ctx); err != nil {
		return nil, err
	}
	r, err := authoritySuspendRequest(req.GetSubject(), req.GetReason())
	if err != nil {
		return nil, err
	}
	su, err := service.SuspendAsPlatformAdministrator(ctx, actorID, r)
	if err != nil {
		return nil, authoritySuspensionError(err)
	}
	return authoritySuspensionProto(su), nil
}

// ResumeAuthoritySubject lifts the standing suspension of the subject named.
func (s *PlatformAdminServer) ResumeAuthoritySubject(ctx context.Context, req *gen.ResumeAuthoritySubjectRequest) (*gen.AuthoritySuspension, error) {
	if err := Validate(req); err != nil {
		return nil, err
	}
	actorID, err := requireAuth(ctx)
	if err != nil {
		return nil, err
	}
	if err := requirePlatformRole(ctx, actorID, "super_admin"); err != nil {
		return nil, err
	}
	if err := requireRecentMFA(ctx); err != nil {
		return nil, err
	}
	r, err := authoritySuspendRequest(req.GetSubject(), req.GetReason())
	if err != nil {
		return nil, err
	}
	su, err := service.ResumeAsPlatformAdministrator(ctx, actorID, r)
	if err != nil {
		return nil, authoritySuspensionError(err)
	}
	return authoritySuspensionProto(su), nil
}

// ListAuthoritySuspensions is the kill-switch history the operator reads.
func (s *PlatformAdminServer) ListAuthoritySuspensions(ctx context.Context, req *gen.ListAuthoritySuspensionsRequest) (*gen.ListAuthoritySuspensionsResponse, error) {
	if err := Validate(req); err != nil {
		return nil, err
	}
	actorID, err := requireAuth(ctx)
	if err != nil {
		return nil, err
	}
	if err := requirePlatformRole(ctx, actorID, "super_admin"); err != nil {
		return nil, err
	}
	all, err := service.SuspensionsForPlatformAdministrator(ctx, actorID, req.GetOrganizationId())
	if err != nil {
		return nil, authoritySuspensionError(err)
	}
	out := &gen.ListAuthoritySuspensionsResponse{Suspensions: make([]*gen.AuthoritySuspension, 0, len(all))}
	for _, su := range all {
		out.Suspensions = append(out.Suspensions, authoritySuspensionProto(su))
	}
	return out, nil
}

func (h *platformAdminConnectHandler) SuspendAuthoritySubject(ctx context.Context, req *connect.Request[gen.SuspendAuthoritySubjectRequest]) (*connect.Response[gen.AuthoritySuspension], error) {
	return unary(ctx, req, h.inner.SuspendAuthoritySubject)
}

func (h *platformAdminConnectHandler) ResumeAuthoritySubject(ctx context.Context, req *connect.Request[gen.ResumeAuthoritySubjectRequest]) (*connect.Response[gen.AuthoritySuspension], error) {
	return unary(ctx, req, h.inner.ResumeAuthoritySubject)
}

func (h *platformAdminConnectHandler) ListAuthoritySuspensions(ctx context.Context, req *connect.Request[gen.ListAuthoritySuspensionsRequest]) (*connect.Response[gen.ListAuthoritySuspensionsResponse], error) {
	return unary(ctx, req, h.inner.ListAuthoritySuspensions)
}

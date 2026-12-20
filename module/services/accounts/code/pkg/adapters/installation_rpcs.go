package adapters

import (
	"context"
	"errors"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"

	"accounts/pkg/business"
	gen "accounts/pkg/gen/saas/accounts/v1"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
)

// InstallationServer handles InstallationService RPCs — the install composition
// and its owner-of-record lifecycle. The headless mint that turns an installation
// into a Work Context is WorkContextService.StartInstallationTask, which owns the
// signer; this server holds no keys and delegates to the business Service.
type InstallationServer struct {
	gen.UnsafeInstallationServiceServer
}

func (s *InstallationServer) ReviewSolutionInstall(ctx context.Context, req *gen.ReviewSolutionInstallRequest) (*gen.ReviewedSolutionInstall, error) {
	if err := Validate(req); err != nil {
		return nil, err
	}
	actor, err := requireAuth(ctx)
	if err != nil {
		return nil, err
	}
	caller, err := installationApprover(ctx, actor, req.OrgId)
	if err != nil {
		return nil, err
	}
	review, err := service.ReviewSolutionInstall(ctx, caller, req.OrgId, req.TargetId)
	if err != nil {
		return nil, mapInstallationError(err)
	}
	return review, nil
}

func (s *InstallationServer) InstallReviewedSolution(ctx context.Context, req *gen.InstallReviewedSolutionRequest) (*gen.Installation, error) {
	if err := Validate(req); err != nil {
		return nil, err
	}
	actor, err := requireAuth(ctx)
	if err != nil {
		return nil, err
	}
	caller, err := installationApprover(ctx, actor, req.OrgId)
	if err != nil {
		return nil, err
	}
	inst, err := service.InstallReviewedSolution(ctx, caller, req.OrgId, req.Review, business.InstallAccess{RoleTeams: req.RoleTeams, InstallerRoles: req.InstallerRoles})
	if err != nil {
		return nil, mapInstallationError(err)
	}
	result, _, err := service.GetInstallation(ctx, req.OrgId, inst.ID)
	if err != nil {
		return nil, mapInstallationError(err)
	}
	result.AccessProblems = business.AccessProblemsToWire(inst.AccessProblems)
	return result, nil
}

// installationApprover is the caller of a review or an approval of an
// installation at org, a member of it: an administrator or owner of org, as
// before; any other member as the signed-in person of their own session
// there, whom the core admits only as the holder of a module page's installer
// role approving the page's update (its approver) and refuses otherwise,
// under that session's view. Nothing else is widened: the core decides, and
// refuses the rest as before.
func installationApprover(ctx context.Context, actor, org string) (authority.Person, error) {
	if err := requireOrgMember(ctx, actor, org); err != nil {
		return authority.Person{}, err
	}
	refused := requireOrgAdmin(ctx, actor, org)
	if refused == nil {
		return authority.Person{ID: actor, Organization: org}, nil
	}
	if status.Code(refused) != codes.PermissionDenied {
		return authority.Person{}, refused
	}
	person, err := signedInPerson(ctx, "approve a page's update")
	if err != nil || person.ID != actor || person.Organization != org {
		return authority.Person{}, refused
	}
	return person, nil
}

// SetUpModulePage sets up who may use a module page, as an administrator of
// the organization: its roles to teams on its composition installation.
func (s *InstallationServer) SetUpModulePage(ctx context.Context, req *gen.SetUpModulePageRequest) (*gen.Installation, error) {
	if err := Validate(req); err != nil {
		return nil, err
	}
	actor, err := requireAuth(ctx)
	if err != nil {
		return nil, err
	}
	if err := requireOrgAdmin(ctx, actor, req.OrgId); err != nil {
		return nil, err
	}
	inst, err := service.SetUpModulePage(ctx, authority.Person{ID: actor, Organization: req.OrgId}, req.OrgId, req.TargetId, business.InstallAccess{RoleTeams: req.RoleTeams, InstallerRoles: req.InstallerRoles})
	if err != nil {
		return nil, mapInstallationError(err)
	}
	result, _, err := service.GetInstallation(ctx, req.OrgId, inst.ID)
	if err != nil {
		return nil, mapInstallationError(err)
	}
	result.AccessProblems = business.AccessProblemsToWire(inst.AccessProblems)
	return result, nil
}

func (s *InstallationServer) RetryInstallation(ctx context.Context, req *gen.RetryInstallationRequest) (*gen.Installation, error) {
	if err := Validate(req); err != nil {
		return nil, err
	}
	actorID, err := requireAuth(ctx)
	if err != nil {
		return nil, err
	}
	if err := requireOrgAdmin(ctx, actorID, req.GetOrgId()); err != nil {
		return nil, err
	}
	installation, err := service.RetryInstallation(ctx, actorID, req.GetOrgId(), req.GetInstallationId())
	if err != nil {
		return nil, mapInstallationError(err)
	}
	return installation, nil
}

func (s *InstallationServer) InstallSolution(ctx context.Context, req *gen.InstallSolutionRequest) (*gen.Installation, error) {
	if err := Validate(req); err != nil {
		return nil, err
	}
	actorID, err := requireAuth(ctx)
	if err != nil {
		return nil, err
	}
	if err := requireOrgAdmin(ctx, actorID, req.GetOrgId()); err != nil {
		return nil, err
	}
	approval, err := installationApproval(req.GetApproval())
	if err != nil {
		return nil, err
	}
	var scope *business.InstallationScope
	if req.Scope != nil {
		parsed, err := business.ParseInstallationScope(req.GetScope())
		if err != nil {
			return nil, status.Error(codes.InvalidArgument, err.Error())
		}
		scope = &parsed
	}
	installation, err := service.InstallSolution(ctx, actorID, &business.InstallSolutionParams{
		Approval:            approval,
		Scope:               scope,
		OrgID:               req.GetOrgId(),
		AgentIdentifier:     req.GetAgentIdentifier(),
		TargetID:            req.GetTargetId(),
		DisplayName:         req.GetDisplayName(),
		RootScopeLabel:      req.GetRootScopeLabel(),
		RoleID:              req.GetRoleId(),
		OwnerPrincipalID:    req.GetOwnerPrincipalId(),
		CoOwnerPrincipalIDs: req.GetCoOwnerPrincipalIds(),
		AllowedAudiences:    req.GetAllowedAudiences(),
		AllowedScopes:       req.GetAllowedScopes(),
	})
	if err != nil {
		return nil, mapInstallationError(err)
	}
	return installation, nil
}

func (s *InstallationServer) UninstallSolution(ctx context.Context, req *gen.UninstallSolutionRequest) (*emptypb.Empty, error) {
	if err := Validate(req); err != nil {
		return nil, err
	}
	actorID, err := requireAuth(ctx)
	if err != nil {
		return nil, err
	}
	if err := requireOrgAdmin(ctx, actorID, req.GetOrgId()); err != nil {
		return nil, err
	}
	if err := service.UninstallSolution(ctx, actorID, req.GetOrgId(), req.GetInstallationId()); err != nil {
		return nil, mapInstallationError(err)
	}
	return &emptypb.Empty{}, nil
}

func (s *InstallationServer) TransferInstallationOwnership(ctx context.Context, req *gen.TransferInstallationOwnershipRequest) (*gen.Installation, error) {
	if err := Validate(req); err != nil {
		return nil, err
	}
	actorID, err := requireAuth(ctx)
	if err != nil {
		return nil, err
	}
	if err := requireOrgAdmin(ctx, actorID, req.GetOrgId()); err != nil {
		return nil, err
	}
	installation, err := service.TransferInstallationOwnership(
		ctx, actorID, req.GetOrgId(), req.GetInstallationId(),
		req.GetNewOwnerPrincipalId(), req.GetCoOwnerPrincipalIds(),
	)
	if err != nil {
		return nil, mapInstallationError(err)
	}
	return installation, nil
}

func (s *InstallationServer) GetInstallation(ctx context.Context, req *gen.GetInstallationRequest) (*gen.GetInstallationResponse, error) {
	if err := Validate(req); err != nil {
		return nil, err
	}
	actorID, err := requireAuth(ctx)
	if err != nil {
		return nil, err
	}
	if err := requireOrgMember(ctx, actorID, req.GetOrgId()); err != nil {
		return nil, err
	}
	installation, health, err := service.GetInstallation(ctx, req.GetOrgId(), req.GetInstallationId())
	if err != nil {
		return nil, mapInstallationError(err)
	}
	return &gen.GetInstallationResponse{Installation: installation, Health: health}, nil
}

// ListInstallations enumerates one organization's installations. Internal-tier,
// like the scope listing it is read beside: the organization is a request field,
// so a bare tenant JWT must never be able to ask this — the caller that may is
// the auth-gateway, naming the tenant it projected from a verified identity.
func (s *InstallationServer) ListInstallations(ctx context.Context, req *gen.ListInstallationsRequest) (*gen.ListInstallationsResponse, error) {
	if err := Validate(req); err != nil {
		return nil, err
	}
	if err := requireInternalCredential(ctx); err != nil {
		return nil, err
	}
	resp, err := service.ListInstallations(ctx, req)
	if err != nil {
		return nil, mapInstallationError(err)
	}
	return resp, nil
}

// ListAvailableSolutions serves the catalogue. Authenticated and org-admin: it
// reports which presences this host has applied, which is operational state an
// organisation's administrator may see and a member may not — and it reports
// whether THIS organisation already installed each one, which is that
// organisation's own fact.
func (s *InstallationServer) ListAvailableSolutions(
	ctx context.Context, req *gen.ListAvailableSolutionsRequest,
) (*gen.ListAvailableSolutionsResponse, error) {
	if err := Validate(req); err != nil {
		return nil, err
	}
	actorID, err := requireAuth(ctx)
	if err != nil {
		return nil, err
	}
	if err := requireOrgAdmin(ctx, actorID, req.GetOrgId()); err != nil {
		return nil, err
	}
	available, next, err := service.ListAvailableSolutions(
		ctx, req.GetOrgId(), req.GetPageToken(), int(req.GetPageSize()))
	if err != nil {
		return nil, mapInstallationError(err)
	}
	out := make([]*gen.AvailableSolution, 0, len(available))
	for _, entry := range available {
		out = append(out, availableSolutionProto(entry))
	}
	return &gen.ListAvailableSolutionsResponse{Solutions: out, NextPageToken: next}, nil
}

func availableSolutionProto(entry *business.AvailableSolutionTarget) *gen.AvailableSolution {
	return &gen.AvailableSolution{
		TargetId:          entry.TargetID,
		BindingId:         entry.BindingID,
		RouteAlias:        entry.RouteAlias,
		ReleasePublisher:  entry.ReleasePublisher,
		ReleaseName:       entry.ReleaseName,
		ReleaseVersion:    entry.ReleaseVersion,
		OpenedGeneration:  entry.OpenedGeneration,
		AppliedGeneration: entry.AppliedGeneration,
		// Installed means ACTIVE, as the field says: a pending attempt reads
		// false, and the wire has no field for it.
		Installed:    entry.Active,
		Kind:         entry.Kind,
		Roles:        entry.Roles,
		Principal:    entry.Sources.Principal,
		Dependencies: entry.Sources.Dependencies,
		SourceLines:  entry.Sources.Lines,
	}
}

// readinessProto carries the verdict and its conditions as the host worded them.
// Nothing is rephrased here: a condition's detail is the owning part of the
// host's own sentence, and a surface that shortened it would be inventing a
// reason.
func readinessProto(readiness business.InstallationReadiness) *gen.InstallationReadiness {
	unmet := make([]*gen.ReadinessCondition, 0, len(readiness.Unmet))
	for _, condition := range readiness.Unmet {
		unmet = append(unmet, &gen.ReadinessCondition{
			Kind:      condition.Kind,
			Subject:   condition.Subject,
			Detail:    condition.Detail,
			ClearedBy: condition.ClearedBy,
			Action:    condition.Action,
			SourceId:  condition.SourceID,
		})
	}
	return &gen.InstallationReadiness{Ready: readiness.Ready, Unmet: unmet}
}

// readinessConditionsProto carries a bare condition list — the one a grant
// returns for what it could not carry — through the same mapping the readiness
// verdict uses, so the two can never word the same condition differently.
func readinessConditionsProto(conditions []business.ReadinessCondition) []*gen.ReadinessCondition {
	return readinessProto(business.InstallationReadiness{Unmet: conditions}).GetUnmet()
}

// ListOrganizationInstallations serves an organization administrator's view of
// its own organization's installations. Authenticated and org-admin, exactly as
// ListAvailableSolutions is: the organization is a request field, and it is
// bound to the caller's own admin membership before anything is read, so no
// organization's administrator can list another's. a platform role admits
// nobody here: only a member holding the organization's admin role, pinned by
// TestInstallationExposureRefusesPlatformRolesThatAreNotMembers.
func (s *InstallationServer) ListOrganizationInstallations(
	ctx context.Context, req *gen.ListOrganizationInstallationsRequest,
) (*gen.ListOrganizationInstallationsResponse, error) {
	if err := Validate(req); err != nil {
		return nil, err
	}
	actorID, err := requireAuth(ctx)
	if err != nil {
		return nil, err
	}
	if err := requireOrgAdmin(ctx, actorID, req.GetOrgId()); err != nil {
		return nil, err
	}
	rows, next, err := service.ListOrganizationInstallations(
		ctx, req.GetOrgId(), req.GetPageToken(), int(req.GetPageSize()))
	if err != nil {
		return nil, mapInstallationExposureError(err)
	}
	out := make([]*gen.OrganizationInstallation, 0, len(rows))
	for _, row := range rows {
		item := &gen.OrganizationInstallation{
			Installation:   row.Summary.GetInstallation(),
			Health:         row.Summary.GetHealth(),
			RootScopePath:  row.Exposure.RootScopePath,
			GrantedTeams:   row.Exposure.GrantedTeams,
			InheritedTeams: row.Exposure.InheritedTeams,
		}
		if row.Target != nil {
			item.Target = availableSolutionProto(row.Target)
		}
		item.Readiness = readinessProto(row.Readiness)
		for _, reached := range row.ReachedModules {
			item.ReachedModules = append(item.ReachedModules, &gen.ReachedModule{
				Audience:       reached.Audience,
				InstallationId: reached.InstallationID,
				RouteAlias:     reached.RouteAlias,
			})
		}
		out = append(out, item)
	}
	return &gen.ListOrganizationInstallationsResponse{Installations: out, NextPageToken: next}, nil
}

// GrantInstallationToTeam exposes an installation to a team. The host resolves
// the installation's authority-root node; the caller names an installation and a
// team, never a scope path.
func (s *InstallationServer) GrantInstallationToTeam(
	ctx context.Context, req *gen.GrantInstallationToTeamRequest,
) (*gen.GrantInstallationToTeamResponse, error) {
	if err := Validate(req); err != nil {
		return nil, err
	}
	actorID, err := requireAuth(ctx)
	if err != nil {
		return nil, err
	}
	if err := requireOrgAdmin(ctx, actorID, req.GetOrgId()); err != nil {
		return nil, err
	}
	granted, err := service.GrantInstallationToTeam(ctx, actorID,
		req.GetOrgId(), req.GetInstallationId(), req.GetTeamId(), req.GetRoleId())
	if err != nil {
		return nil, mapInstallationExposureError(err)
	}
	// What the grant CARRIED, and where it carried nothing, travel back with the
	// grant. An administrator who has just exposed a solution learns here that a
	// module it reaches holds nothing — instead of a person learning it later as
	// a bare Forbidden on a page, which is the trail this replaces.
	carried := make([]*gen.CarriedModuleAccess, 0, len(granted.Carried))
	for _, entry := range granted.Carried {
		carried = append(carried, &gen.CarriedModuleAccess{
			Audience:       entry.Audience,
			InstallationId: entry.InstallationID,
			ScopePath:      entry.ScopePath,
			RoleId:         entry.RoleID,
			Scopes:         entry.Scopes,
		})
	}
	return &gen.GrantInstallationToTeamResponse{
		Grant:   granted.Grant,
		Carried: carried,
		Unmet:   readinessConditionsProto(granted.Unmet),
	}, nil
}

// RevokeInstallationFromTeam removes a team's grant at an installation. It is a
// narrowing and applies directly.
func (s *InstallationServer) RevokeInstallationFromTeam(
	ctx context.Context, req *gen.RevokeInstallationFromTeamRequest,
) (*emptypb.Empty, error) {
	if err := Validate(req); err != nil {
		return nil, err
	}
	actorID, err := requireAuth(ctx)
	if err != nil {
		return nil, err
	}
	if err := requireOrgAdmin(ctx, actorID, req.GetOrgId()); err != nil {
		return nil, err
	}
	if err := service.RevokeInstallationFromTeam(ctx, actorID,
		req.GetOrgId(), req.GetInstallationId(), req.GetTeamId(), req.GetRoleId()); err != nil {
		return nil, mapInstallationExposureError(err)
	}
	return &emptypb.Empty{}, nil
}

// mapInstallationExposureError maps the exposure RPCs' failures. Unlike
// mapInstallationError it answers NotFound for an installation the caller's
// organization does not have — another organization's installation id included,
// which RLS makes indistinguishable from one that never existed.
func mapInstallationExposureError(err error) error {
	if err == nil {
		return nil
	}
	var se *business.StoreError
	if errors.As(err, &se) {
		switch se.StoreErrorType {
		case business.ErrTypeNotFound:
			return status.Error(codes.NotFound, err.Error())
		case business.ErrTypeConflict:
			return status.Error(codes.FailedPrecondition, err.Error())
		case business.ErrTypePermission:
			return status.Error(codes.PermissionDenied, err.Error())
		case business.ErrTypeValidation:
			return status.Error(codes.InvalidArgument, err.Error())
		}
	}
	if st, ok := status.FromError(err); ok && st.Code() != codes.Unknown {
		return status.Error(st.Code(), err.Error())
	}
	return status.Error(codes.Internal, err.Error())
}

func mapInstallationError(err error) error {
	if err == nil {
		return nil
	}
	if _, refusal := domain.CodeOf(err); refusal {
		return coreStatus(err)
	}
	var se *business.StoreError
	if errors.As(err, &se) {
		switch se.StoreErrorType {
		case business.ErrTypeNotFound:
			return status.Error(codes.FailedPrecondition, err.Error())
		case business.ErrTypeConflict:
			return status.Error(codes.FailedPrecondition, err.Error())
		case business.ErrTypePermission:
			return status.Error(codes.PermissionDenied, err.Error())
		case business.ErrTypeValidation:
			return status.Error(codes.InvalidArgument, err.Error())
		}
	}
	if st, ok := status.FromError(err); ok {
		return st.Err()
	}
	return status.Error(codes.Internal, err.Error())
}

var _ gen.InstallationServiceServer = (*InstallationServer)(nil)

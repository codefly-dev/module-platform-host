package adapters

import (
	"context"
	"errors"

	"accounts/pkg/business"
	v1 "accounts/pkg/gen/host/authority/v1"

	authority "github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func authenticatedAppAPI(ctx context.Context, edge string) (authority.AppAPI, error) {
	if service == nil || !service.SolutionAppsEnabled() {
		return authority.AppAPI{}, status.Error(codes.Unimplemented, "hosted apps are disabled")
	}
	svc, err := authorityCore()
	if err != nil {
		return authority.AppAPI{}, err
	}
	who, err := signedInPerson(ctx, "use solution apps")
	if err != nil {
		return authority.AppAPI{}, err
	}
	if err = service.RequireModuleEdge(ctx, edge); err != nil {
		if errors.Is(err, business.ErrNotTheModuleEdge) {
			return authority.AppAPI{}, status.Error(codes.PermissionDenied, "the module edge is required")
		}
		return authority.AppAPI{}, credentialRefusal(ctx, err, "the actor", edge)
	}
	return authority.AppAPI{Core: svc, Person: who, Projection: service.SolutionAppProjection}, nil
}

func (s *HostAuthorityServer) AppAccess(ctx context.Context, r *v1.AppAccessRequest) (*v1.AppAccessResponse, error) {
	api, err := authenticatedAppAPI(ctx, r.GetEdgeCredential())
	if err != nil {
		return nil, coreStatus(err)
	}
	return reviewAppAccess(ctx, api, authority.AppRequest{Organization: r.OrganizationId, InstallationID: r.InstallationId})
}

func reviewAppAccess(ctx context.Context, api authority.AppAPI, request authority.AppRequest) (*v1.AppAccessResponse, error) {
	view, err := api.Review(ctx, request)
	if err != nil {
		service.RecordAppRefusal(ctx, api.Person, request, "review", err)
	}
	return appReviewResponse(view, err)
}

func (s *HostAuthorityServer) ChangeAppAccess(ctx context.Context, r *v1.ChangeAppAccessRequest) (*v1.AppAccessResponse, error) {
	api, err := authenticatedAppAPI(ctx, r.GetEdgeCredential())
	if err != nil {
		return nil, coreStatus(err)
	}
	change := authority.AppChange{
		AppRequest: authority.AppRequest{Organization: r.OrganizationId, InstallationID: r.InstallationId, App: r.App, Revision: r.Revision, Digest: r.Digest},
		Kind:       r.Kind, InstallationRevision: r.InstallationRevision, Team: r.TeamId, Role: r.Role,
	}
	if change.Kind == "activate" {
		if err := service.ActivateAppTeams(ctx, api.Person, change); err != nil {
			service.RecordAppRefusal(ctx, api.Person, change.AppRequest, "activate", err)
			return nil, coreStatus(err)
		}
		return reviewAppAccess(ctx, api, change.AppRequest)
	}
	view, err := api.Change(ctx, change)
	if err != nil {
		// Record the RPC failure under a fixed operation. The core journals
		// any committed mutation separately, even if the next review fails.
		service.RecordAppRefusal(ctx, api.Person, change.AppRequest, "change", err)
	}
	return appReviewResponse(view, err)
}

func (s *HostAuthorityServer) IssueForApp(ctx context.Context, r *v1.IssueForAppRequest) (*v1.IssueForAppResponse, error) {
	api, err := authenticatedAppAPI(ctx, r.GetEdgeCredential())
	if err != nil {
		return nil, coreStatus(err)
	}
	v, err := api.Issue(ctx, authority.AppRequest{Organization: r.OrganizationId, InstallationID: r.InstallationId, App: r.App, Revision: r.Revision, Digest: r.Digest, Operation: r.Operation})
	if err != nil {
		return nil, coreStatus(err)
	}
	return &v1.IssueForAppResponse{Token: v.Token, OrganizationId: v.Organization, InstallationId: v.InstallationID, Digest: v.Digest, Revision: v.Revision, App: v.App, Operation: v.Operation, Audience: v.Audience, Procedure: v.Procedure, Input: v.Input}, nil
}

func appReviewResponse(v authority.AppReview, err error) (*v1.AppAccessResponse, error) {
	if err != nil {
		return nil, coreStatus(err)
	}
	out := &v1.AppAccessResponse{InstallationId: v.InstallationID, InstallationRevision: v.InstallationRevision, Revision: v.Revision, Digest: v.Digest, AvailableDigest: v.AvailableDigest, Manager: v.Manager}
	for _, a := range v.Apps {
		out.Apps = append(out.Apps, &v1.AppAccessResponse_App{Name: a.Name, Admin: a.Admin, User: a.User, Suspended: a.Suspended, Operations: a.Operations})
	}
	for _, g := range v.Grants {
		out.Grants = append(out.Grants, &v1.AppAccessResponse_Grant{App: g.App, TeamId: g.Team, Role: g.Role})
	}
	return out, nil
}

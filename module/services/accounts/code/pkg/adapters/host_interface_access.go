package adapters

// The access interface (codefly.dev/access): who may act on one collection,
// one document or one exact version of it, beyond what their role on an
// installation reaches. Every decision is the shared access core's
// (libraries/authority-core/go/access), over the authority core and the store
// this host already decides with, so this host and the local authority allow
// and refuse the same calls for the same reasons.
//
// What this file adds is the wire, the caller and the record: the module
// asking is attested from its workload credential, as every other host
// interface call attests a workload; the Work Context it forwards is verified
// by the core; and each grant made, revoked or forgotten is filed in this
// host's audit journal.

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/codefly-dev/authority/libraries/authority-core/go/access"
	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"accounts/pkg/business"
	accessv1 "accounts/pkg/gen/host/access/v1"
	authorityv1 "accounts/pkg/gen/host/authority/v1"
)

// HostAccessServer serves host.access.v1.
type HostAccessServer struct {
	accessv1.UnimplementedAccessServiceServer
}

// accessCore is the access core every access call is decided by.
func accessCore() (*access.Service, error) {
	if service == nil {
		return nil, status.Error(codes.Unavailable, business.ErrAccessUnconfigured.Error())
	}
	grants, err := service.AccessService()
	if err != nil {
		return nil, status.Error(codes.Unavailable, err.Error())
	}
	return grants, nil
}

// accessStatus maps a refusal of the access core to a status naming its
// reason. A page token or a revision read at a state that no longer stands is
// ABORTED with the one reason a caller starts again on; a state no store can
// reach is UNAVAILABLE with it; everything else is the authority core's.
func accessStatus(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, access.ErrUnavailable):
		return status.Error(codes.Unavailable, access.StaleRevision)
	case errors.Is(err, access.ErrStale):
		return status.Error(codes.Aborted, access.StaleRevision)
	}
	return coreStatus(err)
}

// accessAsk is the access core and the module asking, attested from its
// workload credential.
func accessAsk(ctx context.Context, actor *authorityv1.WorkloadCredential) (*access.Service, authority.Workload, error) {
	grants, err := accessCore()
	if err != nil {
		return nil, authority.Workload{}, err
	}
	w, err := workload(ctx, actor.GetCredential(), "actor")
	return grants, w, err
}

// Grant makes or refreshes one grant.
func (s *HostAccessServer) Grant(ctx context.Context, req *accessv1.GrantRequest) (*accessv1.GrantResponse, error) {
	grants, w, err := accessAsk(ctx, req.GetActor())
	if err != nil {
		return nil, err
	}
	var expires time.Time
	if req.GetExpiresAtUnix() != 0 {
		expires = time.Unix(req.GetExpiresAtUnix(), 0)
	}
	grant, revision, err := grants.Grant(ctx, access.GrantRequest{Token: req.GetToken(), Actor: w, Target: accessTarget(req.GetTarget()),
		Placement: accessPlacement(req.GetPlacement()), Subject: accessSubject(req.GetSubject()), Actions: req.GetActions(), ExpiresAt: expires})
	if err != nil {
		return nil, accessStatus(err)
	}
	service.RecordAccessGrant(ctx, grant)
	return &accessv1.GrantResponse{Grant: accessGrantToWire(grant), Revision: accessRevisionToWire(revision)}, nil
}

// Revoke ends one grant; a grant that does not exist is NOT_FOUND.
func (s *HostAccessServer) Revoke(ctx context.Context, req *accessv1.RevokeRequest) (*accessv1.RevokeResponse, error) {
	grants, w, err := accessAsk(ctx, req.GetActor())
	if err != nil {
		return nil, err
	}
	grant, revision, err := grants.Revoke(ctx, access.RevokeRequest{Token: req.GetToken(), Actor: w, Target: accessTarget(req.GetTarget()),
		Placement: accessPlacement(req.GetPlacement()), Subject: accessSubject(req.GetSubject())})
	if err != nil {
		return nil, accessStatus(err)
	}
	service.RecordAccessRevoke(ctx, grant)
	return &accessv1.RevokeResponse{Revoked: accessGrantToWire(grant), Revision: accessRevisionToWire(revision)}, nil
}

// ListGrants answers the grants on one reference.
func (s *HostAccessServer) ListGrants(ctx context.Context, req *accessv1.ListGrantsRequest) (*accessv1.ListGrantsResponse, error) {
	grants, w, err := accessAsk(ctx, req.GetActor())
	if err != nil {
		return nil, err
	}
	listed, revision, err := grants.ListGrants(ctx, access.ListRequest{Token: req.GetToken(), Actor: w, Target: accessTarget(req.GetTarget()), Placement: accessPlacement(req.GetPlacement())})
	if err != nil {
		return nil, accessStatus(err)
	}
	out := &accessv1.ListGrantsResponse{Revision: accessRevisionToWire(revision)}
	for _, g := range listed {
		out.Grants = append(out.Grants, accessGrantToWire(g))
	}
	return out, nil
}

// Forget ends every grant on a reference the serving module removed.
func (s *HostAccessServer) Forget(ctx context.Context, req *accessv1.ForgetRequest) (*accessv1.ForgetResponse, error) {
	grants, w, err := accessAsk(ctx, req.GetActor())
	if err != nil {
		return nil, err
	}
	target := accessTarget(req.GetTarget())
	forgotten, revision, err := grants.Forget(ctx, access.ForgetRequest{Token: req.GetToken(), Actor: w, Target: target, EveryVersion: req.GetEveryVersion()})
	if err != nil {
		return nil, accessStatus(err)
	}
	service.RecordAccessForget(ctx, revision.Organization, target.Kind, target.ResourceID, target.Version, req.GetEveryVersion(), forgotten)
	return &accessv1.ForgetResponse{Forgotten: int32(forgotten), Revision: accessRevisionToWire(revision)}, nil
}

// Check decides one action on one placed resource.
func (s *HostAccessServer) Check(ctx context.Context, req *accessv1.CheckRequest) (*accessv1.CheckResponse, error) {
	out, err := accessCheck(ctx, req.GetToken(), req.GetActor(), req.GetAction(), []*accessv1.Placement{req.GetPlacement()}, req.GetMinRevision(), nil, req.GetFreshness())
	if err != nil {
		return nil, err
	}
	return out.GetResults()[0], nil
}

// CheckBatch decides one action on many placed resources, in request order.
func (s *HostAccessServer) CheckBatch(ctx context.Context, req *accessv1.CheckBatchRequest) (*accessv1.CheckBatchResponse, error) {
	return accessCheck(ctx, req.GetToken(), req.GetActor(), req.GetAction(), req.GetPlacements(), req.GetMinRevision(), req.GetItemMinRevisions(), req.GetFreshness())
}

func accessCheck(ctx context.Context, token string, actor *authorityv1.WorkloadCredential, action string, placements []*accessv1.Placement,
	min *accessv1.AccessRevision, itemMins []*accessv1.AccessRevision, freshness accessv1.Freshness) (*accessv1.CheckBatchResponse, error) {
	grants, w, err := accessAsk(ctx, actor)
	if err != nil {
		return nil, err
	}
	r := access.CheckRequest{Token: token, Actor: w, Action: action, MinRevision: accessMinimum(min), Head: freshness == accessv1.Freshness_FRESHNESS_HEAD}
	for _, m := range itemMins {
		r.ItemMinRevisions = append(r.ItemMinRevisions, accessMinimum(m))
	}
	for _, p := range placements {
		r.Placements = append(r.Placements, accessPlacement(p))
	}
	// One question, one snapshot: the capability, the viewer's teams and roles
	// and the grants are read from one state of the store.
	var decisions []access.Decision
	var revision access.Revision
	if err := oneRead(ctx, func(ctx context.Context) (err error) {
		decisions, revision, err = grants.Check(ctx, r)
		return err
	}); err != nil {
		return nil, accessStatus(err)
	}
	out := &accessv1.CheckBatchResponse{Revision: accessRevisionToWire(revision)}
	for _, d := range decisions {
		result := &accessv1.CheckResponse{Decision: accessv1.Decision_DECISION_DENIED, Reason: d.Reason, Revision: accessRevisionToWire(revision)}
		if d.Allowed {
			result.Decision = accessv1.Decision_DECISION_ALLOWED
			result.ValidUntilUnix = d.ValidUntil.Unix()
		}
		for _, b := range d.Bases {
			result.ViewerBases = append(result.ViewerBases, accessBasisToWire[b])
		}
		out.Results = append(out.Results, result)
	}
	return out, nil
}

// ListViewerGrants pages the viewer's direct grants.
func (s *HostAccessServer) ListViewerGrants(ctx context.Context, req *accessv1.ListViewerGrantsRequest) (*accessv1.ListViewerGrantsResponse, error) {
	grants, w, err := accessAsk(ctx, req.GetActor())
	if err != nil {
		return nil, err
	}
	page, err := grants.ListViewerGrants(ctx, access.ViewerGrantsRequest{Token: req.GetToken(), Actor: w, Kinds: req.GetResourceKinds(), Action: req.GetAction(),
		PageSize: int(req.GetPageSize()), PageToken: req.GetPageToken(), MinRevision: accessMinimum(req.GetMinRevision())})
	if err != nil {
		return nil, accessStatus(err)
	}
	out := &accessv1.ListViewerGrantsResponse{NextPageToken: page.NextPage, Revision: accessRevisionToWire(page.Revision), ValidUntilUnix: page.ValidUntil.Unix()}
	for _, r := range page.Resources {
		out.Resources = append(out.Resources, &accessv1.ResourceRef{ResourceKind: r.Kind, ResourceId: r.ResourceID, Version: r.Version})
	}
	return out, nil
}

var accessBasisToWire = map[access.Basis]accessv1.Basis{
	access.RoleScope: accessv1.Basis_BASIS_ROLE_SCOPE, access.AncestorGrant: accessv1.Basis_BASIS_ANCESTOR_GRANT,
	access.ResourceGrant: accessv1.Basis_BASIS_RESOURCE_GRANT, access.VersionGrant: accessv1.Basis_BASIS_VERSION_GRANT,
}

// accessMinimum is the revision a caller named as a minimum, as it sent it;
// the core parses and refuses it.
func accessMinimum(r *accessv1.AccessRevision) access.Minimum {
	return access.Minimum{Organization: r.GetOrganizationId(), Opaque: r.GetOpaque()}
}

// accessRevisionToWire is a revision in the core's one encoding, which the
// module stores and returns and never reads.
func accessRevisionToWire(r access.Revision) *accessv1.AccessRevision {
	return &accessv1.AccessRevision{OrganizationId: r.Organization, Opaque: r.Opaque()}
}

func accessTarget(r *accessv1.ResourceRef) access.Target {
	return access.Target{Kind: r.GetResourceKind(), ResourceID: r.GetResourceId(), Version: r.GetVersion()}
}

func accessNode(n *accessv1.PlacedNode) access.Node {
	return access.Node{Kind: n.GetRef().GetResourceKind(), ResourceID: n.GetRef().GetResourceId(), Version: n.GetRef().GetVersion(), Owner: n.GetOwnerId()}
}

func accessPlacement(p *accessv1.Placement) access.Placement {
	out := access.Placement{Resource: accessNode(p.GetResource())}
	for _, a := range p.GetAncestors() {
		out.Ancestors = append(out.Ancestors, accessNode(a))
	}
	return out
}

// accessSubject is the one subject a request names; none, for a request that
// names no subject, which the core refuses.
func accessSubject(s *accessv1.Subject) domain.AccessSubject {
	switch v := s.GetSubject().(type) {
	case *accessv1.Subject_PersonId:
		return domain.AccessSubject{Kind: domain.AccessPerson, ID: v.PersonId}
	case *accessv1.Subject_TeamId:
		return domain.AccessSubject{Kind: domain.AccessTeam, ID: v.TeamId}
	case *accessv1.Subject_InstallationId:
		return domain.AccessSubject{Kind: domain.AccessInstallation, ID: v.InstallationId}
	}
	return domain.AccessSubject{}
}

func accessGrantToWire(g domain.AccessGrant) *accessv1.AccessGrant {
	out := &accessv1.AccessGrant{GrantId: g.ID, OrganizationId: g.Organization, Actions: slices.Clone(g.Actions), GrantedBy: g.GrantedBy, CreatedAtUnix: g.CreatedAt.Unix(),
		Resource: &accessv1.ResourceRef{ResourceKind: g.Kind, ResourceId: g.ResourceID, Version: g.Version}, Subject: &accessv1.Subject{}}
	if !g.ExpiresAt.IsZero() {
		out.ExpiresAtUnix = g.ExpiresAt.Unix()
	}
	switch g.Subject.Kind {
	case domain.AccessPerson:
		out.Subject.Subject = &accessv1.Subject_PersonId{PersonId: g.Subject.ID}
	case domain.AccessTeam:
		out.Subject.Subject = &accessv1.Subject_TeamId{TeamId: g.Subject.ID}
	case domain.AccessInstallation:
		out.Subject.Subject = &accessv1.Subject_InstallationId{InstallationId: g.Subject.ID}
	}
	return out
}

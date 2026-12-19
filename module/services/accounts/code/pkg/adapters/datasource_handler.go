package adapters

import (
	"context"
	"errors"

	"connectrpc.com/connect"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"

	accountsauth "accounts/pkg/auth"
	"accounts/pkg/business"
	"accounts/pkg/datasource/connector"
	gen "accounts/pkg/gen/saas/accounts/v1"
	"accounts/pkg/jobs"
)

// datasourceConnectHandler exposes the tenant-facing datasource management
// surface. Every RPC is org-gated at the handler layer (the business methods do
// not authz themselves): the reads require org membership; a change to an
// organization's own source requires org admin, and a change to a source a
// solution governs (business.SourceGovernance) requires the scope that governs
// it, issued by the authority core, whether or not the caller administers the
// organization. Each is decided before anything is written.
type datasourceConnectHandler struct{ svc *business.Service }

// sourceCaller is who a datasource call made from the session in ctx is
// decided for, read from the session once:
//
//   - holder, whose datasource grants decide on a source's boundary
//     (business.SourceHolderFor): the team a cast acts as and nothing of the
//     person's own, or else the person;
//   - person, the caller as the authority core decides a governed source for
//     them: the person at orgID, naming the session when it is a cast, so the
//     core reads the installation roles of the team alone.
//
// A role view is the person in both, as it always was. A call borne by a Work
// Context carries no session (authenticateOwnerWorkContext), so it is decided
// for the capability's owner, as before.
func sourceCaller(ctx context.Context, actorID, orgID string) (business.SourceBoundaryHolder, authority.Person, error) {
	view, err := roleViewOf(ctx)
	if err != nil {
		return business.SourceBoundaryHolder{}, authority.Person{}, err
	}
	person := authority.Person{ID: actorID, Organization: orgID}
	if view.Team != "" {
		identity, _ := accountsauth.VerifiedRequestIdentity(ctx)
		person.SessionID = identity.SessionID.String()
	}
	holder := business.SourceHolderFor(actorID, view.Team)
	holder.CastSessionID = person.SessionID
	return holder, person, nil
}

// authorizeSourceWrite decides a change to source id of orgID: a member of the
// organization, then its governing scope for a governed source, and
// administration for any other (an organization's own, one whose
// installation was uninstalled, or one that is not there, so a member learns
// nothing of which ids exist).
func (h *datasourceConnectHandler) authorizeSourceWrite(ctx context.Context, actorID, orgID, id string) error {
	if err := requireOrgMember(ctx, actorID, orgID); err != nil {
		return translateGRPCError(err)
	}
	source, governed, err := h.governedSource(ctx, orgID, id)
	if err != nil {
		return translateGRPCError(err)
	}
	if !governed {
		return translateGRPCError(requireOrgAdmin(ctx, actorID, orgID))
	}
	_, person, err := sourceCaller(ctx, actorID, orgID)
	if err != nil {
		return translateGRPCError(err)
	}
	return translateGRPCError(h.svc.AuthorizeSourceChange(ctx, person, source))
}

// governedSource is source id of orgID and whether a solution governs it now;
// nil and false when there is none.
func (h *datasourceConnectHandler) governedSource(ctx context.Context, orgID, id string) (*business.DatasourceSource, bool, error) {
	source, err := h.svc.GetDatasourceSource(ctx, orgID, id)
	if errors.Is(err, business.ErrDatasourceSourceNotFound) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	governed, err := h.svc.SourceGoverned(ctx, source)
	return source, governed, err
}

// sourceGovernanceFromProto is the tie a connect asks for; nil for none.
func sourceGovernanceFromProto(g *gen.SourceGovernance) *business.SourceGovernance {
	if g == nil {
		return nil
	}
	return &business.SourceGovernance{InstallationID: g.GetInstallationId(), Kind: g.GetResourceKind(), Action: g.GetAction(), Binding: g.GetBinding()}
}

// authorizeConnect decides a connect before anything is stored: an
// organization's own source is its administrators' to connect; one tied to a
// solution's installation, any member's the core issues its governing scope
// there. It returns the tie for the source, and whether the caller
// administers the organization: only an administrator's governed connect may
// read through the organization's own credentials (business.governedCredential).
func (h *datasourceConnectHandler) authorizeConnect(ctx context.Context, actorID, orgID string, requested *gen.SourceGovernance) (*business.SourceGovernance, bool, error) {
	g := sourceGovernanceFromProto(requested)
	if g == nil {
		if err := requireOrgAdmin(ctx, actorID, orgID); err != nil {
			return nil, false, translateGRPCError(err)
		}
		return nil, true, nil
	}
	if err := requireOrgMember(ctx, actorID, orgID); err != nil {
		return nil, false, translateGRPCError(err)
	}
	_, person, err := sourceCaller(ctx, actorID, orgID)
	if err != nil {
		return nil, false, translateGRPCError(err)
	}
	if err := h.svc.AuthorizeSourceGovernance(ctx, person, g); err != nil {
		return nil, false, translateGRPCError(err)
	}
	return g, requireOrgAdmin(ctx, actorID, orgID) == nil, nil
}

func (h *datasourceConnectHandler) AddGitHubSource(
	ctx context.Context,
	req *connect.Request[gen.AddGitHubSourceRequest],
) (*connect.Response[gen.AddGitHubSourceResponse], error) {
	ctx = connectCtx(ctx, req.Header())
	actorID, err := callerID(ctx)
	if err != nil {
		return nil, err
	}
	governance, administrator, err := h.authorizeConnect(ctx, actorID, req.Msg.OrgId, req.Msg.GetGovernance())
	if err != nil {
		return nil, err
	}
	source, err := h.svc.AddGitHubSource(ctx, actorID, business.AddGitHubSourceInput{
		OrgID:           req.Msg.OrgId,
		Repo:            req.Msg.Repo,
		Paths:           req.Msg.Paths,
		FileExtensions:  req.Msg.FileExtensions,
		Branch:          req.Msg.Branch,
		BoundaryNodeID:  req.Msg.GetBoundaryNodeId(),
		CollectionLabel: req.Msg.GetCollectionLabel(),
		AccessToken:     req.Msg.AccessToken,
		WebhookSecret:   req.Msg.WebhookSecret,
		Governance:      governance,

		ByOrganizationAdministrator: administrator,
	})
	if err != nil {
		return nil, translateGRPCError(err)
	}
	return connect.NewResponse(&gen.AddGitHubSourceResponse{Datasource: datasourceSourceToProto(source, h.svc.DatasourceConnectors(), h.svc.LiveDeliveryFor(source))}), nil
}

func (h *datasourceConnectHandler) AddSource(
	ctx context.Context,
	req *connect.Request[gen.AddSourceRequest],
) (*connect.Response[gen.AddSourceResponse], error) {
	ctx = connectCtx(ctx, req.Header())
	actorID, err := callerID(ctx)
	if err != nil {
		return nil, err
	}
	// Every connect is a member's first, whichever arm decides it.
	if err := requireOrgMember(ctx, actorID, req.Msg.OrgId); err != nil {
		return nil, translateGRPCError(err)
	}
	// A personal source is the person's own and administers nothing: a member
	// connects it, decided by who answers for the session they call from
	// (personalSourceHolder). Every other connect is decided as before.
	var (
		governance    *business.SourceGovernance
		administrator bool
		personalTo    *business.SourceBoundaryHolder
	)
	if personalSourceRequest(req.Msg) {
		personalTo, administrator, err = personalSourceHolder(ctx, actorID, req.Msg.OrgId)
		err = translateGRPCError(err)
	} else {
		governance, administrator, err = h.authorizeConnect(ctx, actorID, req.Msg.OrgId, req.Msg.GetGovernance())
	}
	if err != nil {
		return nil, err
	}
	input := business.AddSourceInput{
		OrgID:              req.Msg.OrgId,
		Provider:           datasourceProviderFromProto(req.Msg.Provider),
		BoundaryNodeID:     req.Msg.GetBoundaryNodeId(),
		CollectionLabel:    req.Msg.GetCollectionLabel(),
		Credential:         req.Msg.Credential,
		WebhookSecret:      req.Msg.WebhookSecret,
		OAuth2ClientSecret: req.Msg.Oauth2ClientSecret,
		Governance:         governance,
		PersonalTo:         personalTo,

		ByOrganizationAdministrator: administrator,
	}
	if gh := req.Msg.GetGithub(); gh != nil {
		input.Repo = gh.Repo
		input.Paths = gh.Paths
		input.FileExtensions = gh.FileExtensions
		input.Branch = gh.Branch
	}
	if api := req.Msg.GetApi(); api != nil {
		input.API = &business.APIDatasourceConfig{
			BaseURL:              api.BaseUrl,
			ResourcePath:         api.ResourcePath,
			CredentialKind:       apiCredentialKindFromProto(api.CredentialKind),
			CredentialHeader:     api.CredentialHeader,
			CredentialQueryParam: api.CredentialQueryParam,
		}
		if oauth := api.GetOauth2(); oauth != nil {
			input.API.OAuth2 = &business.APIOAuth2Config{
				Grant:    business.OAuth2Grant(oauth.Grant),
				TokenURL: oauth.TokenUrl,
				ClientID: oauth.ClientId,
				Scopes:   oauth.Scopes,
			}
		}
	}
	if c := req.Msg.GetCrawler(); c != nil {
		input.Crawler = &business.CrawlerDatasourceConfig{
			SitemapURL: c.SitemapUrl,
			MaxPages:   int(c.MaxPages),
		}
	}
	if up := req.Msg.GetUpload(); up != nil {
		input.Upload = &business.UploadDatasourceConfig{
			Endpoint:    up.Endpoint,
			Region:      up.Region,
			Bucket:      up.Bucket,
			Prefix:      up.Prefix,
			AccessKeyID: up.AccessKeyId,
			MaxObjects:  int(up.MaxObjects),

			IncludePatterns: up.IncludePatterns,
			ExcludePatterns: up.ExcludePatterns,
			FileExtensions:  up.FileExtensions,
		}
	}
	source, err := h.svc.AddSource(ctx, actorID, input)
	if err != nil {
		return nil, translateGRPCError(err)
	}
	return connect.NewResponse(&gen.AddSourceResponse{Datasource: datasourceSourceToProto(source, h.svc.DatasourceConnectors(), h.svc.LiveDeliveryFor(source))}), nil
}

func (h *datasourceConnectHandler) UpdateSource(
	ctx context.Context,
	req *connect.Request[gen.UpdateSourceRequest],
) (*connect.Response[gen.UpdateSourceResponse], error) {
	ctx = connectCtx(ctx, req.Header())
	actorID, err := callerID(ctx)
	if err != nil {
		return nil, err
	}
	if err := h.authorizeSourceWrite(ctx, actorID, req.Msg.OrgId, req.Msg.Id); err != nil {
		return nil, err
	}
	input := business.UpdateSourceInput{
		OrgID:          req.Msg.OrgId,
		ID:             req.Msg.Id,
		Branch:         req.Msg.Branch,
		Paths:          req.Msg.Paths,
		FileExtensions: req.Msg.FileExtensions,

		IncludePatterns: req.Msg.IncludePatterns,
		ExcludePatterns: req.Msg.ExcludePatterns,
	}
	// The scope the caller was shown. The descriptor marks it required, so an
	// absent one is already refused before this handler runs; it is mapped
	// rather than defaulted so a request that somehow arrives without one is
	// refused by the business rule too, never applied unconditionally.
	if expected := req.Msg.GetExpected(); expected != nil {
		input.Expected = &business.DatasourceFetchScope{
			Branch:         expected.GetBranch(),
			Paths:          expected.GetPaths(),
			FileExtensions: expected.GetFileExtensions(),

			IncludePatterns: expected.GetIncludePatterns(),
			ExcludePatterns: expected.GetExcludePatterns(),
		}
	}
	source, jobID, err := h.svc.UpdateSource(ctx, actorID, input)
	if err != nil {
		// Not found and a scope that moved under the editor are business
		// refusals (refusalStatus): each travels with its own sentence.
		return nil, translateGRPCError(err)
	}
	return connect.NewResponse(&gen.UpdateSourceResponse{
		Datasource: datasourceSourceToProto(source, h.svc.DatasourceConnectors(), h.svc.LiveDeliveryFor(source)),
		JobId:      jobID,
	}), nil
}

func (h *datasourceConnectHandler) GetDatasourceCatalog(
	ctx context.Context,
	req *connect.Request[gen.GetDatasourceCatalogRequest],
) (*connect.Response[gen.GetDatasourceCatalogResponse], error) {
	ctx = connectCtx(ctx, req.Header())
	if _, err := callerID(ctx); err != nil {
		return nil, err
	}
	return connect.NewResponse(datasourceCatalog(h.svc.DatasourceCatalog())), nil
}

func (h *datasourceConnectHandler) ListSources(
	ctx context.Context,
	req *connect.Request[gen.ListSourcesRequest],
) (*connect.Response[gen.ListSourcesResponse], error) {
	ctx = connectCtx(ctx, req.Header())
	actorID, err := callerID(ctx)
	if err != nil {
		return nil, err
	}
	if err := requireOrgMember(ctx, actorID, req.Msg.OrgId); err != nil {
		return nil, translateGRPCError(err)
	}
	sources, err := h.svc.ListDatasourceSources(ctx, req.Msg.OrgId)
	if err != nil {
		return nil, translateGRPCError(err)
	}
	// A source a solution governs is listed only to a holder of a role on its
	// installation.
	holder, person, err := sourceCaller(ctx, actorID, req.Msg.OrgId)
	if err != nil {
		return nil, translateGRPCError(err)
	}
	if sources, err = h.svc.ReadableSources(ctx, person, sources); err != nil {
		return nil, translateGRPCError(err)
	}
	out := make([]*gen.Datasource, 0, len(sources))
	for _, source := range sources {
		if source.PersonalOwnerUserID != "" && source.PersonalOwnerUserID != actorID {
			continue
		}
		// A cast lists a source of its person's own only where its team may read it.
		if err := h.svc.AuthorizeOwnSourceRead(ctx, holder, source); status.Code(err) == codes.PermissionDenied {
			continue
		} else if err != nil {
			return nil, translateGRPCError(err)
		}
		out = append(out, datasourceSourceToProto(source, h.svc.DatasourceConnectors(), h.svc.LiveDeliveryFor(source)))
	}
	return connect.NewResponse(&gen.ListSourcesResponse{Datasources: out}), nil
}

func (h *datasourceConnectHandler) GetSource(
	ctx context.Context,
	req *connect.Request[gen.GetSourceRequest],
) (*connect.Response[gen.GetSourceResponse], error) {
	ctx = connectCtx(ctx, req.Header())
	actorID, err := callerID(ctx)
	if err != nil {
		return nil, err
	}
	if err := requireOrgMember(ctx, actorID, req.Msg.OrgId); err != nil {
		return nil, translateGRPCError(err)
	}
	source, err := h.svc.GetDatasourceSourceForActor(ctx, req.Msg.OrgId, req.Msg.Id, actorID)
	if err != nil {
		return nil, translateGRPCError(err)
	}
	holder, person, err := sourceCaller(ctx, actorID, req.Msg.OrgId)
	if err != nil {
		return nil, translateGRPCError(err)
	}
	if err := h.svc.AuthorizeSourceRead(ctx, person, source); err != nil {
		return nil, translateGRPCError(err)
	}
	if err := h.svc.AuthorizeOwnSourceRead(ctx, holder, source); err != nil {
		return nil, translateGRPCError(err)
	}
	return connect.NewResponse(&gen.GetSourceResponse{Datasource: datasourceSourceToProto(source, h.svc.DatasourceConnectors(), h.svc.LiveDeliveryFor(source))}), nil
}

func (h *datasourceConnectHandler) SyncSource(
	ctx context.Context,
	req *connect.Request[gen.SyncSourceRequest],
) (*connect.Response[gen.SyncSourceResponse], error) {
	ctx = connectCtx(ctx, req.Header())
	actorID, err := callerID(ctx)
	if err != nil {
		return nil, err
	}
	if err := validateSyncSourceRequest(req.Msg); err != nil {
		return nil, err
	}
	if err := h.authorizeSourceWrite(ctx, actorID, req.Msg.OrgId, req.Msg.Id); err != nil {
		return nil, err
	}
	var jobID string
	switch {
	case req.Msg.RemoveCredential:
		jobID, err = h.svc.RemoveDatasourceSourceCredential(ctx, actorID, req.Msg.OrgId, req.Msg.Id)
	case req.Msg.Reconnect:
		jobID, err = h.svc.ReconnectDatasourceSource(ctx, actorID, req.Msg.OrgId, req.Msg.Id, req.Msg.AccessToken)
	default:
		jobID, err = h.svc.SyncDatasourceSource(ctx, actorID, req.Msg.OrgId, req.Msg.Id, req.Msg.AccessToken)
	}
	if err != nil {
		var failure *jobs.ProcessingError
		if errors.As(err, &failure) {
			code := connect.CodeFailedPrecondition
			if failure.Retryable {
				code = connect.CodeUnavailable
			}
			return nil, connect.NewError(code, errors.New(failure.Failure.Message))
		}
		return nil, translateGRPCError(err)
	}
	return connect.NewResponse(&gen.SyncSourceResponse{JobId: jobID}), nil
}

// validateSyncSourceRequest refuses a request that asks for two things at once:
// removing a token is a reconnect that carries no replacement for it.
func validateSyncSourceRequest(msg *gen.SyncSourceRequest) error {
	if msg.GetRemoveCredential() && (!msg.GetReconnect() || msg.GetAccessToken() != "") {
		return connect.NewError(connect.CodeInvalidArgument,
			errors.New("removing a token is a reconnect with no replacement token"))
	}
	return nil
}

func (h *datasourceConnectHandler) GetSourceSync(
	ctx context.Context,
	req *connect.Request[gen.GetSourceSyncRequest],
) (*connect.Response[gen.GetSourceSyncResponse], error) {
	ctx = connectCtx(ctx, req.Header())
	actorID, err := callerID(ctx)
	if err != nil {
		return nil, err
	}
	// A sync is read by the holders of a role on a governed source's
	// installation, and by the organization's administrators otherwise.
	if err := requireOrgMember(ctx, actorID, req.Msg.OrgId); err != nil {
		return nil, translateGRPCError(err)
	}
	source, governed, err := h.governedSource(ctx, req.Msg.OrgId, req.Msg.SourceId)
	if err != nil {
		return nil, translateGRPCError(err)
	}
	if governed {
		var person authority.Person
		if _, person, err = sourceCaller(ctx, actorID, req.Msg.OrgId); err == nil {
			err = h.svc.AuthorizeSourceRead(ctx, person, source)
		}
	} else {
		err = requireOrgAdmin(ctx, actorID, req.Msg.OrgId)
	}
	if err != nil {
		return nil, translateGRPCError(err)
	}
	if _, err := h.svc.GetDatasourceSourceForActor(ctx, req.Msg.OrgId, req.Msg.SourceId, actorID); err != nil {
		return nil, translateGRPCError(err)
	}
	operation, err := h.svc.GetDatasourceSync(ctx, req.Msg.OrgId, req.Msg.SourceId, req.Msg.JobId)
	if err != nil {
		return nil, translateGRPCError(err)
	}
	response := &gen.GetSourceSyncResponse{JobId: operation.JobID, State: operation.State}
	for _, delivery := range operation.Deliveries {
		response.Deliveries = append(response.Deliveries, &gen.SourceSyncDelivery{
			JobId: delivery.JobID, State: delivery.State, Execution: delivery.Execution,
		})
	}
	response.Progress = sourceSyncProgressToProto(operation.Progress)
	return connect.NewResponse(response), nil
}

func (h *datasourceConnectHandler) DeleteSource(
	ctx context.Context,
	req *connect.Request[gen.DeleteSourceRequest],
) (*connect.Response[gen.DeleteSourceResponse], error) {
	ctx = connectCtx(ctx, req.Header())
	actorID, err := callerID(ctx)
	if err != nil {
		return nil, err
	}
	if err := h.authorizeSourceWrite(ctx, actorID, req.Msg.OrgId, req.Msg.Id); err != nil {
		return nil, err
	}
	if err := h.svc.DeleteDatasourceSource(ctx, actorID, req.Msg.OrgId, req.Msg.Id); err != nil {
		return nil, translateGRPCError(err)
	}
	return connect.NewResponse(&gen.DeleteSourceResponse{}), nil
}

// datasourceSourceToProto projects the domain Source onto its non-secret proto
// representation. Credential and webhook-secret envelopes are deliberately not
// mapped — the wire type has no field for them.
func (h *datasourceConnectHandler) BeginGitHubAppSetup(
	ctx context.Context,
	req *connect.Request[gen.BeginGitHubAppSetupRequest],
) (*connect.Response[gen.BeginGitHubAppSetupResponse], error) {
	ctx = connectCtx(ctx, req.Header())
	actorID, err := callerID(ctx)
	if err != nil {
		return nil, err
	}
	if err := requireOrgAdmin(ctx, actorID, req.Msg.OrgId); err != nil {
		return nil, translateGRPCError(err)
	}
	handle, err := h.svc.BeginGitHubAppSetup(ctx, actorID, req.Msg.OrgId)
	if err != nil {
		return nil, translateGRPCError(err)
	}
	return connect.NewResponse(&gen.BeginGitHubAppSetupResponse{
		InstallUrl: handle.InstallURL,
		State:      handle.State,
		ExpiresAt:  timestamppb.New(handle.ExpiresAt),
	}), nil
}

func (h *datasourceConnectHandler) CompleteGitHubAppSetup(
	ctx context.Context,
	req *connect.Request[gen.CompleteGitHubAppSetupRequest],
) (*connect.Response[gen.CompleteGitHubAppSetupResponse], error) {
	ctx = connectCtx(ctx, req.Header())
	actorID, err := callerID(ctx)
	if err != nil {
		return nil, err
	}
	if err := requireOrgAdmin(ctx, actorID, req.Msg.OrgId); err != nil {
		return nil, translateGRPCError(err)
	}
	installation, err := h.svc.CompleteGitHubAppSetup(ctx, actorID, req.Msg.OrgId, req.Msg.State, req.Msg.InstallationId, req.Msg.Code)
	if err != nil {
		return nil, translateGRPCError(err)
	}
	repositories := make([]*gen.GitHubAppRepository, 0, len(installation.Repositories))
	for _, repository := range installation.Repositories {
		repositories = append(repositories, &gen.GitHubAppRepository{
			Repo:             repository.Repo,
			DefaultBranch:    repository.DefaultBranch,
			AlreadyConnected: repository.AlreadyConnected,
		})
	}
	return connect.NewResponse(&gen.CompleteGitHubAppSetupResponse{
		InstallationId: installation.InstallationID,
		Repositories:   repositories,
	}), nil
}

func (h *datasourceConnectHandler) MigrateGitHubSourceToApp(
	ctx context.Context,
	req *connect.Request[gen.MigrateGitHubSourceToAppRequest],
) (*connect.Response[gen.MigrateGitHubSourceToAppResponse], error) {
	ctx = connectCtx(ctx, req.Header())
	actorID, err := callerID(ctx)
	if err != nil {
		return nil, err
	}
	if err := h.authorizeSourceWrite(ctx, actorID, req.Msg.OrgId, req.Msg.Id); err != nil {
		return nil, err
	}
	// The organization's GitHub App is its administrators' to attach, one
	// source at a time, a governed source included: a member who holds a
	// source's governing scope changes it, and never through the App.
	if err := requireOrgAdmin(ctx, actorID, req.Msg.OrgId); err != nil {
		return nil, translateGRPCError(err)
	}
	source, err := h.svc.MigrateGitHubSourceToApp(ctx, actorID, req.Msg.OrgId, req.Msg.Id)
	if err != nil {
		return nil, translateGRPCError(err)
	}
	return connect.NewResponse(&gen.MigrateGitHubSourceToAppResponse{
		Datasource: datasourceSourceToProto(source, h.svc.DatasourceConnectors(), h.svc.LiveDeliveryFor(source)),
	}), nil
}

// datasourceSourceToProto projects one stored source. live is passed in rather
// than derived here because it is not a property of the row: it composes the
// source's own webhook secret and installation binding with what this deployment
// has actually mounted, which only the service knows.
func datasourceSourceToProto(source *business.DatasourceSource, registry *connector.Registry, live business.DatasourceLiveDelivery) *gen.Datasource {
	conformant, gap := business.DatasourceConformance(registry, source.Provider)
	out := &gen.Datasource{
		Conformant:         conformant,
		ConformanceGap:     gap,
		Id:                 source.ID,
		OrgId:              source.OrgID,
		Provider:           datasourceProviderToProto(source.Provider),
		BoundaryNodeId:     source.BoundaryNodeID,
		BoundaryLabel:      source.BoundaryLabel,
		Status:             datasourceStatusToProto(source.Status),
		StatusReason:       source.StatusReason,
		WebhookConfigured:  source.WebhookConfigured(),
		LiveDelivery:       datasourceLiveDeliveryToProto(live),
		CredentialMode:     datasourceCredentialModeEnum[source.CredentialMode()],
		CreatedAt:          timestamppb.New(source.CreatedAt),
		UpdatedAt:          timestamppb.New(source.UpdatedAt),
		LastIngestedCommit: source.LastIngestedCommit,
	}
	if g := source.Governance; g != nil {
		out.Governance = &gen.SourceGovernance{InstallationId: g.InstallationID, ResourceKind: g.Kind, Action: g.Action, Binding: g.Binding}
	}
	// Zero means "no periodic reconcile for this source", which is a real state
	// (an operator may set the interval to zero) and is exactly what the wire
	// contract says a zero duration means, so it is sent as such rather than
	// omitted.
	out.ReconcileInterval = durationpb.New(source.ReconcileInterval)
	if source.Provider == business.DatasourceProviderGitHub {
		out.Github = &gen.GitHubDatasourceConfig{
			Repo:           source.Repo,
			Paths:          source.Paths,
			FileExtensions: source.FileExtensions,
			Branch:         source.Branch,
		}
	}
	if source.API != nil {
		out.Api = &gen.ApiDatasourceConfig{
			BaseUrl:              source.API.BaseURL,
			ResourcePath:         source.API.ResourcePath,
			CredentialKind:       apiCredentialKindToProto(source.API.CredentialKind),
			CredentialHeader:     source.API.CredentialHeader,
			CredentialQueryParam: source.API.CredentialQueryParam,
		}
		if source.API.OAuth2 != nil {
			out.Api.Oauth2 = &gen.ApiOAuth2Config{
				Grant:    gen.ApiOAuth2Config_Grant(source.API.OAuth2.Grant),
				TokenUrl: source.API.OAuth2.TokenURL,
				ClientId: source.API.OAuth2.ClientID,
				Scopes:   source.API.OAuth2.Scopes,
			}
		}
	}
	if source.Crawler != nil {
		out.Crawler = &gen.CrawlerDatasourceConfig{
			SitemapUrl: source.Crawler.SitemapURL,
			MaxPages:   uint32(source.Crawler.MaxPages),
		}
	}
	if source.Upload != nil {
		out.Upload = &gen.UploadDatasourceConfig{
			Endpoint:    source.Upload.Endpoint,
			Region:      source.Upload.Region,
			Bucket:      source.Upload.Bucket,
			Prefix:      source.Upload.Prefix,
			AccessKeyId: source.Upload.AccessKeyID,
			MaxObjects:  uint32(source.Upload.MaxObjects),

			IncludePatterns: source.Upload.IncludePatterns,
			ExcludePatterns: source.Upload.ExcludePatterns,
			FileExtensions:  source.Upload.FileExtensions,
		}
	}
	if source.LastSyncedAt != nil {
		out.LastSyncedAt = timestamppb.New(*source.LastSyncedAt)
	}
	if source.LastIngestedAt != nil {
		out.LastIngestedAt = timestamppb.New(*source.LastIngestedAt)
	}
	return out
}

// datasourceLiveDeliveryToProto maps the business answer onto the wire enum. An
// unknown value maps to NONE rather than UNSPECIFIED: "we could not tell" and
// "nothing pushes" are different claims, and only the safe one may be guessed.
func datasourceLiveDeliveryToProto(live business.DatasourceLiveDelivery) gen.DatasourceLiveDelivery {
	switch live {
	case business.DatasourceLiveDeliverySourceWebhook:
		return gen.DatasourceLiveDelivery_DATASOURCE_LIVE_DELIVERY_SOURCE_WEBHOOK
	case business.DatasourceLiveDeliveryAppWebhook:
		return gen.DatasourceLiveDelivery_DATASOURCE_LIVE_DELIVERY_APP_WEBHOOK
	default:
		return gen.DatasourceLiveDelivery_DATASOURCE_LIVE_DELIVERY_NONE
	}
}

func datasourceProviderToProto(provider string) gen.DatasourceProvider {
	switch provider {
	case business.DatasourceProviderGitHub:
		return gen.DatasourceProvider_DATASOURCE_PROVIDER_GITHUB
	case business.DatasourceProviderAPI:
		return gen.DatasourceProvider_DATASOURCE_PROVIDER_API
	case business.DatasourceProviderCrawler:
		return gen.DatasourceProvider_DATASOURCE_PROVIDER_CRAWLER
	case business.DatasourceProviderUpload:
		return gen.DatasourceProvider_DATASOURCE_PROVIDER_UPLOAD
	default:
		return gen.DatasourceProvider_DATASOURCE_PROVIDER_UNSPECIFIED
	}
}

func datasourceProviderFromProto(provider gen.DatasourceProvider) string {
	switch provider {
	case gen.DatasourceProvider_DATASOURCE_PROVIDER_GITHUB:
		return business.DatasourceProviderGitHub
	case gen.DatasourceProvider_DATASOURCE_PROVIDER_API:
		return business.DatasourceProviderAPI
	case gen.DatasourceProvider_DATASOURCE_PROVIDER_CRAWLER:
		return business.DatasourceProviderCrawler
	case gen.DatasourceProvider_DATASOURCE_PROVIDER_UPLOAD:
		return business.DatasourceProviderUpload
	default:
		return ""
	}
}

func apiCredentialKindFromProto(kind gen.ApiCredentialKind) string {
	switch kind {
	case gen.ApiCredentialKind_API_CREDENTIAL_KIND_BEARER:
		return business.APICredentialKindBearer
	case gen.ApiCredentialKind_API_CREDENTIAL_KIND_BASIC:
		return business.APICredentialKindBasic
	case gen.ApiCredentialKind_API_CREDENTIAL_KIND_HEADER:
		return business.APICredentialKindHeader
	case gen.ApiCredentialKind_API_CREDENTIAL_KIND_QUERY:
		return business.APICredentialKindQuery
	case gen.ApiCredentialKind_API_CREDENTIAL_KIND_OAUTH2:
		return business.APICredentialKindOAuth2
	default:
		return ""
	}
}

func apiCredentialKindToProto(kind string) gen.ApiCredentialKind {
	switch kind {
	case business.APICredentialKindBearer:
		return gen.ApiCredentialKind_API_CREDENTIAL_KIND_BEARER
	case business.APICredentialKindBasic:
		return gen.ApiCredentialKind_API_CREDENTIAL_KIND_BASIC
	case business.APICredentialKindHeader:
		return gen.ApiCredentialKind_API_CREDENTIAL_KIND_HEADER
	case business.APICredentialKindQuery:
		return gen.ApiCredentialKind_API_CREDENTIAL_KIND_QUERY
	case business.APICredentialKindOAuth2:
		return gen.ApiCredentialKind_API_CREDENTIAL_KIND_OAUTH2
	default:
		return gen.ApiCredentialKind_API_CREDENTIAL_KIND_UNSPECIFIED
	}
}

// datasourceCatalog projects the host's connector registry onto the catalog a
// client renders the "connect a source" surface from: every registered
// provider, whether it conforms to the connector envelope and why not, and
// whether it accepts a new source. A client offers only those that do.
func datasourceCatalog(entries []business.DatasourceCatalogEntry) *gen.GetDatasourceCatalogResponse {
	out := &gen.GetDatasourceCatalogResponse{}
	for _, e := range entries {
		d := e.Descriptor
		entry := &gen.DatasourceProviderDescriptor{
			Provider:          datasourceProviderEnum[d.Key],
			Connector:         d.Key,
			DisplayName:       d.DisplayName,
			Description:       d.Description,
			SupportsWebhook:   d.SupportsWebhook,
			Interface:         datasourceInterfaceEnum[d.Interface],
			ReadersModel:      datasourceReadersModelEnum[d.Readers],
			Conformant:        d.Conformant,
			ConformanceGap:    d.Gap,
			AcceptsNewSources: e.AcceptsNewSources,
			AcceptsOperations: e.AcceptsOperations,
			OperationsGap:     e.OperationsGap,
			OauthAuthorizeUrl: e.OAuth.AuthorizeURL,
			OauthTokenUrl:     e.OAuth.TokenURL,
			OauthScopes:       e.OAuth.Scopes,
			// Whether an operator has wired this connector's push endpoint HERE,
			// beside SupportsWebhook's "the connector could take one at all".
			LiveDeliveryConfigured: e.LiveDeliveryConfigured,
		}
		for _, m := range d.CredentialModes {
			entry.CredentialModes = append(entry.CredentialModes, datasourceCredentialModeEnum[m])
		}
		if d.Conformant {
			entry.Budget = &gen.DatasourceConnectorBudget{
				MaxItemsPerCall: uint32(d.Budget.MaxItemsPerCall),
				MaxBytesPerCall: d.Budget.MaxBytesPerCall,
				MaxItemBytes:    d.Budget.MaxItemBytes,
			}
		}
		for _, f := range d.ConfigFields {
			entry.ConfigFields = append(entry.ConfigFields, &gen.DatasourceConfigField{
				Key: f.Key, DisplayName: f.DisplayName, Help: f.Help, Required: f.Required,
			})
		}
		out.Providers = append(out.Providers, entry)
	}
	return out
}

var datasourceInterfaceEnum = map[connector.Interface]gen.DatasourceConnectorInterface{
	connector.InterfaceFiles:    gen.DatasourceConnectorInterface_DATASOURCE_CONNECTOR_INTERFACE_FILES,
	connector.InterfacePages:    gen.DatasourceConnectorInterface_DATASOURCE_CONNECTOR_INTERFACE_PAGES,
	connector.InterfaceRecords:  gen.DatasourceConnectorInterface_DATASOURCE_CONNECTOR_INTERFACE_RECORDS,
	connector.InterfaceMessages: gen.DatasourceConnectorInterface_DATASOURCE_CONNECTOR_INTERFACE_MESSAGES,
	connector.InterfaceEvents:   gen.DatasourceConnectorInterface_DATASOURCE_CONNECTOR_INTERFACE_EVENTS,
}

var datasourceCredentialModeEnum = map[connector.CredentialMode]gen.DatasourceCredentialMode{
	connector.CredentialNone:         gen.DatasourceCredentialMode_DATASOURCE_CREDENTIAL_MODE_NONE,
	connector.CredentialOrgApp:       gen.DatasourceCredentialMode_DATASOURCE_CREDENTIAL_MODE_ORG_APP,
	connector.CredentialUserOAuth:    gen.DatasourceCredentialMode_DATASOURCE_CREDENTIAL_MODE_USER_OAUTH,
	connector.CredentialStaticSecret: gen.DatasourceCredentialMode_DATASOURCE_CREDENTIAL_MODE_STATIC_SECRET,
}

var datasourceReadersModelEnum = map[connector.ReadersModel]gen.DatasourceReadersModel{
	connector.ReadersSourceScoped: gen.DatasourceReadersModel_DATASOURCE_READERS_MODEL_SOURCE_SCOPED,
	connector.ReadersTranslated:   gen.DatasourceReadersModel_DATASOURCE_READERS_MODEL_TRANSLATED,
}

// datasourceProviderEnum maps a connector's registry key onto the wire's
// provider enum.
var datasourceProviderEnum = map[string]gen.DatasourceProvider{
	business.DatasourceProviderGitHub:  gen.DatasourceProvider_DATASOURCE_PROVIDER_GITHUB,
	business.DatasourceProviderAPI:     gen.DatasourceProvider_DATASOURCE_PROVIDER_API,
	business.DatasourceProviderCrawler: gen.DatasourceProvider_DATASOURCE_PROVIDER_CRAWLER,
	business.DatasourceProviderUpload:  gen.DatasourceProvider_DATASOURCE_PROVIDER_UPLOAD,
}

func datasourceStatusToProto(status string) gen.DatasourceStatus {
	switch status {
	case business.DatasourceStatusActive:
		return gen.DatasourceStatus_DATASOURCE_STATUS_ACTIVE
	case business.DatasourceStatusPaused:
		return gen.DatasourceStatus_DATASOURCE_STATUS_PAUSED
	case business.DatasourceStatusDegraded:
		return gen.DatasourceStatus_DATASOURCE_STATUS_DEGRADED
	default:
		return gen.DatasourceStatus_DATASOURCE_STATUS_UNSPECIFIED
	}
}

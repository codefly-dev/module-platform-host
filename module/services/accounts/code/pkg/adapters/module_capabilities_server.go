package adapters

import (
	"context"
	"errors"
	"io"
	"time"

	"accounts/pkg/business"
	gen "accounts/pkg/gen/saas/accounts/v1"
	jobsv1 "accounts/pkg/gen/saas/jobs/v1"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// ModuleCapabilitiesServer serves the module-facing capability surface (issue
// #463) on the accounts internal listener. It authenticates the caller from the
// forwarded Work Context and delegates every capability to the shared
// business.Service, which enforces the per-principal grant.
type ModuleCapabilitiesServer struct {
	gen.UnsafeModuleCapabilitiesServiceServer
}

// moduleCapabilitiesSingleton is shared between the raw-gRPC internal listener
// and the Connect listener, mirroring the other cross-protocol singletons.
var moduleCapabilitiesSingleton = &ModuleCapabilitiesServer{}

// ModuleCapabilitiesSingleton returns the shared server instance.
func ModuleCapabilitiesSingleton() *ModuleCapabilitiesServer { return moduleCapabilitiesSingleton }

// moduleCaller resolves the authenticated module service principal from the Work
// Context the caller forwards. The identity is taken from the signed capability
// rather than from request metadata, so a caller that reaches this listener
// cannot name a principal it was never issued.
func moduleCaller(ctx context.Context) (business.ModuleCaller, error) {
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return business.ModuleCaller{}, status.Error(codes.Unauthenticated, "module work context required")
	}
	values := md.Get(workContextHeader)
	if len(values) != 1 || values[0] == "" {
		return business.ModuleCaller{}, status.Error(codes.Unauthenticated, "exactly one module work context required")
	}
	return WorkContextSingleton().VerifyModuleWorkContext(ctx, values[0])
}

// moduleIdentityError maps a failure to prove a module's identity onto the
// mint's answer, or returns nil for any other error.
//
// Two answers and never a third. A VERDICT — the token was reviewed and refused,
// it is another workload's, the pod runs an unapproved build, the prefix names
// no declared principal — is `denied` with a fixed message, so a caller probing
// the mint cannot tell which check it failed; the cause is logged by the
// business layer. The host NOT KNOWING — the API server unreachable, no
// execution reviewer wired, a container not yet reporting an image — is
// Unavailable: nothing was decided, and a retry may succeed.
func moduleIdentityError(err error, denied codes.Code, message string) error {
	switch {
	case errors.Is(err, business.ErrExecutionUnbound):
		return status.Error(codes.Unavailable,
			"the host could not establish what the caller is running, so nothing was minted")
	case errors.Is(err, business.ErrModuleIdentityDenied):
		return status.Error(denied, message)
	}
	return nil
}

// MintModuleWorkContext issues that Work Context. It takes none itself — this
// is where a module obtains its identity — so it authenticates with the pod's
// projected ServiceAccount token: accounts reviews it, reads the pod it names
// and holds the image that pod is running against the build the principal's
// authority document approves. The principal is derived from the prefix, which
// the token must back.
func (s *ModuleCapabilitiesServer) MintModuleWorkContext(ctx context.Context, req *gen.ModuleMintWorkContextRequest) (*gen.ModuleMintWorkContextResponse, error) {
	ctx, releaseAuthority, fenceErr := service.BeginModuleAuthorityUse(ctx)
	if fenceErr != nil {
		return nil, fenceErr
	}
	defer releaseAuthority()

	if err := Validate(req); err != nil {
		return nil, err
	}
	var authority business.ModuleWorkContextAuthority
	var err error
	if req.GetQueue() != "" {
		if req.GetOrganizationId() != "" {
			return nil, status.Error(codes.InvalidArgument, "queue and organization are mutually exclusive")
		}
		authority, err = service.ModuleAuthorizeQueueWorkContext(ctx, req.GetPrefix(), req.GetServiceAccountToken(), req.GetQueue())
		if errors.Is(err, business.ErrModuleQueueIdle) {
			return &gen.ModuleMintWorkContextResponse{QueueIdle: true, AssignedQueue: req.GetQueue()}, nil
		}
	} else {
		authority, err = service.ModuleAuthorizeWorkContext(ctx, req.GetPrefix(), req.GetServiceAccountToken(), req.GetOrganizationId())
	}
	if err != nil {
		if mapped := moduleIdentityError(err, codes.PermissionDenied, "module work context denied"); mapped != nil {
			return nil, mapped
		}
		return nil, err
	}
	// The declared tenant is checked against the database before anything is
	// signed. Everything upstream validates its *form* only, and the capability
	// seals the tenant, so an id that names no organization would mint cleanly
	// and then bind every call to a tenant that is not there — silently, since
	// the audit and event tables carry no foreign key to organizations. Fail
	// closed here instead: a module cannot act on a tenant that does not exist.
	if err := service.VerifyModuleTenant(ctx, authority); err != nil {
		if errors.Is(err, business.ErrModuleTenantUnknown) {
			return nil, status.Error(codes.FailedPrecondition, err.Error())
		}
		return nil, err
	}
	// The signer lives on the Work Context authority, which owns this cluster's
	// signing key; this RPC lives here so the gateway can broker it from the same
	// minimal-import proto as the other module mints.
	token, signed, err := WorkContextSingleton().StartModuleTask(ctx, authority)
	if err != nil {
		if errors.Is(err, ErrWorkContextAuthorityUnconfigured) {
			return nil, status.Error(codes.FailedPrecondition, err.Error())
		}
		return nil, mapWorkContextError(ctx, err)
	}
	// The record is written only once the capability exists, and the capability is
	// withheld when the record cannot be committed.
	if err := service.RecordModuleWorkContextMint(ctx, req.GetPrefix(), authority); err != nil {
		return nil, err
	}
	if err := service.FenceModuleMint(ctx, authority); err != nil {
		return nil, err
	}
	return &gen.ModuleMintWorkContextResponse{
		Token:         token,
		ExpiresAt:     timestamppb.New(time.Unix(signed.GetExpiresAtUnix(), 0).UTC()),
		PrincipalId:   authority.PrincipalID,
		Tenant:        authority.Tenant,
		AssignedQueue: req.GetQueue(),
	}, nil
}

// MintModuleOperationContext issues, with no person present, a Work Context
// addressed to one of the calling module's installed operation audiences — the
// capability background work uses to call another module's service. It
// authenticates exactly like MintModuleWorkContext, then the business layer
// decides from deployment policy alone which audience and scopes the named
// binding yields; the caller supplies neither.
//
// Codes: Unauthenticated when the module's identity is not proven (unknown
// prefix, a token refused or for another workload, an unapproved build);
// Unavailable when the host could not establish the caller's execution;
// PermissionDenied when the proven module names a binding it may not mint
// headless; FailedPrecondition when the declared tenant is missing or the
// issuer is unconfigured.
func (s *ModuleCapabilitiesServer) MintModuleOperationContext(ctx context.Context, req *gen.ModuleMintOperationContextRequest) (*gen.ModuleMintOperationContextResponse, error) {
	ctx, releaseAuthority, fenceErr := service.BeginModuleAuthorityUse(ctx)
	if fenceErr != nil {
		return nil, fenceErr
	}
	defer releaseAuthority()

	if err := Validate(req); err != nil {
		return nil, err
	}
	authority, err := service.ModuleAuthorizeOperationContext(ctx, req.GetPrefix(), req.GetServiceAccountToken(), req.GetBinding(), req.GetOrganizationId())
	if err != nil {
		if mapped := moduleIdentityError(err, codes.Unauthenticated, "module operation context denied"); mapped != nil {
			return nil, mapped
		}
		if errors.Is(err, business.ErrModuleOperationContextRefused) {
			return nil, status.Error(codes.PermissionDenied, "operation binding is not mintable without a person present")
		}
		return nil, err
	}
	// The same tenant existence check MintModuleWorkContext runs: the capability
	// seals the tenant, and nothing downstream would notice one that is not there.
	if err := service.VerifyModuleTenant(ctx, authority.ModuleWorkContextAuthority); err != nil {
		if errors.Is(err, business.ErrModuleTenantUnknown) {
			return nil, status.Error(codes.FailedPrecondition, err.Error())
		}
		return nil, err
	}
	token, signed, err := WorkContextSingleton().StartModuleOperationTask(ctx, authority)
	if err != nil {
		if errors.Is(err, ErrWorkContextAuthorityUnconfigured) {
			return nil, status.Error(codes.FailedPrecondition, err.Error())
		}
		return nil, mapWorkContextError(ctx, err)
	}
	// Written once the capability exists; withheld when it cannot be committed.
	if err := service.RecordModuleOperationContextMint(ctx, req.GetPrefix(), authority); err != nil {
		return nil, err
	}
	if err := service.FenceModuleMint(ctx, authority.ModuleWorkContextAuthority); err != nil {
		return nil, err
	}
	return &gen.ModuleMintOperationContextResponse{
		Token:       token,
		ExpiresAt:   timestamppb.New(time.Unix(signed.GetExpiresAtUnix(), 0).UTC()),
		PrincipalId: authority.PrincipalID,
		Tenant:      authority.Tenant,
		Audience:    authority.Audience,
		Binding:     authority.BindingID,
	}, nil
}

func (s *ModuleCapabilitiesServer) EnqueueJob(ctx context.Context, req *gen.ModuleEnqueueJobRequest) (*gen.ModuleEnqueueJobResponse, error) {
	ctx, releaseAuthority, fenceErr := service.BeginModuleAuthorityUse(ctx)
	if fenceErr != nil {
		return nil, fenceErr
	}
	defer releaseAuthority()

	if err := Validate(req); err != nil {
		return nil, err
	}
	caller, err := moduleCaller(ctx)
	if err != nil {
		return nil, err
	}
	resp, err := service.ModuleEnqueueJob(ctx, caller, req.GetTenant(), &jobsv1.EnqueueJobRequest{Job: req.GetJob()})
	if err != nil {
		return nil, err
	}
	return &gen.ModuleEnqueueJobResponse{JobId: resp.GetJobId(), Disposition: resp.GetDisposition()}, nil
}

func (s *ModuleCapabilitiesServer) ClaimJobs(ctx context.Context, req *gen.ModuleClaimJobsRequest) (*gen.ModuleClaimJobsResponse, error) {
	ctx, releaseAuthority, fenceErr := service.BeginModuleAuthorityUse(ctx)
	if fenceErr != nil {
		return nil, fenceErr
	}
	defer releaseAuthority()

	if err := Validate(req); err != nil {
		return nil, err
	}
	caller, err := moduleCaller(ctx)
	if err != nil {
		return nil, err
	}
	resp, err := service.ModuleClaimJobs(ctx, caller, &jobsv1.ClaimJobsRequest{
		Queue:         req.GetQueue(),
		WorkerId:      req.GetWorkerId(),
		Limit:         req.GetLimit(),
		LeaseDuration: req.GetLeaseDuration(),
	})
	if err != nil {
		return nil, err
	}
	return &gen.ModuleClaimJobsResponse{Jobs: resp.GetJobs()}, nil
}

func (s *ModuleCapabilitiesServer) HeartbeatJob(ctx context.Context, req *gen.ModuleHeartbeatJobRequest) (*gen.ModuleHeartbeatJobResponse, error) {
	ctx, releaseAuthority, fenceErr := service.BeginModuleAuthorityUse(ctx)
	if fenceErr != nil {
		return nil, fenceErr
	}
	defer releaseAuthority()

	if err := Validate(req); err != nil {
		return nil, err
	}
	caller, err := moduleCaller(ctx)
	if err != nil {
		return nil, err
	}
	resp, err := service.ModuleHeartbeatJob(ctx, caller, &jobsv1.HeartbeatJobRequest{Lease: req.GetLease(), Extension: req.GetExtension()})
	if err != nil {
		return nil, err
	}
	return &gen.ModuleHeartbeatJobResponse{Lease: resp.GetLease()}, nil
}

func (s *ModuleCapabilitiesServer) AckJob(ctx context.Context, req *gen.ModuleAckJobRequest) (*emptypb.Empty, error) {
	ctx, releaseAuthority, fenceErr := service.BeginModuleAuthorityUse(ctx)
	if fenceErr != nil {
		return nil, fenceErr
	}
	defer releaseAuthority()

	if err := Validate(req); err != nil {
		return nil, err
	}
	caller, err := moduleCaller(ctx)
	if err != nil {
		return nil, err
	}
	if err := service.ModuleAckJob(ctx, caller, req.GetLease(), req.GetExecutionKind(), req.GetExecutionId()); err != nil {
		return nil, err
	}
	return &emptypb.Empty{}, nil
}

func (s *ModuleCapabilitiesServer) NackJob(ctx context.Context, req *gen.ModuleNackJobRequest) (*emptypb.Empty, error) {
	ctx, releaseAuthority, fenceErr := service.BeginModuleAuthorityUse(ctx)
	if fenceErr != nil {
		return nil, fenceErr
	}
	defer releaseAuthority()

	if err := Validate(req); err != nil {
		return nil, err
	}
	caller, err := moduleCaller(ctx)
	if err != nil {
		return nil, err
	}
	if err := service.ModuleNackJob(ctx, caller, req.GetLease(), req.GetFailure(), req.GetRetryable(), req.GetRetryAt()); err != nil {
		return nil, err
	}
	return &emptypb.Empty{}, nil
}

// NotifyOrgAdmins returns only whether any administrator received the
// notification: the recipients stay the host's.
func (s *ModuleCapabilitiesServer) NotifyOrgAdmins(ctx context.Context, req *gen.ModuleNotifyOrgAdminsRequest) (*gen.ModuleNotifyOrgAdminsResponse, error) {
	ctx, releaseAuthority, fenceErr := service.BeginModuleAuthorityUse(ctx)
	if fenceErr != nil {
		return nil, fenceErr
	}
	defer releaseAuthority()

	if err := Validate(req); err != nil {
		return nil, err
	}
	caller, err := moduleCaller(ctx)
	if err != nil {
		return nil, err
	}
	delivered, err := service.ModuleNotifyOrgAdmins(ctx, caller, business.ModuleNotifyOrgAdminsInput{
		Tenant:         req.GetTenant(),
		Title:          req.GetTitle(),
		Body:           req.GetBody(),
		Type:           req.GetType(),
		ActionURL:      req.GetActionUrl(),
		Category:       req.GetCategory(),
		IdempotencyKey: req.GetIdempotencyKey(),
	})
	if err != nil {
		return nil, err
	}
	return &gen.ModuleNotifyOrgAdminsResponse{Delivered: delivered}, nil
}

func (s *ModuleCapabilitiesServer) NotifyUser(ctx context.Context, req *gen.ModuleNotifyUserRequest) (*gen.ModuleNotifyUserResponse, error) {
	ctx, releaseAuthority, fenceErr := service.BeginModuleAuthorityUse(ctx)
	if fenceErr != nil {
		return nil, fenceErr
	}
	defer releaseAuthority()

	if err := Validate(req); err != nil {
		return nil, err
	}
	caller, err := moduleCaller(ctx)
	if err != nil {
		return nil, err
	}
	result, err := service.ModuleNotifyUser(ctx, caller, business.ModuleNotifyUserInput{
		Tenant:         req.GetTenant(),
		UserID:         req.GetUserId(),
		Title:          req.GetTitle(),
		Body:           req.GetBody(),
		Type:           req.GetType(),
		ActionURL:      req.GetActionUrl(),
		Category:       req.GetCategory(),
		IdempotencyKey: req.GetIdempotencyKey(),
	})
	if err != nil {
		return nil, err
	}
	return &gen.ModuleNotifyUserResponse{NotificationId: result.NotificationID, Delivered: result.Delivered}, nil
}

func (s *ModuleCapabilitiesServer) RequestApproval(ctx context.Context, req *gen.ModuleRequestApprovalRequest) (*gen.ModuleRequestApprovalResponse, error) {
	ctx, releaseAuthority, fenceErr := service.BeginModuleAuthorityUse(ctx)
	if fenceErr != nil {
		return nil, fenceErr
	}
	defer releaseAuthority()

	if err := Validate(req); err != nil {
		return nil, err
	}
	caller, err := moduleCaller(ctx)
	if err != nil {
		return nil, err
	}
	resume := req.GetResumeRef()
	id, err := service.ModuleRequestApproval(ctx, caller, business.ModuleRequestApprovalInput{
		Tenant:        req.GetTenant(),
		Resource:      req.GetResource(),
		Action:        req.GetAction(),
		Subject:       structToMap(req.GetSubject()),
		RequestedBy:   req.GetRequestedBy(),
		Quorum:        int(req.GetPolicy().GetQuorum()),
		ApproverSet:   req.GetPolicy().GetApproverSet(),
		AllowSelf:     req.GetPolicy().GetAllowSelf(),
		ResumeQueue:   resume.GetQueue(),
		ResumeTopic:   resume.GetTopic(),
		ResumePayload: structToMap(resume.GetPayload()),
		ExpiresAt:     timePtr(req.GetExpiresAt()),
		EscalateAt:    timePtr(req.GetEscalateAt()),
	})
	if err != nil {
		return nil, err
	}
	return &gen.ModuleRequestApprovalResponse{ApprovalId: id}, nil
}

func (s *ModuleCapabilitiesServer) GetApproval(ctx context.Context, req *gen.ModuleGetApprovalRequest) (*gen.ModuleApproval, error) {
	ctx, releaseAuthority, fenceErr := service.BeginModuleAuthorityUse(ctx)
	if fenceErr != nil {
		return nil, fenceErr
	}
	defer releaseAuthority()

	if err := Validate(req); err != nil {
		return nil, err
	}
	caller, err := moduleCaller(ctx)
	if err != nil {
		return nil, err
	}
	approval, err := service.ModuleGetApproval(ctx, caller, req.GetTenant(), req.GetApprovalId())
	if err != nil {
		return nil, err
	}
	return moduleApprovalProto(approval), nil
}

func (s *ModuleCapabilitiesServer) CancelApproval(ctx context.Context, req *gen.ModuleCancelApprovalRequest) (*emptypb.Empty, error) {
	ctx, releaseAuthority, fenceErr := service.BeginModuleAuthorityUse(ctx)
	if fenceErr != nil {
		return nil, fenceErr
	}
	defer releaseAuthority()

	if err := Validate(req); err != nil {
		return nil, err
	}
	caller, err := moduleCaller(ctx)
	if err != nil {
		return nil, err
	}
	if err := service.ModuleCancelApproval(ctx, caller, req.GetTenant(), req.GetApprovalId(), req.GetReason()); err != nil {
		return nil, err
	}
	return &emptypb.Empty{}, nil
}

// moduleAuditFieldKinds maps the wire kind of a declared field to the audit
// registry's field kind. UNSPECIFIED has no entry: the request validator refuses
// it, and a kind missing here is refused by the registry's own kind check.
var moduleAuditFieldKinds = map[gen.ModuleAuditFieldKind]business.FieldKind{
	gen.ModuleAuditFieldKind_MODULE_AUDIT_FIELD_KIND_STRING:       business.FieldString,
	gen.ModuleAuditFieldKind_MODULE_AUDIT_FIELD_KIND_UUID:         business.FieldUUID,
	gen.ModuleAuditFieldKind_MODULE_AUDIT_FIELD_KIND_INT:          business.FieldInt,
	gen.ModuleAuditFieldKind_MODULE_AUDIT_FIELD_KIND_NUMBER:       business.FieldNumber,
	gen.ModuleAuditFieldKind_MODULE_AUDIT_FIELD_KIND_BOOL:         business.FieldBool,
	gen.ModuleAuditFieldKind_MODULE_AUDIT_FIELD_KIND_ENUM:         business.FieldEnum,
	gen.ModuleAuditFieldKind_MODULE_AUDIT_FIELD_KIND_STRING_ARRAY: business.FieldStringArray,
}

// moduleAuditVisibilities maps the wire visibility of a declared type to the
// registry's. UNSPECIFIED has no entry and yields the empty string, which the
// registry resolves to its default (tenant) — the same reading a manifest
// declaration that omits `visibility` gets, so a module and a solution that say
// nothing say the same thing.
var moduleAuditVisibilities = map[gen.ModuleAuditEventVisibility]string{
	gen.ModuleAuditEventVisibility_MODULE_AUDIT_EVENT_VISIBILITY_TENANT:   business.AuditVisibilityTenant,
	gen.ModuleAuditEventVisibility_MODULE_AUDIT_EVENT_VISIBILITY_EXTERNAL: business.AuditVisibilityExternal,
}

// moduleAuditDeclarations converts the wire declarations to the registry's
// declaration shape, the one a solution's manifest is decoded into as well.
func moduleAuditDeclarations(types []*gen.ModuleAuditEventTypeDeclaration) []business.AuditEventTypeDeclaration {
	out := make([]business.AuditEventTypeDeclaration, 0, len(types))
	for _, t := range types {
		declaration := business.AuditEventTypeDeclaration{
			Type:        t.GetType(),
			Description: t.GetDescription(),
			Visibility:  moduleAuditVisibilities[t.GetVisibility()],
		}
		for _, f := range t.GetFields() {
			field := business.AuditFieldDeclaration{
				Name: f.GetName(),
				Kind: string(moduleAuditFieldKinds[f.GetKind()]),
				PII:  f.GetPii(),
			}
			if len(f.GetValues()) > 0 {
				field.Values = append([]string(nil), f.GetValues()...)
			}
			declaration.Fields = append(declaration.Fields, field)
		}
		out = append(out, declaration)
	}
	return out
}

func (s *ModuleCapabilitiesServer) DeclareAuditEventTypes(ctx context.Context, req *gen.ModuleDeclareAuditEventTypesRequest) (*gen.ModuleDeclareAuditEventTypesResponse, error) {
	ctx, releaseAuthority, fenceErr := service.BeginModuleAuthorityUse(ctx)
	if fenceErr != nil {
		return nil, fenceErr
	}
	defer releaseAuthority()

	if err := Validate(req); err != nil {
		return nil, err
	}
	caller, err := moduleCaller(ctx)
	if err != nil {
		return nil, err
	}
	admitted, takenOver, err := service.ModuleDeclareAuditEventTypes(ctx, caller, req.GetPrefix(), moduleAuditDeclarations(req.GetTypes()))
	if err != nil {
		return nil, err
	}
	resp := &gen.ModuleDeclareAuditEventTypesResponse{NamespacesTakenOver: takenOver}
	for _, t := range admitted {
		resp.AdmittedTypes = append(resp.AdmittedTypes, string(t))
	}
	return resp, nil
}

func (s *ModuleCapabilitiesServer) EmitAuditEvent(ctx context.Context, req *gen.ModuleEmitAuditEventRequest) (*emptypb.Empty, error) {
	ctx, releaseAuthority, fenceErr := service.BeginModuleAuthorityUse(ctx)
	if fenceErr != nil {
		return nil, fenceErr
	}
	defer releaseAuthority()

	if err := Validate(req); err != nil {
		return nil, err
	}
	caller, err := moduleCaller(ctx)
	if err != nil {
		return nil, err
	}
	if err := service.ModuleEmitAuditEvent(ctx, caller,
		req.GetTenant(), req.GetEventType(), req.GetActor(), req.GetSolution(), req.GetEntryId(), req.GetIdempotencyKey(), req.GetFields()); err != nil {
		return nil, err
	}
	return &emptypb.Empty{}, nil
}

func (s *ModuleCapabilitiesServer) ListSubjectVisibility(ctx context.Context, req *gen.ModuleListSubjectVisibilityRequest) (*gen.ModuleListSubjectVisibilityResponse, error) {
	ctx, releaseAuthority, fenceErr := service.BeginModuleAuthorityUse(ctx)
	if fenceErr != nil {
		return nil, fenceErr
	}
	defer releaseAuthority()

	if err := Validate(req); err != nil {
		return nil, err
	}
	caller, err := moduleCaller(ctx)
	if err != nil {
		return nil, err
	}
	grants, err := service.ModuleListSubjectVisibility(ctx, caller, req.GetTenant(), req.GetViewerSubjectId())
	if err != nil {
		return nil, err
	}
	out := make([]*gen.SubjectVisibilityGrant, 0, len(grants))
	for _, grant := range grants {
		entry := &gen.SubjectVisibilityGrant{VisibleSubjectId: grant.VisibleSubjectID}
		if !grant.ExpiresAt.IsZero() {
			entry.ExpiresAt = timestamppb.New(grant.ExpiresAt)
		}
		out = append(out, entry)
	}
	return &gen.ModuleListSubjectVisibilityResponse{Grants: out}, nil
}

// FetchDatasourceBlob streams one datasource blob to the module. The blob is
// buffered whole in the business layer (it is already capped there), so this
// handler's only job is to slice it into bounded wire frames.
func (s *ModuleCapabilitiesServer) FetchDatasourceBlob(req *gen.FetchDatasourceBlobRequest, stream grpc.ServerStreamingServer[gen.FetchDatasourceBlobChunk]) error {
	ctx, releaseAuthority, fenceErr := service.BeginModuleAuthorityUse(stream.Context())
	if fenceErr != nil {
		return fenceErr
	}
	defer releaseAuthority()
	return streamDatasourceBlob(ctx, req, stream)
}

// datasourceBlobChunkBytes bounds each streamed frame. It sits well under the
// gRPC 4 MiB default message limit so a max-size blob streams in bounded frames
// rather than one oversized message the receiver would reject.
const datasourceBlobChunkBytes = 256 * 1024

// datasourceBlobSender is the send half both the gRPC and Connect server streams
// satisfy, so one implementation frames the blob for both transports.
type datasourceBlobSender interface {
	Send(*gen.FetchDatasourceBlobChunk) error
}

// streamDatasourceBlob resolves one datasource blob and writes it to stream in
// bounded frames. Every frame repeats the total size and content type so the
// receiver can size its buffer and label the content from the first frame; an
// empty blob still yields exactly one frame so that metadata always arrives.
func streamDatasourceBlob(ctx context.Context, req *gen.FetchDatasourceBlobRequest, stream datasourceBlobSender) error {
	ctx, releaseAuthority, fenceErr := service.BeginModuleAuthorityUse(ctx)
	if fenceErr != nil {
		return fenceErr
	}
	defer releaseAuthority()

	if err := Validate(req); err != nil {
		return err
	}
	caller, err := moduleCaller(ctx)
	if err != nil {
		return err
	}
	content, contentType, err := service.ModuleFetchDatasourceBlob(ctx, caller, req.GetSourceId(), req.GetBlobSha())
	if err != nil {
		return err
	}
	return writeDatasourceBlobFrames(content, contentType, stream)
}

// writeDatasourceBlobFrames slices content into bounded wire frames, each
// repeating the total size and content type so the receiver can size its buffer
// and label the content from the first frame. An empty blob still yields exactly
// one frame so that metadata always arrives, and content whose length is an
// exact multiple of the frame size yields no trailing empty frame.
func writeDatasourceBlobFrames(content []byte, contentType string, stream datasourceBlobSender) error {
	total := int64(len(content))
	for {
		frame := content
		if len(frame) > datasourceBlobChunkBytes {
			frame = frame[:datasourceBlobChunkBytes]
		}
		if err := stream.Send(&gen.FetchDatasourceBlobChunk{
			Data:        frame,
			TotalSize:   total,
			ContentType: contentType,
		}); err != nil {
			return err
		}
		content = content[len(frame):]
		if len(content) == 0 {
			return nil
		}
	}
}

// FetchDatasourceFiles streams a batch of one source's files at one pinned
// version: per file, a header frame carrying its provenance and exact size, then
// bounded data frames. The business layer reads the batch from the source's
// repository mirror in request order, so nothing is buffered beyond one frame.
func (s *ModuleCapabilitiesServer) FetchDatasourceFiles(req *gen.FetchDatasourceFilesRequest, stream grpc.ServerStreamingServer[gen.FetchDatasourceFilesFrame]) error {
	ctx, releaseAuthority, fenceErr := service.BeginModuleAuthorityUse(stream.Context())
	if fenceErr != nil {
		return fenceErr
	}
	defer releaseAuthority()
	return streamDatasourceFiles(ctx, req, stream)
}

// datasourceFilesSender is the send half both the gRPC and Connect server
// streams satisfy.
type datasourceFilesSender interface {
	Send(*gen.FetchDatasourceFilesFrame) error
}

func streamDatasourceFiles(ctx context.Context, req *gen.FetchDatasourceFilesRequest, stream datasourceFilesSender) error {
	ctx, releaseAuthority, fenceErr := service.BeginModuleAuthorityUse(ctx)
	if fenceErr != nil {
		return fenceErr
	}
	defer releaseAuthority()

	if err := Validate(req); err != nil {
		return err
	}
	caller, err := moduleCaller(ctx)
	if err != nil {
		return err
	}
	refs := make([]business.DatasourceFileRequest, 0, len(req.GetFiles()))
	for _, f := range req.GetFiles() {
		refs = append(refs, business.DatasourceFileRequest{ItemID: f.GetItemId(), ItemVersion: f.GetItemVersion()})
	}
	buf := make([]byte, datasourceBlobChunkBytes)
	return service.ModuleFetchDatasourceFiles(ctx, caller, req.GetSourceId(), req.GetVersion(), refs,
		func(file business.DatasourceFile, content io.Reader) error {
			header := &gen.DatasourceFileHeader{
				Provenance: &gen.DatasourceProvenance{
					SourceId:       file.Provenance.SourceID,
					OrgId:          file.Provenance.OrgID,
					BoundaryNodeId: file.Provenance.BoundaryNodeID,
					Version:        file.Provenance.Version,
					ItemId:         file.Provenance.ItemID,
					ItemVersion:    file.Provenance.ItemVersion,
				},
				Path:        file.Path,
				ContentType: file.ContentType,
				Size:        file.Size,
				// The connector's readers, under the host's source policy.
				Readers: file.Readers,
			}
			if err := stream.Send(&gen.FetchDatasourceFilesFrame{Frame: &gen.FetchDatasourceFilesFrame_Header{Header: header}}); err != nil {
				return err
			}
			for remaining := file.Size; remaining > 0; {
				n := int64(len(buf))
				if remaining < n {
					n = remaining
				}
				if _, err := io.ReadFull(content, buf[:n]); err != nil {
					return err
				}
				// The frame owns its bytes: a sender may hold a message past Send.
				data := append([]byte(nil), buf[:n]...)
				if err := stream.Send(&gen.FetchDatasourceFilesFrame{Frame: &gen.FetchDatasourceFilesFrame_Data{Data: data}}); err != nil {
					return err
				}
				remaining -= n
			}
			return nil
		})
}

func (s *ModuleCapabilitiesServer) PlaceRecord(ctx context.Context, req *gen.ModulePlaceRecordRequest) (*gen.ModulePlaceRecordResponse, error) {
	ctx, releaseAuthority, fenceErr := service.BeginModuleAuthorityUse(ctx)
	if fenceErr != nil {
		return nil, fenceErr
	}
	defer releaseAuthority()

	if err := Validate(req); err != nil {
		return nil, err
	}
	caller, err := moduleCaller(ctx)
	if err != nil {
		return nil, err
	}
	nodeID, err := service.ModulePlaceRecord(ctx, caller, req.GetTenant(), req.GetScopePath(), req.GetKind(), req.GetLabel(), req.GetResourceType(), req.GetResourceId())
	if err != nil {
		return nil, err
	}
	return &gen.ModulePlaceRecordResponse{NodeId: nodeID}, nil
}

func (s *ModuleCapabilitiesServer) PublishEvent(ctx context.Context, req *gen.ModulePublishEventRequest) (*gen.ModulePublishEventResponse, error) {
	ctx, releaseAuthority, fenceErr := service.BeginModuleAuthorityUse(ctx)
	if fenceErr != nil {
		return nil, fenceErr
	}
	defer releaseAuthority()

	if err := Validate(req); err != nil {
		return nil, err
	}
	caller, err := moduleCaller(ctx)
	if err != nil {
		return nil, err
	}
	eventID, err := service.ModulePublishEvent(ctx, caller, req.GetTenant(), req.GetEnvelope())
	if err != nil {
		return nil, err
	}
	return &gen.ModulePublishEventResponse{EventId: eventID}, nil
}

func (s *ModuleCapabilitiesServer) Subscribe(ctx context.Context, req *gen.ModuleSubscribeRequest) (*gen.ModuleSubscribeResponse, error) {
	ctx, releaseAuthority, fenceErr := service.BeginModuleAuthorityUse(ctx)
	if fenceErr != nil {
		return nil, fenceErr
	}
	defer releaseAuthority()

	if err := Validate(req); err != nil {
		return nil, err
	}
	caller, err := moduleCaller(ctx)
	if err != nil {
		return nil, err
	}
	sub, err := service.ModuleSubscribe(ctx, caller, req.GetTypePattern(), req.GetQueue(), deliveryToString(req.GetDelivery()))
	if err != nil {
		return nil, err
	}
	return &gen.ModuleSubscribeResponse{Subscription: moduleSubscriptionProto(sub)}, nil
}

func (s *ModuleCapabilitiesServer) Unsubscribe(ctx context.Context, req *gen.ModuleUnsubscribeRequest) (*emptypb.Empty, error) {
	ctx, releaseAuthority, fenceErr := service.BeginModuleAuthorityUse(ctx)
	if fenceErr != nil {
		return nil, fenceErr
	}
	defer releaseAuthority()

	if err := Validate(req); err != nil {
		return nil, err
	}
	caller, err := moduleCaller(ctx)
	if err != nil {
		return nil, err
	}
	if err := service.ModuleUnsubscribe(ctx, caller, req.GetSubscriptionId()); err != nil {
		return nil, err
	}
	return &emptypb.Empty{}, nil
}

func (s *ModuleCapabilitiesServer) ListSubscriptions(ctx context.Context, req *gen.ModuleListSubscriptionsRequest) (*gen.ModuleListSubscriptionsResponse, error) {
	ctx, releaseAuthority, fenceErr := service.BeginModuleAuthorityUse(ctx)
	if fenceErr != nil {
		return nil, fenceErr
	}
	defer releaseAuthority()

	if err := Validate(req); err != nil {
		return nil, err
	}
	caller, err := moduleCaller(ctx)
	if err != nil {
		return nil, err
	}
	subs, err := service.ModuleListSubscriptions(ctx, caller)
	if err != nil {
		return nil, err
	}
	out := make([]*gen.ModuleSubscription, 0, len(subs))
	for _, sub := range subs {
		out = append(out, moduleSubscriptionProto(sub))
	}
	return &gen.ModuleListSubscriptionsResponse{Subscriptions: out}, nil
}

func (s *ModuleCapabilitiesServer) ReplayEvents(ctx context.Context, req *gen.ModuleReplayEventsRequest) (*gen.ModuleReplayEventsResponse, error) {
	ctx, releaseAuthority, fenceErr := service.BeginModuleAuthorityUse(ctx)
	if fenceErr != nil {
		return nil, fenceErr
	}
	defer releaseAuthority()

	if err := Validate(req); err != nil {
		return nil, err
	}
	caller, err := moduleCaller(ctx)
	if err != nil {
		return nil, err
	}
	var since time.Time
	if req.GetSince() != nil {
		since = req.GetSince().AsTime()
	}
	redelivered, err := service.ModuleReplayEvents(ctx, caller, req.GetTenant(), req.GetType(), since)
	if err != nil {
		return nil, err
	}
	return &gen.ModuleReplayEventsResponse{Redelivered: int32(redelivered)}, nil
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

// deliveryToString narrows the wire enum to the business/DB spelling; an
// unspecified delivery is left empty so the Store applies its 'unordered'
// default.
func deliveryToString(d gen.EventDelivery) string {
	switch d {
	case gen.EventDelivery_EVENT_DELIVERY_ORDERED:
		return "ordered"
	case gen.EventDelivery_EVENT_DELIVERY_UNORDERED:
		return "unordered"
	default:
		return ""
	}
}

// deliveryToProto is the inverse of deliveryToString for outbound subscriptions.
func deliveryToProto(s string) gen.EventDelivery {
	switch s {
	case "ordered":
		return gen.EventDelivery_EVENT_DELIVERY_ORDERED
	case "unordered":
		return gen.EventDelivery_EVENT_DELIVERY_UNORDERED
	default:
		return gen.EventDelivery_EVENT_DELIVERY_UNSPECIFIED
	}
}

func moduleSubscriptionProto(sub *business.EventSubscription) *gen.ModuleSubscription {
	if sub == nil {
		return nil
	}
	return &gen.ModuleSubscription{
		Id:                    sub.ID,
		SubscriberPrincipalId: sub.SubscriberPrincipalID,
		TypePattern:           sub.TypePattern,
		Queue:                 sub.Queue,
		Delivery:              deliveryToProto(sub.Delivery),
		CreatedAt:             timestamppb.New(sub.CreatedAt),
	}
}

func structToMap(s *structpb.Struct) map[string]any {
	if s == nil {
		return nil
	}
	return s.AsMap()
}

func mapToStruct(m map[string]any) *structpb.Struct {
	if m == nil {
		return nil
	}
	s, err := structpb.NewStruct(m)
	if err != nil {
		return nil
	}
	return s
}

func timePtr(t *timestamppb.Timestamp) *time.Time {
	if t == nil {
		return nil
	}
	v := t.AsTime()
	return &v
}

func timeProto(t *time.Time) *timestamppb.Timestamp {
	if t == nil {
		return nil
	}
	return timestamppb.New(*t)
}

func moduleApprovalProto(a *business.ApprovalRequest) *gen.ModuleApproval {
	if a == nil {
		return nil
	}
	return &gen.ModuleApproval{
		Id:          a.ID,
		Tenant:      a.OrgID,
		Resource:    a.Resource,
		Action:      a.Action,
		Subject:     mapToStruct(a.Subject),
		RequestedBy: a.RequestedBy,
		Quorum:      uint32(a.Quorum),
		State:       string(a.State),
		ResumeRef: &gen.ModuleResumeRef{
			Queue:   a.ResumeRef.Queue,
			Topic:   a.ResumeRef.Topic,
			Payload: mapToStruct(a.ResumeRef.Payload),
		},
		ExpiresAt:  timeProto(a.ExpiresAt),
		EscalateAt: timeProto(a.EscalateAt),
		CreatedAt:  timestamppb.New(a.CreatedAt),
	}
}

package adapters

// The two optional host interfaces a composed module calls as itself:
// codefly.dev/audit (host.audit.v1) and codefly.dev/notification
// (host.notification.v1). This file adds the wire and the caller: the module
// asking is attested from the workload credential in its request, exactly as
// every other host interface call attests a workload (workload), and a
// credential that proves no module is refused. What is recorded and who is
// told is business.Service's, over this host's audit journal and its in-app
// notifications (business/host_services.go).
//
// Neither is authority: nothing here issues or checks a capability, and the
// ids answered are a journal row's, which no check accepts as a token.

import (
	"context"
	"time"

	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	"github.com/codefly-dev/core/wool"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"accounts/pkg/business"
	auditv1 "accounts/pkg/gen/host/audit/v1"
	notificationv1 "accounts/pkg/gen/host/notification/v1"
)

// HostAuditServer serves host.audit.v1.
type HostAuditServer struct {
	auditv1.UnimplementedAuditServiceServer
}

// HostNotificationServer serves host.notification.v1.
type HostNotificationServer struct {
	notificationv1.UnimplementedNotificationServiceServer
}

// callingModule is the composed module a workload credential proves, and the
// organization its registry entry pins it to ("" when it is shared). A call
// carrying no credential is refused before the reviewer is asked: the
// interface is called by a module, never by a person's session.
//
// These two interfaces admit a module on its workload credential alone: no
// capability is presented, so nothing passes the authority core's
// verification, where the core refuses a module this host does not serve.
// So, once the credential is attested, the core is asked its one question
// (authority.Service.ServedModule) and its refusal is answered as it stands:
// PermissionDenied naming the module and why. This host decides nothing of it
// and keeps no list of its own; a credential that proves no module is refused
// before, and is told nothing of which modules are served.
func callingModule(ctx context.Context, credential string) (module, pinned string, err error) {
	if credential == "" {
		return "", "", status.Error(codes.PermissionDenied, "the call is made by a module, proving it with its workload credential; it carries none")
	}
	w, err := workload(ctx, credential, "actor")
	if err != nil {
		return "", "", refusedUnlessFailed(err)
	}
	core, err := authorityCore()
	if err != nil {
		return "", "", err
	}
	if err := servedStatus(ctx, core.ServedModule(ctx, w.Module)); err != nil {
		return "", "", err
	}
	return w.Module, w.Organization, nil
}

// servedStatus is the answer to a module the core was asked about
// (authority.Service.ServedModule). The core's refusal is answered as it
// stands. Anything else is the store not having answered whether the module
// is composed, which is no refusal and no admission either: the call fails
// closed as Unavailable, the caller asks again, and what the store said is
// logged here and not told to a module.
func servedStatus(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	if _, refused := domain.CodeOf(err); refused {
		return coreStatus(err)
	}
	wool.Get(ctx).In("callingModule").Warn("whether this host serves the calling module could not be read", wool.ErrField(err))
	return status.Error(codes.Unavailable, "whether this host serves the calling module could not be read; ask again")
}

// DeclareEventTypes replaces the calling module's event types.
func (s *HostAuditServer) DeclareEventTypes(ctx context.Context, req *auditv1.DeclareEventTypesRequest) (*auditv1.DeclareEventTypesResponse, error) {
	module, _, err := callingModule(ctx, req.GetActorCredential())
	if err != nil {
		return nil, err
	}
	types := make([]business.HostAuditEventType, 0, len(req.GetTypes()))
	for _, t := range req.GetTypes() {
		types = append(types, business.HostAuditEventType{Name: t.GetName(), Description: t.GetDescription()})
	}
	declared, err := service.DeclareHostAuditEventTypes(ctx, module, types)
	if err != nil {
		return nil, err
	}
	out := &auditv1.DeclareEventTypesResponse{Types: make([]*auditv1.EventType, 0, len(declared))}
	for _, t := range declared {
		out.Types = append(out.Types, &auditv1.EventType{Name: t.Name, Description: t.Description})
	}
	return out, nil
}

// Emit files one event of a declared type.
func (s *HostAuditServer) Emit(ctx context.Context, req *auditv1.EmitRequest) (*auditv1.EmitResponse, error) {
	module, pinned, err := callingModule(ctx, req.GetActorCredential())
	if err != nil {
		return nil, err
	}
	event := business.HostAuditEvent{Organization: req.GetOrganizationId(), Type: req.GetType(), Subject: req.GetSubject(), ActorID: req.GetActorId(),
		Detail: req.GetDetail(), IdempotencyKey: req.GetIdempotencyKey()}
	if at := req.GetOccurredAtUnix(); at != 0 {
		event.OccurredAt = time.Unix(at, 0)
	}
	recorded, err := service.EmitHostAuditEvent(ctx, module, pinned, event)
	if err != nil {
		return nil, err
	}
	return &auditv1.EmitResponse{EventId: recorded.ID, RecordedAtUnix: recorded.RecordedAt.Unix()}, nil
}

func hostNotification(n *notificationv1.Notification) business.HostNotification {
	return business.HostNotification{Title: n.GetTitle(), Body: n.GetBody(), Link: n.GetLink(), IdempotencyKey: n.GetIdempotencyKey()}
}

// NotifyUser tells one member of an organization.
func (s *HostNotificationServer) NotifyUser(ctx context.Context, req *notificationv1.NotifyUserRequest) (*notificationv1.NotifyResponse, error) {
	module, pinned, err := callingModule(ctx, req.GetActorCredential())
	if err != nil {
		return nil, err
	}
	id, err := service.NotifyAsModule(ctx, module, pinned, req.GetOrganizationId(), req.GetPersonId(), false, hostNotification(req.GetNotification()))
	if err != nil {
		return nil, err
	}
	return &notificationv1.NotifyResponse{NotificationId: id}, nil
}

// NotifyOrgAdmins tells an organization's administrators.
func (s *HostNotificationServer) NotifyOrgAdmins(ctx context.Context, req *notificationv1.NotifyOrgAdminsRequest) (*notificationv1.NotifyResponse, error) {
	module, pinned, err := callingModule(ctx, req.GetActorCredential())
	if err != nil {
		return nil, err
	}
	id, err := service.NotifyAsModule(ctx, module, pinned, req.GetOrganizationId(), "", true, hostNotification(req.GetNotification()))
	if err != nil {
		return nil, err
	}
	return &notificationv1.NotifyResponse{NotificationId: id}, nil
}

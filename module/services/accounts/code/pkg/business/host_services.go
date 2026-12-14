package business

// The two optional host interfaces a composed module calls as itself:
// codefly.dev/audit (host.audit.v1) and codefly.dev/notification
// (host.notification.v1). Neither is authority: nothing here issues or checks
// a capability, and no decision of the authority core reads what is kept.
//
// Both ask the host two facts of its own records, as the reference host does:
// that the caller is a composed module (its workload credential, attested by
// the adapter exactly as every other host interface attests a workload) and
// that the module holds an active installation at the organization it names
// (the authority core's own installation record). Everything else is this
// host's existing machinery:
//
//   - an event is one row of the audit journal (audit_events), written by the
//     durable emitter in the organization's transaction, so it is read,
//     exported, retained and delivered to webhooks as every other row is;
//   - a notification is one in-app row per recipient (notifications), made by
//     CreateNotification under the recipient's own category preferences, and
//     the request itself is one row of the audit journal.
//
// The one thing the contract needs that the host did not keep is a module's
// declared set of event types as a set it replaces whole (the registry of
// audit_event_types is additive and operator-bound, by design): that is
// host_audit_event_types (migration 90).

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	gen "accounts/pkg/gen/saas/accounts/v1"
)

// The contract's limits (host/audit/v1/audit.proto, host/notification/v1/notification.proto).
const (
	hostAuditMaxEventTypes       = 64
	hostAuditMaxDescription      = 512
	hostAuditMaxSubject          = 512
	hostAuditMaxDetails          = 16
	hostAuditMaxDetailKey        = 64
	hostAuditMaxDetailValue      = 1024
	hostServiceMaxIdempotencyKey = 128
	hostNotificationMaxTitle     = 200
	hostNotificationMaxBody      = 4000
	hostNotificationMaxLink      = 512
)

var hostAuditEventTypeName = regexp.MustCompile(`^[a-z0-9._-]{1,128}$`)

// HostAuditEventType is one kind of event a module declared it emits.
type HostAuditEventType struct{ Name, Description string }

// HostAuditEvent is one event as the module states it. The host adds who
// emitted it and when it was recorded.
type HostAuditEvent struct {
	Organization, Type, Subject, ActorID, IdempotencyKey string
	Detail                                               map[string]string
	OccurredAt                                           time.Time
}

// HostAuditRecord names an event in the journal.
type HostAuditRecord struct {
	ID         string
	RecordedAt time.Time
}

// HostNotification is what the recipient reads, as the module states it.
type HostNotification struct{ Title, Body, Link, IdempotencyKey string }

// HostAuditEventTypeStore keeps each module's declared event types.
type HostAuditEventTypeStore interface {
	// ReplaceHostAuditEventTypes makes types the module's whole set and
	// reports whether the set changed.
	ReplaceHostAuditEventTypes(ctx context.Context, module string, types []HostAuditEventType) (changed bool, err error)
	// HostAuditEventTypes is the module's set, sorted by name.
	HostAuditEventTypes(ctx context.Context, module string) ([]HostAuditEventType, error)
}

func (s *Service) hostAuditEventTypes() (HostAuditEventTypeStore, error) {
	store, ok := s.store.(HostAuditEventTypeStore)
	if !ok {
		return nil, status.Error(codes.Unavailable, "this host keeps no module event types")
	}
	return store, nil
}

// moduleInstalledAt refuses unless module holds an active installation at
// organization, read from the authority core's installation record: the same
// record every capability for the module is issued from. pinned is the
// organization the module's registry entry pins it to, "" when it is shared.
func (s *Service) moduleInstalledAt(ctx context.Context, module, pinned, organization string) error {
	if organization == "" {
		return status.Error(codes.InvalidArgument, "the call names the organization it is about")
	}
	refused := status.Errorf(codes.PermissionDenied, "%s holds no active installation at %s", module, organization)
	if id, err := uuid.Parse(organization); err != nil || id.String() != organization {
		return refused
	}
	if pinned != "" && pinned != organization {
		return refused
	}
	if _, err := s.AuthorityCore(); err != nil {
		return status.Error(codes.Unavailable, ErrAuthorityCoreUnconfigured.Error())
	}
	store, ok := s.store.(AuthorityCoreStore)
	if !ok {
		return status.Error(codes.Unavailable, ErrAuthorityCoreUnconfigured.Error())
	}
	var installed bool
	if err := store.AuthorityCoreWithConsent(s.moduleConsent).Read(ctx, func(tx authority.Tx) error {
		all, err := tx.Installations(organization)
		if err != nil {
			return err
		}
		installed = slices.ContainsFunc(all, func(i domain.Installation) bool {
			return i.Target == module && i.Organization == organization && i.Status == domain.Active
		})
		return nil
	}); err != nil {
		return status.Errorf(codes.Unavailable, "the installations of %s could not be read", organization)
	}
	if !installed {
		return refused
	}
	return nil
}

// DeclareHostAuditEventTypes makes types the whole set of event types module
// emits, and answers the set as held, sorted by name. A change of the set is
// journalled with the write that makes it; declaring the same set again writes
// and records nothing.
func (s *Service) DeclareHostAuditEventTypes(ctx context.Context, module string, types []HostAuditEventType) ([]HostAuditEventType, error) {
	if len(types) > hostAuditMaxEventTypes {
		return nil, status.Errorf(codes.InvalidArgument, "%s declares %d event types; a module declares at most %d", module, len(types), hostAuditMaxEventTypes)
	}
	seen := map[string]bool{}
	for _, t := range types {
		switch {
		case !hostAuditEventTypeName.MatchString(t.Name):
			return nil, status.Errorf(codes.InvalidArgument, "event type %q: a name is 1 to 128 of a-z, 0-9, '.', '_' and '-'", t.Name)
		case len(t.Description) > hostAuditMaxDescription:
			return nil, status.Errorf(codes.InvalidArgument, "event type %q: its description exceeds %d bytes", t.Name, hostAuditMaxDescription)
		case seen[t.Name]:
			return nil, status.Errorf(codes.InvalidArgument, "event type %q is declared twice", t.Name)
		}
		seen[t.Name] = true
	}
	store, err := s.hostAuditEventTypes()
	if err != nil {
		return nil, err
	}
	declared := slices.Clone(types)
	sort.Slice(declared, func(i, j int) bool { return declared[i].Name < declared[j].Name })
	if err := s.store.WithControlPlane(ctx, func(ctx context.Context) error {
		changed, err := store.ReplaceHostAuditEventTypes(ctx, module, declared)
		if err != nil || !changed {
			return err
		}
		names := make([]string, 0, len(declared))
		for _, t := range declared {
			names = append(names, t.Name)
		}
		return s.emitTx(ctx, ModulePrincipalID(module), ActorTypeSystem, EventModuleAuditTypesDeclared, "module", module, "",
			map[string]any{"prefix": module, "event_types": names})
	}); err != nil {
		return nil, status.Error(codes.Internal, "audit: cannot keep the declared event types")
	}
	return declared, nil
}

// EmitHostAuditEvent files one event of a type module declared in the journal
// of an organization where it is installed. The host records who emitted it
// (the module, as a system actor) and when; the subject, the actor and the
// detail are the module's claim and are recorded as that, in the row's
// payload: the subject and the actor as personal fields an export redacts,
// each detail as one "key=value" entry. With an idempotency
// key the same key answers the event first recorded and records nothing.
func (s *Service) EmitHostAuditEvent(ctx context.Context, module, pinned string, e HostAuditEvent) (HostAuditRecord, error) {
	if err := s.moduleInstalledAt(ctx, module, pinned, e.Organization); err != nil {
		return HostAuditRecord{}, err
	}
	switch {
	case e.Type == "":
		return HostAuditRecord{}, status.Error(codes.InvalidArgument, "an event names its type")
	case len(e.Subject) > hostAuditMaxSubject || len(e.ActorID) > hostAuditMaxSubject || len(e.IdempotencyKey) > hostServiceMaxIdempotencyKey:
		return HostAuditRecord{}, status.Errorf(codes.InvalidArgument, "an event's subject and actor are at most %d bytes and its idempotency key %d", hostAuditMaxSubject, hostServiceMaxIdempotencyKey)
	case len(e.Detail) > hostAuditMaxDetails:
		return HostAuditRecord{}, status.Errorf(codes.InvalidArgument, "an event carries at most %d details, not %d", hostAuditMaxDetails, len(e.Detail))
	}
	detail := make([]string, 0, len(e.Detail))
	for key, value := range e.Detail {
		if key == "" || len(key) > hostAuditMaxDetailKey || len(value) > hostAuditMaxDetailValue {
			return HostAuditRecord{}, status.Errorf(codes.InvalidArgument, "event detail %q: a key is 1 to %d bytes and a value at most %d", key, hostAuditMaxDetailKey, hostAuditMaxDetailValue)
		}
		detail = append(detail, key+"="+value)
	}
	sort.Strings(detail)
	store, err := s.hostAuditEventTypes()
	if err != nil {
		return HostAuditRecord{}, err
	}
	var declared []HostAuditEventType
	if err := s.store.WithControlPlane(ctx, func(ctx context.Context) (err error) {
		declared, err = store.HostAuditEventTypes(ctx, module)
		return err
	}); err != nil {
		return HostAuditRecord{}, status.Error(codes.Internal, "audit: cannot read the declared event types")
	}
	if !slices.ContainsFunc(declared, func(t HostAuditEventType) bool { return t.Name == e.Type }) {
		return HostAuditRecord{}, status.Errorf(codes.NotFound, "event type %q is not one %s declares", e.Type, module)
	}
	now := time.Now().UTC()
	occurred := e.OccurredAt
	if occurred.IsZero() {
		occurred = now
	}
	payload := map[string]any{"module": module, "type": e.Type, "occurred_at": occurred.UTC().Format(time.RFC3339)}
	if e.Subject != "" {
		payload["subject"] = e.Subject
	}
	if e.ActorID != "" {
		payload["actor"] = e.ActorID
	}
	if len(detail) > 0 {
		payload["detail"] = detail
	}
	if e.IdempotencyKey != "" {
		payload["idempotency_key"] = e.IdempotencyKey
	}
	// The subject is the module's, kept as it said it in the payload, where a
	// reader's export redacts it as a personal field. It is also the row's
	// resource id when it is an identifier and not a locator: that column is
	// exported as written and never corrected (opaqueAuditEntryID).
	entry := s.buildAuditEntry(ctx, ModulePrincipalID(module), ActorTypeSystem, EventModuleEventFiled, module, opaqueAuditEntryID(ctx, e.Subject), e.Organization, payload)
	entry.ID, entry.CreatedAt = NewIDString(), now
	entry.IdempotencyKey = hostServiceJournalKey(module, e.IdempotencyKey)
	record := HostAuditRecord{ID: entry.ID, RecordedAt: entry.CreatedAt}
	if err := s.store.WithOrgTx(ctx, e.Organization, func(ctx context.Context) error {
		if err := s.emitEntryTx(ctx, entry); err != nil {
			return err
		}
		if e.IdempotencyKey == "" {
			return nil
		}
		// The journal is the record of what the key names: the row this call
		// wrote, or the one an earlier call did, which the emitter kept.
		first, found, err := s.journalledUnderKey(ctx, e.Organization, EventModuleEventFiled, module, e.IdempotencyKey)
		if err != nil {
			return err
		}
		if !found {
			return fmt.Errorf("the journal holds no event under the key it reserved")
		}
		record = HostAuditRecord{ID: first.ID, RecordedAt: first.CreatedAt}
		return nil
	}); err != nil {
		return HostAuditRecord{}, status.Error(codes.Internal, "audit: the event could not be recorded")
	}
	return record, nil
}

// hostServiceJournalKey is the journal's idempotency key for what module names
// key: the journal's guard is per organization and event type, so the module
// is part of the key and two modules never share one.
func hostServiceJournalKey(module, key string) string {
	if key == "" {
		return ""
	}
	return module + "/" + key
}

// journalledUnderKey reads, in the caller's transaction, the journal row of
// eventType that module filed at organization under key.
func (s *Service) journalledUnderKey(ctx context.Context, organization string, eventType EventType, module, key string) (AuditEntry, bool, error) {
	entries, _, _, err := s.eventReader().QueryAuditLog(ctx, AuditQuery{OrgID: organization, EventType: string(eventType),
		PayloadContains: map[string]any{"module": module, "idempotency_key": key}, PageSize: 1})
	if err != nil || len(entries) == 0 {
		return AuditEntry{}, false, err
	}
	return entries[0], true, nil
}

// HostNotificationRowKey is the idempotency key of the in-app row one
// recipient holds for one notification a module asked for: the row's id is
// derived from it (notificationIDForKey), so delivering the same notification
// to the same recipient again converges on the row it already wrote.
func HostNotificationRowKey(notificationID, recipient string) string {
	return "host.notification/" + notificationID + "/" + recipient
}

// HostNotificationRowID is the id of that row.
func HostNotificationRowID(notificationID, recipient string) string {
	return notificationIDForKey(HostNotificationRowKey(notificationID, recipient))
}

// hostNotificationLink is where a notification's link leads on this host: the
// calling module's own page (/s/<module>), with the module's path as the
// fragment the page reads. The host serves a module's page at one route and
// routes nothing beneath it, so the path within the page is the page's own.
func hostNotificationLink(module, link string) string {
	if link == "" {
		return ""
	}
	return "/s/" + module + "#" + link
}

// NotifyAsModule accepts one notification from module at organization: for
// person when toAdministrators is false, told only when they are a member of
// the organization, otherwise for each of its administrators as of the call.
// It answers the notification's id whoever was told, so it is no membership
// oracle. Each recipient gets one in-app row under their own category
// preferences (a product notice: a recipient who turned those off is not
// written one), and the request is one row of the organization's journal,
// whose id is the notification's. Nothing is sent outside the host: no email,
// message or text.
//
// With an idempotency key, the same key answers the first notification and
// delivers nothing. The rows are written before the journal row that records
// the request, each under an id derived from the notification's, so a call
// that fails between the two is repeated safely: it converges on the rows
// already written and then records the request.
func (s *Service) NotifyAsModule(ctx context.Context, module, pinned, organization, person string, toAdministrators bool, n HostNotification) (string, error) {
	if err := s.moduleInstalledAt(ctx, module, pinned, organization); err != nil {
		return "", err
	}
	switch {
	case n.Title == "" || len(n.Title) > hostNotificationMaxTitle:
		return "", status.Errorf(codes.InvalidArgument, "a notification's title is 1 to %d bytes", hostNotificationMaxTitle)
	case len(n.Body) > hostNotificationMaxBody || len(n.IdempotencyKey) > hostServiceMaxIdempotencyKey:
		return "", status.Errorf(codes.InvalidArgument, "a notification's body is at most %d bytes and its idempotency key %d", hostNotificationMaxBody, hostServiceMaxIdempotencyKey)
	case n.Link != "" && (len(n.Link) > hostNotificationMaxLink || !strings.HasPrefix(n.Link, "/") || strings.ContainsAny(n.Link, " \t\r\n") || !ValidNotificationActionURL(n.Link)):
		return "", status.Errorf(codes.InvalidArgument, "a notification's link is a path on the module's own pages, opening with one \"/\"; %q is not", n.Link)
	}
	id := NewIDString()
	if n.IdempotencyKey != "" {
		var first AuditEntry
		var found bool
		if err := s.store.WithOrgTx(ctx, organization, func(ctx context.Context) (err error) {
			first, found, err = s.journalledUnderKey(ctx, organization, EventModuleNotificationRequested, module, n.IdempotencyKey)
			return err
		}); err != nil {
			return "", status.Error(codes.Internal, "notification: the journal could not be read")
		}
		if found {
			return first.ID, nil
		}
		// The key names the notification before its request is recorded, so
		// a repeat of a call that failed half way writes the same rows.
		id = uuid.NewSHA1(uuid.NameSpaceURL, []byte("saas-starter/host.notification/"+organization+"/"+module+"/"+n.IdempotencyKey)).String()
	}
	recipients, err := s.hostNotificationRecipients(ctx, organization, person, toAdministrators)
	if err != nil {
		return "", err
	}
	delivered := 0
	for _, recipient := range recipients {
		row, err := s.CreateNotification(ctx, CreateNotificationInput{
			UserID: recipient, OrgID: organization, Title: n.Title, Body: n.Body, Type: "info",
			ActionURL: hostNotificationLink(module, n.Link), Category: NotificationCategoryProduct,
			IdempotencyKey: HostNotificationRowKey(id, recipient),
		})
		if errors.Is(err, ErrNotificationIdempotencyConflict) {
			return "", moduleRefusal(codes.FailedPrecondition, ModuleNotificationIdempotencyConflictReason, "idempotency key already used for a different notification")
		}
		if err != nil {
			return "", status.Error(codes.Internal, "notification: a recipient could not be told")
		}
		if row != nil {
			delivered++
		}
	}
	payload := map[string]any{"module": module, "to_administrators": toAdministrators, "recipients": len(recipients), "delivered": delivered}
	if n.IdempotencyKey != "" {
		payload["idempotency_key"] = n.IdempotencyKey
	}
	entry := s.buildAuditEntry(ctx, ModulePrincipalID(module), ActorTypeSystem, EventModuleNotificationRequested, "organization", organization, organization, payload)
	entry.ID = id
	entry.IdempotencyKey = hostServiceJournalKey(module, n.IdempotencyKey)
	if err := s.store.WithOrgTx(ctx, organization, func(ctx context.Context) error { return s.emitEntryTx(ctx, entry) }); err != nil {
		return "", status.Error(codes.Internal, "notification: the request could not be recorded")
	}
	return id, nil
}

// hostNotificationRecipients are the members a notification is addressed to:
// the organization's administrators (its members holding the admin or owner
// role, as NotifyOrgAdmins of the module capability surface resolves them),
// or the one person named when they are a member, and nobody otherwise.
func (s *Service) hostNotificationRecipients(ctx context.Context, organization, person string, toAdministrators bool) ([]string, error) {
	if toAdministrators {
		var members []*gen.OrgMembership
		if err := s.store.WithOrgTx(ctx, organization, func(ctx context.Context) (err error) {
			members, err = s.store.ListOrgMembers(ctx, organization)
			return err
		}); err != nil {
			return nil, status.Error(codes.Internal, "notification: cannot resolve the organization's administrators")
		}
		return orgAdministratorIDs(members), nil
	}
	if id, err := uuid.Parse(person); err != nil || id.String() != person {
		return nil, nil
	}
	var member bool
	if err := s.store.WithControlPlane(ctx, func(ctx context.Context) (err error) {
		member, err = s.store.OrgMemberExists(ctx, organization, person)
		return err
	}); err != nil {
		return nil, status.Error(codes.Internal, "notification: cannot read the organization's members")
	}
	if !member {
		return nil, nil
	}
	return []string{person}, nil
}

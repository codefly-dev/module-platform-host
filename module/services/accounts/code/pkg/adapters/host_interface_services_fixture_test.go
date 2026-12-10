package adapters

// The fixture for the two optional host interfaces (the suite's audit and
// notifications profiles), and what this host holds beyond the suite. A
// module of the harness's own, installed at Acme alone, calls both with its
// workload credential; what the suite reads back is read from this host's
// real records: the audit journal's rows and people's in-app notifications.

import (
	"context"
	"slices"
	"testing"

	conformance "github.com/codefly-dev/authority/libraries/conformance/go"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"accounts/pkg/business"
	auditv1 "accounts/pkg/gen/host/audit/v1"
	authorityv1 "accounts/pkg/gen/host/authority/v1"
	notificationv1 "accounts/pkg/gen/host/notification/v1"
	sessionv1 "accounts/pkg/gen/host/session/v1"
	gen "accounts/pkg/gen/saas/accounts/v1"
	"accounts/pkg/infra"
	"accounts/pkg/infra/storetx"
	"accounts/pkg/usersettings"
)

// hostServicesModule is the module that files events and asks for
// notifications: delivered by the harness and installed at Acme alone.
const hostServicesModule = "conformance-surfaces"

// conformanceBob is a member of Acme and no administrator.
const hostServicesMember = "00000000-0000-7000-8000-0000000000a3"

// acmeAdministrators are Acme's administrators as the harness's fixture
// states them (testdata/host-interface-conformance.yaml): the organisation's
// owner and each member holding the admin or the owner role. Stated here, not
// read from the store, so what NotifyOrgAdmins addresses is held to the
// fixture and not to the query that resolves it.
var acmeAdministrators = []string{
	"00000000-0000-7000-8000-0000000000a1", // Sarah, the organisation's owner
	"00000000-0000-7000-8000-0000000000a2", // Alice, admin
	"00000000-0000-7000-8000-0000000000b3", // Alex, admin
	"00000000-0000-7000-8000-0000000000b4", // Dev, admin
	"00000000-0000-7000-8000-0000000000b7", // Olivia, owner
	"00000000-0000-7000-8000-0000000000d1", // Sam, admin
}

// hostServicesHarness is what the fixture and the cases beyond the suite read
// this host's records with.
type hostServicesHarness struct {
	conn       grpc.ClientConnInterface
	svc        *business.Service
	store      *infra.PostgresStore
	credential string
	// other is the credential of another module installed at Acme, which
	// declares no event type.
	other string
}

// as is ctx bearing the session token opens.
func (h hostServicesHarness) as(t *testing.T, ctx context.Context, token string) context.Context {
	t.Helper()
	sess, err := sessionv1.NewSessionServiceClient(h.conn).SignIn(ctx, &sessionv1.SignInRequest{FixtureToken: token})
	require.NoError(t, err, "sign in %s", token)
	return metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+sess.GetBearer())
}

// inApp turns person's in-app notifications on or off, as their settings do.
func (h hostServicesHarness) inApp(t *testing.T, ctx context.Context, person string, enabled bool) {
	t.Helper()
	patch := &gen.UserSettings{}
	require.NoError(t, usersettings.Fields.Notifications.InApp.Set(patch, enabled))
	require.NoError(t, h.store.WithUserTx(ctx, person, func(ctx context.Context) error {
		return h.store.UpdateUserSettings(ctx, person, patch, nil)
	}))
}

// journalled is the audit journal's row with this id, read under the control
// plane so a row filed under another organization is found too.
func (h hostServicesHarness) journalled(t *testing.T, ctx context.Context, id string) (eventType, organization, resource, resourceID, actor, actorType string, payload map[string]any, found bool) {
	t.Helper()
	require.NoError(t, h.store.WithControlPlane(ctx, func(ctx context.Context) error {
		rows, err := storetx.Tx(ctx).Query(ctx, `SELECT event_type, COALESCE(org_id::text, ''), resource, COALESCE(resource_id, ''), COALESCE(actor_id::text, ''), actor_type, payload
			FROM public.audit_events WHERE id::text = $1`, id)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			found = true
			if err := rows.Scan(&eventType, &organization, &resource, &resourceID, &actor, &actorType, &payload); err != nil {
				return err
			}
		}
		return rows.Err()
	}))
	return
}

// everyone is every person this host holds, whatever organization they are a
// member of, or none.
func (h hostServicesHarness) everyone(t *testing.T, ctx context.Context) []string {
	t.Helper()
	var all []string
	require.NoError(t, h.store.WithControlPlane(ctx, func(ctx context.Context) error {
		rows, err := storetx.Tx(ctx).Query(ctx, `SELECT uuid::text FROM public.users ORDER BY 1`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				return err
			}
			all = append(all, id)
		}
		return rows.Err()
	}))
	require.NotEmpty(t, all)
	return all
}

// inbox is the in-app row person holds for the notification, read as the
// person reads their own inbox (their own transaction, under row security);
// nil when they hold none.
func (h hostServicesHarness) inbox(t *testing.T, ctx context.Context, notificationID, person string) *business.Notification {
	t.Helper()
	var row *business.Notification
	require.NoError(t, h.store.WithUserTx(ctx, person, func(ctx context.Context) (err error) {
		row, err = h.store.GetNotification(ctx, business.HostNotificationRowID(notificationID, person))
		return err
	}))
	if row != nil {
		require.Equal(t, person, row.UserID, "a person's inbox holds their own rows")
	}
	return row
}

// delivered are the people holding an in-app row for the notification, among
// every person of the host.
func (h hostServicesHarness) delivered(t *testing.T, ctx context.Context, notificationID string) []string {
	t.Helper()
	var told []string
	for _, person := range h.everyone(t, ctx) {
		if h.inbox(t, ctx, notificationID, person) != nil {
			told = append(told, person)
		}
	}
	return told
}

// notificationRows counts every in-app row of the host.
func (h hostServicesHarness) notificationRows(t *testing.T, ctx context.Context) int {
	t.Helper()
	var count int
	require.NoError(t, h.store.WithControlPlane(ctx, func(ctx context.Context) error {
		return storetx.Tx(ctx).QueryRow(ctx, `SELECT count(*) FROM public.notifications`).Scan(&count)
	}))
	return count
}

// hostServiceCases are the suite's audit and notification cases over h.
func hostServiceCases(t *testing.T, ctx context.Context, h hostServicesHarness) (*conformance.AuditCase, *conformance.NotificationCase) {
	t.Helper()
	audit := &conformance.AuditCase{
		Module: hostServicesModule, Credential: h.credential, Organization: fixtureOrganization, Elsewhere: globexOrganization,
		// The journal's own row: filed at the organization, by the module as
		// a system actor, under the module's name.
		Recorded: func(eventID, module, organization string) bool {
			eventType, at, resource, _, actor, actorType, payload, found := h.journalled(t, ctx, eventID)
			return found && eventType == string(business.EventModuleEventFiled) && at == organization && resource == module &&
				payload["module"] == module && actor == business.ModulePrincipalID(module) && actorType == business.ActorTypeSystem
		},
	}
	notifications := &conformance.NotificationCase{
		Module: hostServicesModule, Credential: h.credential, Organization: fixtureOrganization, Elsewhere: globexOrganization,
		// Bob is a member of Acme; Zoe administers Globex and is no member of Acme.
		Member: hostServicesMember, Stranger: conformanceZoe,
		Administrators: acmeAdministrators,
		Delivered:      func(notificationID string) []string { return h.delivered(t, ctx, notificationID) },
	}
	return audit, notifications
}

// testHostServices holds, beyond the suite, what this host does with a
// module's event and a module's notification: what the journal's row and the
// inbox's row carry, that an organization's records stay its own, and that an
// idempotency key names one notification whoever a repeat names.
func testHostServices(t *testing.T, ctx context.Context, h hostServicesHarness) {
	t.Helper()
	audit, notify := auditv1.NewAuditServiceClient(h.conn), notificationv1.NewNotificationServiceClient(h.conn)

	t.Run("a module's event is one row of the organization's audit journal, under the module's name, and is no capability", func(t *testing.T) {
		declared, err := audit.DeclareEventTypes(ctx, &auditv1.DeclareEventTypesRequest{ActorCredential: h.credential, Types: []*auditv1.EventType{
			{Name: "surface.exported", Description: "a document was exported"}, {Name: "surface.connected"}}})
		require.NoError(t, err)
		require.Equal(t, []string{"surface.connected", "surface.exported"}, []string{declared.GetTypes()[0].GetName(), declared.GetTypes()[1].GetName()},
			"the set is answered as held, sorted by name")
		out, err := audit.Emit(ctx, &auditv1.EmitRequest{ActorCredential: h.credential, OrganizationId: fixtureOrganization, Type: "surface.exported",
			Subject: "document-42", ActorId: hostServicesMember, Detail: map[string]string{"format": "pdf", "pages": "3"}, OccurredAtUnix: 1765152000})
		require.NoError(t, err)
		require.NotZero(t, out.GetRecordedAtUnix())
		eventType, organization, resource, subject, actor, actorType, payload, found := h.journalled(t, ctx, out.GetEventId())
		require.True(t, found, "event %s is in the journal", out.GetEventId())
		require.Equal(t, string(business.EventModuleEventFiled), eventType)
		require.Equal(t, fixtureOrganization, organization)
		require.Equal(t, hostServicesModule, resource)
		require.Equal(t, "document-42", subject)
		// Who emitted it is the host's record: the module, never the actor
		// the module names, which is kept as the module's claim.
		require.Equal(t, business.ModulePrincipalID(hostServicesModule), actor)
		require.Equal(t, business.ActorTypeSystem, actorType)
		require.Equal(t, hostServicesMember, payload["actor"])
		require.Equal(t, "document-42", payload["subject"])
		require.Equal(t, "surface.exported", payload["type"])
		require.Equal(t, hostServicesModule, payload["module"])
		require.Equal(t, []any{"format=pdf", "pages=3"}, payload["detail"])
		require.Equal(t, "2025-12-08T00:00:00Z", payload["occurred_at"])

		// An organization's administrator reads it in their own journal, and
		// another organization's journal holds nothing of it.
		for organization, want := range map[string]int{fixtureOrganization: 1, globexOrganization: 0} {
			entries, _, _, err := h.svc.QueryAuditLog(ctx, business.AuditQuery{OrgID: organization, EventType: string(business.EventModuleEventFiled),
				PayloadContains: map[string]any{"module": hostServicesModule, "type": "surface.exported"}})
			require.NoError(t, err)
			require.Len(t, entries, want, "rows of the event in the journal of %s", organization)
		}

		// A subject that is a locator, not an identifier, is the module's
		// claim in the payload and never the row's resource id, which no
		// export redacts.
		located, err := audit.Emit(ctx, &auditv1.EmitRequest{ActorCredential: h.credential, OrganizationId: fixtureOrganization, Type: "surface.exported",
			Subject: "clients/jane.doe@example.com/2026-Q1.pdf"})
		require.NoError(t, err)
		_, _, _, subject, _, _, payload, found = h.journalled(t, ctx, located.GetEventId())
		require.True(t, found)
		require.Empty(t, subject)
		require.Equal(t, "clients/jane.doe@example.com/2026-Q1.pdf", payload["subject"])

		// The same key from the same module answers the first event; the
		// journal holds one row under it.
		keyed := &auditv1.EmitRequest{ActorCredential: h.credential, OrganizationId: fixtureOrganization, Type: "surface.connected", IdempotencyKey: "surface-key"}
		first, err := audit.Emit(ctx, keyed)
		require.NoError(t, err)
		again, err := audit.Emit(ctx, keyed)
		require.NoError(t, err)
		require.Equal(t, first.GetEventId(), again.GetEventId())
		require.Equal(t, first.GetRecordedAtUnix(), again.GetRecordedAtUnix(), "a repeat answers when the first was recorded")
		entries, _, _, err := h.svc.QueryAuditLog(ctx, business.AuditQuery{OrgID: fixtureOrganization, EventType: string(business.EventModuleEventFiled),
			PayloadContains: map[string]any{"module": hostServicesModule, "idempotency_key": "surface-key"}})
		require.NoError(t, err)
		require.Len(t, entries, 1)

		// A person's session is no caller of the interface.
		_, err = audit.Emit(h.as(t, ctx, "fixture-alex"), &auditv1.EmitRequest{OrganizationId: fixtureOrganization, Type: "surface.exported"})
		require.Equal(t, codes.PermissionDenied, status.Code(err), "%v", err)
		// Another module's declaration is its own: a module installed at
		// Acme that declared nothing emits no type of this one's.
		_, err = audit.Emit(ctx, &auditv1.EmitRequest{ActorCredential: h.other, OrganizationId: fixtureOrganization, Type: "surface.exported"})
		require.Equal(t, codes.NotFound, status.Code(err), "%v", err)
	})

	t.Run("a module's notification is an in-app row for each recipient and a row of the journal, and leads only to the module's own page", func(t *testing.T) {
		before := h.notificationRows(t, ctx)
		out, err := notify.NotifyUser(ctx, &notificationv1.NotifyUserRequest{ActorCredential: h.credential, OrganizationId: fixtureOrganization, PersonId: hostServicesMember,
			Notification: &notificationv1.Notification{Title: "An export is ready", Body: "Open it to download.", Link: "/exports/42"}})
		require.NoError(t, err)
		require.Equal(t, before+1, h.notificationRows(t, ctx), "one member told is one row")
		row := h.inbox(t, ctx, out.GetNotificationId(), hostServicesMember)
		require.NotNil(t, row, "Bob holds the notification")
		require.Equal(t, "An export is ready", row.Title)
		require.Equal(t, "Open it to download.", row.Body)
		require.Equal(t, fixtureOrganization, row.OrgID)
		require.Equal(t, "/s/"+hostServicesModule+"#/exports/42", row.ActionURL, "the link is resolved against the module's own page")
		require.True(t, business.ValidNotificationActionURL(row.ActionURL))
		// Bob reads it in his inbox, through the inbox's own read.
		inbox, _, err := h.svc.ListNotifications(ctx, hostServicesMember, 100, "", business.NotificationFilter{OrgID: fixtureOrganization})
		require.NoError(t, err)
		require.True(t, slices.ContainsFunc(inbox, func(n *business.Notification) bool { return n.ID == row.ID }), "the row is in Bob's inbox")
		// And he follows it: the destination is re-read and still usable.
		destination, err := h.svc.ResolveNotificationAction(ctx, hostServicesMember, row.ID)
		require.NoError(t, err)
		require.Equal(t, row.ActionURL, destination)

		// The request is the journal's row of that id, at Acme.
		eventType, organization, _, _, actor, _, payload, found := h.journalled(t, ctx, out.GetNotificationId())
		require.True(t, found)
		require.Equal(t, string(business.EventModuleNotificationRequested), eventType)
		require.Equal(t, fixtureOrganization, organization)
		require.Equal(t, business.ModulePrincipalID(hostServicesModule), actor)
		require.Equal(t, hostServicesModule, payload["module"])
		require.EqualValues(t, 1, payload["recipients"])
		require.EqualValues(t, 1, payload["delivered"])
		require.Equal(t, false, payload["to_administrators"])

		// A key names one notification whoever a repeat names: the same key
		// for another member answers the first and tells nobody.
		keyed := &notificationv1.Notification{Title: "A source lost its connection", IdempotencyKey: "surface-note"}
		first, err := notify.NotifyUser(ctx, &notificationv1.NotifyUserRequest{ActorCredential: h.credential, OrganizationId: fixtureOrganization, PersonId: hostServicesMember, Notification: keyed})
		require.NoError(t, err)
		rows := h.notificationRows(t, ctx)
		again, err := notify.NotifyUser(ctx, &notificationv1.NotifyUserRequest{ActorCredential: h.credential, OrganizationId: fixtureOrganization, PersonId: conformanceAlex, Notification: keyed})
		require.NoError(t, err)
		require.Equal(t, first.GetNotificationId(), again.GetNotificationId())
		require.Equal(t, rows, h.notificationRows(t, ctx), "a repeat of the key writes no row")
		require.Equal(t, []string{hostServicesMember}, h.delivered(t, ctx, first.GetNotificationId()))

		// A stranger and a member are answered alike, and the stranger is
		// written nothing, in any organization.
		rows = h.notificationRows(t, ctx)
		stranger, err := notify.NotifyUser(ctx, &notificationv1.NotifyUserRequest{ActorCredential: h.credential, OrganizationId: fixtureOrganization, PersonId: conformanceZoe,
			Notification: &notificationv1.Notification{Title: "An export is ready"}})
		require.NoError(t, err)
		require.NotEmpty(t, stranger.GetNotificationId())
		require.Equal(t, rows, h.notificationRows(t, ctx))

		// A person's session is no caller of the interface.
		_, err = notify.NotifyOrgAdmins(h.as(t, ctx, "fixture-alex"), &notificationv1.NotifyOrgAdminsRequest{OrganizationId: fixtureOrganization,
			Notification: &notificationv1.Notification{Title: "An export is ready"}})
		require.Equal(t, codes.PermissionDenied, status.Code(err), "%v", err)
		// A notification's id is no capability.
		_, err = authorityv1.NewAuthorityServiceClient(h.conn).Check(ctx, &authorityv1.CheckRequest{Token: out.GetNotificationId(), Audience: hostServicesModule})
		require.Error(t, err)
	})

	t.Run("a recipient who turned in-app notifications off is written none, and is answered as told", func(t *testing.T) {
		h.inApp(t, ctx, hostServicesMember, false)
		t.Cleanup(func() { h.inApp(t, context.WithoutCancel(ctx), hostServicesMember, true) })
		rows := h.notificationRows(t, ctx)
		out, err := notify.NotifyUser(ctx, &notificationv1.NotifyUserRequest{ActorCredential: h.credential, OrganizationId: fixtureOrganization, PersonId: hostServicesMember,
			Notification: &notificationv1.Notification{Title: "An export is ready"}})
		require.NoError(t, err)
		require.NotEmpty(t, out.GetNotificationId())
		require.Equal(t, rows, h.notificationRows(t, ctx), "a recipient's own preference is honoured")
		_, _, _, _, _, _, payload, found := h.journalled(t, ctx, out.GetNotificationId())
		require.True(t, found)
		require.EqualValues(t, 1, payload["recipients"])
		require.EqualValues(t, 0, payload["delivered"])
	})
}

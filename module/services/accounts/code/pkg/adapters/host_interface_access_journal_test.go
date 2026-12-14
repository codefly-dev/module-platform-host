package adapters

// The access journal on this host's store: what the audit journal holds of a
// grant made, a grant revoked, the grants on a reference its module removed
// and the grants an uninstall ended. Each change goes through the access
// interface as a module calls it, on the access suite's own solutions and
// store, and the row is read back from audit_events: it was written by the
// access core's journal hook (business.Service.journalAccess) in the
// transaction that made the change.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"testing"

	"github.com/codefly-dev/authority/libraries/authority-core/go/access"
	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"

	"accounts/pkg/business"
	accessv1 "accounts/pkg/gen/host/access/v1"
	authorityv1 "accounts/pkg/gen/host/authority/v1"
	installationv1 "accounts/pkg/gen/host/installation/v1"
	sessionv1 "accounts/pkg/gen/host/session/v1"
	"accounts/pkg/infra"
	"accounts/pkg/infra/storetx"
)

type accessJournalHarness struct {
	conn       grpc.ClientConnInterface
	svc        *business.Service
	core       *authority.Service
	store      *infra.PostgresStore
	credential func(string) string
	signIn     func(fixtureToken string) context.Context
	// The access suite's cast: the solution people act through, the solution
	// whose installation is granted to and uninstalled, the store serving
	// kind, and the two people (who shares, who is shared with).
	solution, granted, module, kind string
	owner, reader                   string
}

// accessJournalRow is one audit record of an access change.
type accessJournalRow struct {
	actor, actorType, resource string
	payload                    map[string]any
}

func testHostAccessJournal(t *testing.T, ctx context.Context, h accessJournalHarness) {
	accessClient := accessv1.NewAccessServiceClient(h.conn)
	issuer := authorityv1.NewAuthorityServiceClient(h.conn)
	actor := &authorityv1.WorkloadCredential{Credential: h.credential(h.module)}
	personID := func(session context.Context) string {
		current, err := sessionv1.NewSessionServiceClient(h.conn).Current(session, &sessionv1.CurrentRequest{})
		require.NoError(t, err)
		return current.GetPersonId()
	}
	owner, reader := h.signIn(h.owner), h.signIn(h.reader)
	ownerID, readerID := personID(owner), personID(reader)
	// The owner holds the solution's user role, so they are issued a
	// capability through it and share what they own.
	// A filtered journal run still has the delivered solutions and can consent them.
	installed := func(target string) string {
		t.Helper()
		listed, err := installationv1.NewInstallationServiceClient(h.conn).List(h.signIn("fixture-alex"), &installationv1.ListRequest{OrganizationId: fixtureOrganization})
		require.NoError(t, err)
		for _, installation := range listed.GetInstallations() {
			if installation.GetTarget() == target && installation.GetStatus() == installationv1.Installation_STATUS_ACTIVE {
				return installation.GetId()
			}
		}
		installation, err := installConformanceSolution(ctx, h.svc, h.core, target, "", conformanceAlex)
		require.NoError(t, err)
		return installation.ID
	}
	_, err := h.core.GrantRoleAsHost(ctx, authority.RoleRequest{Organization: fixtureOrganization, InstallationID: installed(h.solution), Role: domain.UserRole, PersonID: ownerID})
	require.NoError(t, err)
	token := func(t *testing.T) string {
		t.Helper()
		root, err := issuer.Issue(owner, &authorityv1.IssueRequest{As: &authorityv1.IssueRequest_Person{Person: &authorityv1.PersonSession{}}, Audience: h.solution})
		require.NoError(t, err)
		child, err := issuer.Issue(ctx, &authorityv1.IssueRequest{As: &authorityv1.IssueRequest_ParentToken{ParentToken: root.GetToken()},
			Actor: &authorityv1.WorkloadCredential{Credential: h.credential(h.solution)}, OperationBindingId: "store", Audience: h.module})
		require.NoError(t, err)
		return child.GetToken()
	}
	placed := func(id string) *accessv1.Placement {
		return &accessv1.Placement{Resource: &accessv1.PlacedNode{Ref: &accessv1.ResourceRef{ResourceKind: h.kind, ResourceId: id}, OwnerId: ownerID}}
	}
	share := func(t *testing.T, id string, subject *accessv1.Subject) *accessv1.AccessGrant {
		t.Helper()
		out, err := accessClient.Grant(ctx, &accessv1.GrantRequest{Token: token(t), Actor: actor, Target: placed(id).GetResource().GetRef(), Placement: placed(id), Subject: subject, Actions: []string{"read"}})
		require.NoError(t, err)
		return out.GetGrant()
	}
	toReader := &accessv1.Subject{Subject: &accessv1.Subject_PersonId{PersonId: readerID}}
	// rows are the records of one event under one resource id, oldest first.
	rows := func(t *testing.T, event business.EventType, resourceID string) []accessJournalRow {
		t.Helper()
		var out []accessJournalRow
		require.NoError(t, h.store.WithControlPlane(ctx, func(ctx context.Context) error {
			found, err := storetx.Tx(ctx).Query(ctx, `SELECT COALESCE(actor_id::text, ''), actor_type, resource, payload::text FROM public.audit_events
				WHERE event_type = $1 AND resource_id = $2 ORDER BY created_at, id`, string(event), resourceID)
			if err != nil {
				return err
			}
			defer found.Close()
			out = nil
			for found.Next() {
				var row accessJournalRow
				var payload string
				if err := found.Scan(&row.actor, &row.actorType, &row.resource, &payload); err != nil {
					return err
				}
				if err := json.Unmarshal([]byte(payload), &row.payload); err != nil {
					return err
				}
				out = append(out, row)
			}
			return found.Err()
		}))
		return out
	}

	t.Run("access journal: a grant made is one record under the grant, filed under who granted it, naming the module, the reference, the subject and the actions", func(t *testing.T) {
		grant := share(t, "journal-granted", toReader)
		recorded := rows(t, business.EventAuthorityAccessGranted, grant.GetGrantId())
		require.Len(t, recorded, 1)
		require.Equal(t, []string{ownerID, business.ActorTypeUser, "access_grant"}, []string{recorded[0].actor, recorded[0].actorType, recorded[0].resource})
		require.Equal(t, map[string]any{"organization": fixtureOrganization, "module": h.module, "resource_kind": h.kind, "resource": "journal-granted",
			"subject_kind": "person", "subject": readerID, "actions": "read", "granted_by": ownerID}, recorded[0].payload)
		// Made again, it is refreshed, and that is a record too.
		again := share(t, "journal-granted", toReader)
		require.Len(t, rows(t, business.EventAuthorityAccessGranted, again.GetGrantId()), 2)
	})

	t.Run("access journal: a grant revoked is one record under the grant, filed under who revoked it", func(t *testing.T) {
		grant := share(t, "journal-revoked", toReader)
		_, err := accessClient.Revoke(ctx, &accessv1.RevokeRequest{Token: token(t), Actor: actor, Target: placed("journal-revoked").GetResource().GetRef(), Placement: placed("journal-revoked"), Subject: toReader})
		require.NoError(t, err)
		recorded := rows(t, business.EventAuthorityAccessRevoked, grant.GetGrantId())
		require.Len(t, recorded, 1)
		require.Equal(t, []string{ownerID, business.ActorTypeUser, "access_grant"}, []string{recorded[0].actor, recorded[0].actorType, recorded[0].resource})
		// The row is gone when the journal is told: the record is where who
		// had granted it is kept.
		require.Equal(t, map[string]any{"organization": fixtureOrganization, "module": h.module, "resource_kind": h.kind, "resource": "journal-revoked",
			"subject_kind": "person", "subject": readerID, "actions": "read", "granted_by": ownerID}, recorded[0].payload)
		// Revoking what is not granted changes nothing and records nothing.
		_, err = accessClient.Revoke(ctx, &accessv1.RevokeRequest{Token: token(t), Actor: actor, Target: placed("journal-revoked").GetResource().GetRef(), Placement: placed("journal-revoked"), Subject: toReader})
		require.Error(t, err)
		require.Len(t, rows(t, business.EventAuthorityAccessRevoked, grant.GetGrantId()), 1)
	})

	granted := installed(h.granted)
	toInstallation := &accessv1.Subject{Subject: &accessv1.Subject_InstallationId{InstallationId: granted}}

	t.Run("access journal: the grants on a reference its module removed are one record under the reference, naming each grant ended and whom it was made to", func(t *testing.T) {
		toPerson, toModule := share(t, "journal-forgotten", toReader), share(t, "journal-forgotten", toInstallation)
		out, err := accessClient.Forget(ctx, &accessv1.ForgetRequest{Token: token(t), Actor: actor, Target: &accessv1.ResourceRef{ResourceKind: h.kind, ResourceId: "journal-forgotten"}, EveryVersion: true})
		require.NoError(t, err)
		require.EqualValues(t, 2, out.GetForgotten())
		recorded := rows(t, business.EventAuthorityAccessRevoked, "journal-forgotten")
		require.Len(t, recorded, 1)
		// The module asked for itself: the record is the system's.
		require.Equal(t, []string{"", business.ActorTypeSystem, "access_reference"}, []string{recorded[0].actor, recorded[0].actorType, recorded[0].resource})
		// Each grant ended is named, with whom it was made to, in one order.
		ended := map[any]any{}
		ids, _ := recorded[0].payload["grant_ids"].([]any)
		subjects, _ := recorded[0].payload["subjects"].([]any)
		require.Len(t, subjects, len(ids))
		for i, id := range ids {
			ended[id] = subjects[i]
		}
		require.Equal(t, map[any]any{toPerson.GetGrantId(): "person:" + readerID, toModule.GetGrantId(): "installation:" + granted}, ended)
		delete(recorded[0].payload, "grant_ids")
		delete(recorded[0].payload, "subjects")
		require.Equal(t, map[string]any{"organization": fixtureOrganization, "module": h.module, "resource_kind": h.kind, "resource": "journal-forgotten",
			"every_version": true, "forgotten": float64(2)}, recorded[0].payload)
		// Nothing left to forget is nothing recorded.
		out, err = accessClient.Forget(ctx, &accessv1.ForgetRequest{Token: token(t), Actor: actor, Target: &accessv1.ResourceRef{ResourceKind: h.kind, ResourceId: "journal-forgotten"}, EveryVersion: true})
		require.NoError(t, err)
		require.Zero(t, out.GetForgotten())
		require.Len(t, rows(t, business.EventAuthorityAccessRevoked, "journal-forgotten"), 1)
	})

	t.Run("access journal: an uninstall ends the installation's grants in one record under the installation, naming each grant and its reference", func(t *testing.T) {
		before := len(rows(t, business.EventAuthorityAccessForgotten, granted))
		first, second := share(t, "journal-uninstalled-a", toInstallation), share(t, "journal-uninstalled-b", toInstallation)
		// A resource id may hold a comma and a percent sign. The core joins
		// the record's lists with commas and escapes both inside a name
		// (access.JoinNames); the record this host keeps names the reference
		// as it was granted, one entry, in neither two pieces nor the core's
		// escaped spelling.
		const awkward = "journal-uninstalled,c%2Cd 100%"
		third := share(t, awkward, toInstallation)
		require.NoError(t, h.core.UninstallAsHost(ctx, fixtureOrganization, granted))
		t.Cleanup(func() {
			_, err := installConformanceSolution(ctx, h.svc, h.core, h.granted, "", conformanceAlex)
			require.NoError(t, err, "the solution is installed again, as the cases after this one found it")
		})
		recorded := rows(t, business.EventAuthorityAccessForgotten, granted)
		require.Len(t, recorded, before+1)
		last := recorded[len(recorded)-1]
		require.Equal(t, "installation", last.resource)
		require.Equal(t, business.ActorTypeSystem, last.actorType, "the host uninstalled it")
		// Every grant the installation held ends and is named: the two made
		// here, and whatever the access suite left it.
		ids, _ := last.payload["grant_ids"].([]any)
		references, _ := last.payload["references"].([]any)
		require.Subset(t, ids, []any{first.GetGrantId(), second.GetGrantId(), third.GetGrantId()})
		require.Subset(t, references, []any{h.kind + "/journal-uninstalled-a", h.kind + "/journal-uninstalled-b", h.kind + "/" + awkward})
		require.Len(t, references, len(ids), "each grant ended is named with the reference it was on")
		require.Equal(t, h.kind+"/"+awkward, references[slices.Index(ids, any(third.GetGrantId()))], "the two lists line up entry for entry, past a name that holds a comma")
		delete(last.payload, "grant_ids")
		delete(last.payload, "references")
		require.Equal(t, map[string]any{"organization": fixtureOrganization, "reason": string(domain.InstallationUninstalled),
			"subject_kind": "installation", "subject": granted, "forgotten": float64(len(ids))}, last.payload)
		// The grants are gone with it, each recorded nowhere else: an
		// uninstall is one record, not one per grant.
		require.Empty(t, rows(t, business.EventAuthorityAccessRevoked, first.GetGrantId()))
	})

	t.Run("access journal: an uninstall that ends more grants than one record names says how many and carries the digest of their ids, which whoever holds the ids recomputes", func(t *testing.T) {
		// The earlier case uninstalled the installation and installed it
		// again: it holds no grant but the ones made here.
		installation := installed(h.granted)
		to := &accessv1.Subject{Subject: &accessv1.Subject_InstallationId{InstallationId: installation}}
		const made = access.JournaledGrantsLimit + 1
		held := token(t)
		type ended struct{ id string }
		grants := make([]ended, 0, made)
		for i := range made {
			id := fmt.Sprintf("journal-many-%04d", i)
			out, err := accessClient.Grant(ctx, &accessv1.GrantRequest{Token: held, Actor: actor, Target: placed(id).GetResource().GetRef(), Placement: placed(id), Subject: to, Actions: []string{"read"}})
			require.NoError(t, err, "grant %d", i)
			grants = append(grants, ended{id: out.GetGrant().GetGrantId()})
		}
		before := len(rows(t, business.EventAuthorityAccessForgotten, installation))
		require.NoError(t, h.core.UninstallAsHost(ctx, fixtureOrganization, installation))
		t.Cleanup(func() {
			_, err := installConformanceSolution(ctx, h.svc, h.core, h.granted, "", conformanceAlex)
			require.NoError(t, err, "the solution is installed again, as the cases after this one found it")
		})
		recorded := rows(t, business.EventAuthorityAccessForgotten, installation)
		require.Len(t, recorded, before+1, "one record, however many grants ended")
		last := recorded[len(recorded)-1]
		// The digest the core states (access.GrantIDsDigest): the SHA-256, in
		// lower-case hex, of the grant ids sorted bytewise ascending, each
		// followed by one line feed. It is recomputed here from the ids this
		// test was answered as it made the grants, with nothing of the core
		// and whatever order this store listed them in.
		ids := make([]string, 0, made)
		for _, g := range grants {
			ids = append(ids, g.id)
		}
		slices.Sort(ids)
		digest := sha256.New()
		for _, id := range ids {
			digest.Write([]byte(id))
			digest.Write([]byte{'\n'})
		}
		// The ids are random, so the order they sort in is not the order the
		// grants were made in, nor the order this store lists them in (by
		// reference): a digest over either would not be this one.
		byReference := make([]string, 0, made)
		for _, g := range grants {
			byReference = append(byReference, g.id)
		}
		require.NotEqual(t, ids, byReference, "the ids sort in the order they were made in, so this run cannot tell the sorted digest from one over the store's listing order")
		require.Equal(t, map[string]any{"organization": fixtureOrganization, "reason": string(domain.InstallationUninstalled),
			"subject_kind": "installation", "subject": installation, "forgotten": float64(made),
			"grant_ids_sha256": hex.EncodeToString(digest.Sum(nil))}, last.payload,
			"past the limit the record names no grant: the count and the digest of the ids stand in their place")
	})
}

package business

// The access interface (codefly.dev/access) as this host serves it: grants on
// a collection, a document or one exact version, beyond what a role on an
// installation reaches. Every decision is the shared access core's
// (libraries/authority-core/go/access) over the authority core this host
// already decides with and over the same store, so a grant, the identity it
// is decided on and the installation it may be made to are read from one
// database. What this host adds is the record in its audit journal, written
// in the transaction that makes each change (journalledAccess).

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/codefly-dev/authority/libraries/authority-core/go/access"
	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
)

// ErrAccessUnconfigured reports an access call this host cannot decide: the
// authority core is not built, or its store keeps no access grants.
var ErrAccessUnconfigured = errors.New("the access interface is not configured")

// newAccessService builds the access core over core and the store core
// decides over. The store keeps the grants' revision and no order of every
// change that can alter a decision, so revision minimums are not served
// (access.Config.MinRevisions false): a request naming one is refused, never
// ignored.
//
// OPEN: InstalledContentRead is nil. This host does have an installed
// content-read class (AUTHZ.md, "Explicit installed content-read
// delegation"), minted by its own Work Context service, and it is not yet
// connected to the access core. Until it is, a context of that class is not
// decided owner-alone here: it is decided as ordinary delegation, which also
// requires the installed module to hold the resource, so the answer is never
// wider than the class allows, and the suite's owner-alone leg (H11) is not
// proven on this host.
func (s *Service) newAccessService(core *authority.Service) (*access.Service, error) {
	store, ok := s.store.(AuthorityCoreStore)
	if !ok {
		return nil, ErrAccessUnconfigured
	}
	grants, ok := store.AuthorityCoreWithConsent(s.moduleConsent).(access.Store)
	if !ok {
		return nil, ErrAccessUnconfigured
	}
	return access.New(core, journalledAccess{Store: grants, s: s}, access.Config{Clock: core.Now})
}

// AccessService is the access core every access call is decided by.
func (s *Service) AccessService() (*access.Service, error) {
	state := s.authorityCoreState()
	state.mu.RLock()
	defer state.mu.RUnlock()
	if state.access == nil {
		if state.err != nil {
			return nil, state.err
		}
		return nil, ErrAccessUnconfigured
	}
	return state.access, nil
}

// journalledAccess is the access store with this host's audit record written
// in the transaction that makes each change: the access core commits a grant,
// a revocation or a forgetting in a transaction of the store's, and offers no
// journal of its own in it, so the record is made where the row is written.
// A change that does not commit records nothing, and a record that cannot be
// written fails the change.
type journalledAccess struct {
	access.Store
	s *Service
}

func (j journalledAccess) WriteAccess(ctx context.Context, fn func(access.Tx) error) error {
	return j.Store.WriteAccess(ctx, func(tx access.Tx) error { return fn(journalledAccessTx{Tx: tx, s: j.s}) })
}

type journalledAccessTx struct {
	access.Tx
	s *Service
}

func (t journalledAccessTx) record(event EventType, resourceID, organization string, payload map[string]any) error {
	bound, ok := t.Tx.(boundTx)
	if !ok {
		return errors.New("the access transaction binds no context to record its audit in")
	}
	// Platform-scoped, the organization named in the payload, as every other
	// change of the core is recorded: the transaction is the control plane's.
	payload["organization"] = organization
	if err := t.s.emitTx(bound.Context(), "", ActorTypeSystem, event, "access_grant", resourceID, "", payload); err != nil {
		return fmt.Errorf("record %s: %w", event, err)
	}
	return nil
}

// PutAccessGrant writes the grant and records it made or refreshed.
func (t journalledAccessTx) PutAccessGrant(g domain.AccessGrant) error {
	if err := t.Tx.PutAccessGrant(g); err != nil {
		return err
	}
	return t.record(EventAuthorityAccessGranted, g.ID, g.Organization, accessGrantPayload(g))
}

// DeleteAccessGrant removes the grant at key and records it ended: revoked,
// or forgotten with the reference it was on.
func (t journalledAccessTx) DeleteAccessGrant(key domain.AccessKey) (bool, error) {
	held, err := t.Tx.AccessGrant(key)
	if errors.Is(err, domain.ErrNotFound) {
		return t.Tx.DeleteAccessGrant(key)
	}
	if err != nil {
		return false, err
	}
	existed, err := t.Tx.DeleteAccessGrant(key)
	if err != nil || !existed {
		return existed, err
	}
	return true, t.record(EventAuthorityAccessRevoked, held.ID, key.Organization, accessGrantPayload(held))
}

// DeleteAccessGrantsTo removes every grant a subject holds (an uninstalled
// installation's) and records how many ended.
func (t journalledAccessTx) DeleteAccessGrantsTo(organization string, subject domain.AccessSubject) (int, error) {
	n, err := t.Tx.DeleteAccessGrantsTo(organization, subject)
	if err != nil || n == 0 {
		return n, err
	}
	return n, t.record(EventAuthorityAccessForgotten, subject.ID, organization, map[string]any{"subject_kind": string(subject.Kind), "subject": subject.ID, "forgotten": n})
}

func accessGrantPayload(g domain.AccessGrant) map[string]any {
	payload := map[string]any{"resource_kind": g.Kind, "resource": g.ResourceID, "subject_kind": string(g.Subject.Kind), "subject": g.Subject.ID,
		"actions": strings.Join(g.Actions, ","), "granted_by": g.GrantedBy}
	if g.Version != "" {
		payload["version"] = g.Version
	}
	if !g.ExpiresAt.IsZero() {
		payload["expires_at"] = g.ExpiresAt.UTC().Format("2006-01-02T15:04:05Z07:00")
	}
	return payload
}

package business

// The access interface (codefly.dev/access) as this host serves it: grants on
// a collection, a document or one exact version, beyond what a role on an
// installation reaches. Every decision is the shared access core's
// (libraries/authority-core/go/access) over the authority core this host
// already decides with and over the same store, so a grant, the identity it
// is decided on and the installation it may be made to are read from one
// database. What this host adds is the record in its audit journal.

import (
	"context"
	"errors"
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
	return access.New(core, grants, access.Config{Clock: core.Now})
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

// RecordAccessGrant, RecordAccessRevoke and RecordAccessForget file a change
// the access core made in this host's audit journal, in the organization it
// was made in: who granted or revoked, for which subject, on which reference,
// with which actions. The access core commits a change in its own transaction
// and offers no journal in it, so the record follows the commit through the
// durable emitter rather than sharing it.
func (s *Service) RecordAccessGrant(ctx context.Context, g domain.AccessGrant) {
	s.emit(ctx, "", ActorTypeSystem, EventAuthorityAccessGranted, "access_grant", g.ID, g.Organization, accessGrantPayload(g))
}

func (s *Service) RecordAccessRevoke(ctx context.Context, g domain.AccessGrant) {
	s.emit(ctx, "", ActorTypeSystem, EventAuthorityAccessRevoked, "access_grant", g.ID, g.Organization, accessGrantPayload(g))
}

func (s *Service) RecordAccessForget(ctx context.Context, organization, kind, resourceID, version string, everyVersion bool, forgotten int) {
	if forgotten == 0 {
		return
	}
	payload := map[string]any{"resource_kind": kind, "resource": resourceID, "forgotten": forgotten}
	if version != "" {
		payload["version"] = version
	}
	if everyVersion {
		payload["every_version"] = true
	}
	s.emit(ctx, "", ActorTypeSystem, EventAuthorityAccessForgotten, "access_grant", kind+"/"+resourceID, organization, payload)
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

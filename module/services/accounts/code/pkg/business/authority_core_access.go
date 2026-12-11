package business

// The access interface (codefly.dev/access) as this host serves it: grants on
// a collection, a document or one exact version, beyond what a role on an
// installation reaches. Every decision is the shared access core's
// (libraries/authority-core/go/access) over the authority core this host
// already decides with and over the same store, so a grant, the identity it
// is decided on and the installation it may be made to are read from one
// database. What this host adds is the record in its audit journal, written
// in the transaction that makes each change (journalAccess, the access core's
// own journal hook).

import (
	"context"
	"errors"
	"fmt"
	"strconv"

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
// A context of this host's installed content-read class (AUTHZ.md, "Explicit
// installed content-read delegation") is verified by the Work Context service
// that minted it and decided here on its owner alone: accessAuthority and
// installedContentRead (authority_core_access_installed_read.go).
func (s *Service) newAccessService(core *authority.Service) (*access.Service, error) {
	store, ok := s.store.(AuthorityCoreStore)
	if !ok {
		return nil, ErrAccessUnconfigured
	}
	records := store.AuthorityCoreWithConsent(s.moduleConsent)
	grants, ok := records.(access.Store)
	if !ok {
		return nil, ErrAccessUnconfigured
	}
	return access.New(accessAuthority{Service: core, store: records, s: s}, grants,
		access.Config{Clock: core.Now, InstalledContentRead: s.installedContentRead, Journal: s.journalAccess})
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

// journalAccess is the access core's journal (access.Config.Journal): this
// host's audit record of a grant made or refreshed, a grant revoked, and
// grants ended because what they were on or made to is gone, written in the
// transaction that makes the change. The core calls it last in its write
// transaction, and the uninstall calls it through access.EndInstallationGrants
// (journalAuthorityAndAccess), so no grant ends unrecorded on any path. A
// change that does not commit records nothing, and a record that cannot be
// written fails the change.
//
// Each record is filed under who made the change (the person who granted or
// revoked; a module forgetting its own reference and the host uninstalling
// are the system's) and names the module serving the kind:
//
//   - a grant made or refreshed, under the grant's id: the reference, the
//     subject, the actions, when it expires and who granted it;
//   - a grant revoked, under the grant's id: the reference, the subject, the
//     actions it gave and who had granted it (the row is gone when the
//     journal is told, so the record is where that is kept);
//   - the grants on a reference its module removed, one record under the
//     reference's id, as revocations (the procedure's declared event): the
//     reference, whether every version went, how many grants ended, and each
//     one's id and whom it was made to;
//   - an uninstalled installation's grants, one record under the
//     installation's id: how many ended, and each one's id and reference.
//
// The core names each grant ended up to access.JournaledGrantsLimit of them;
// past it the record carries the count and the SHA-256 of the ids in place of
// the ids (grant_ids_sha256), and says so by carrying no list.
func (s *Service) journalAccess(_ context.Context, tx access.Tx, e domain.Event) error {
	bound, ok := tx.(boundTx)
	if !ok {
		return errors.New("the access transaction binds no context to record its audit in")
	}
	// Platform-scoped, the organization named in the payload, as every other
	// change of the core is recorded: the transaction is the control plane's.
	payload := map[string]any{"organization": e.Organization}
	for field, detail := range map[string]string{"module": "module", "resource_kind": "kind", "resource": "resource_id", "version": "version",
		"subject_kind": "subject_kind", "subject": "subject_id", "actions": "actions", "expires_at": "expires_at", "reason": "reason",
		"granted_by": "granted_by", "grant_ids_sha256": "grant_ids_sha256"} {
		if value := e.Detail[detail]; value != "" {
			payload[field] = value
		}
	}
	// The grants a change ended, each by id beside what the core names of it.
	// The core joins each list with commas and escapes a comma or a percent
	// sign inside a name (access.JoinNames): a resource id may hold either.
	// Each list is read back with the core's own reader, so the record keeps
	// every name as it is and the lists of one record line up entry for
	// entry; split on commas here, a name holding one is cut in two, or kept
	// in the core's escaped spelling.
	for _, list := range []string{"grant_ids", "subjects", "references"} {
		if value := e.Detail[list]; value != "" {
			payload[list] = access.SplitNames(value)
		}
	}
	actorID, actorType := authorityActor(e.Actor)
	var err error
	switch e.Kind {
	case domain.AccessGranted:
		err = s.emitTx(bound.Context(), actorID, actorType, EventAuthorityAccessGranted, "access_grant", e.Subject, "", payload)
	case domain.AccessRevoked:
		err = s.emitTx(bound.Context(), actorID, actorType, EventAuthorityAccessRevoked, "access_grant", e.Subject, "", payload)
	case domain.AccessForgotten:
		ended, counted := strconv.Atoi(e.Detail["grants"])
		if counted != nil {
			return fmt.Errorf("record %s: the grants ended are not counted: %w", e.Kind, counted)
		}
		payload["forgotten"] = ended
		if e.Detail["reason"] != string(domain.InstallationUninstalled) {
			// The grants on a reference its serving module removed.
			if every, err := strconv.ParseBool(e.Detail["every_version"]); err == nil {
				payload["every_version"] = every
			}
			err = s.emitTx(bound.Context(), actorID, actorType, EventAuthorityAccessRevoked, "access_reference", e.Subject, "", payload)
			break
		}
		err = s.emitTx(bound.Context(), actorID, actorType, EventAuthorityAccessForgotten, "installation", e.Subject, "", payload)
	default:
		return nil
	}
	if err != nil {
		return fmt.Errorf("record %s: %w", e.Kind, err)
	}
	return nil
}

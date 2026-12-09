package infra

// The shared access core's grants over this host's Postgres (access.Store,
// migration 83). The grants live in the authority core's own transaction:
// coreTx carries them, so an uninstall forgets an installation's grants in
// the transaction that uninstalls it (access.Journal), and a decision reads
// the grants and the identity it is decided on from one database.
//
// This store keeps the grants' revision per organization and no order of the
// other changes that can alter a decision (a team's members, a role), so it
// answers the sequence the contract allows such a store (a zero epoch and the
// revision), and the host leaves access.Config.MinRevisions false: a request
// naming a revision minimum is refused, never ignored.

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/codefly-dev/authority/libraries/authority-core/go/access"
	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	"github.com/jackc/pgx/v5"
)

var (
	_ access.Store = AuthorityCoreStore{}
	_ access.Tx    = coreTx{}
)

// ReadAccess runs fn over one snapshot of the grants: the authority's own
// Read, so a question's snapshot answers both.
func (c AuthorityCoreStore) ReadAccess(ctx context.Context, fn func(access.Tx) error) error {
	return c.Read(ctx, func(tx authority.Tx) error { return fn(tx.(coreTx)) })
}

// WriteAccess runs fn as one serializable transaction, as Write does.
func (c AuthorityCoreStore) WriteAccess(ctx context.Context, fn func(access.Tx) error) error {
	return c.Write(ctx, func(tx authority.Tx) error { return fn(tx.(coreTx)) })
}

type storedAccessSource struct {
	Organization string `json:"organization"`
	Kind         string `json:"kind"`
	ResourceID   string `json:"resource_id"`
	Version      string `json:"version,omitempty"`
	SubjectKind  string `json:"subject_kind"`
	SubjectID    string `json:"subject_id"`
	ID           string `json:"id"`
}

const coreAccessColumns = `organization_id, resource_kind, resource_id, version, subject_kind, subject_id, id, actions, expires_at, granted_by, created_at, sources`

func scanCoreAccessGrant(row pgx.Row) (domain.AccessGrant, error) {
	var g domain.AccessGrant
	var subjectKind string
	var actions, sources []byte
	var expires *time.Time
	if err := row.Scan(&g.Organization, &g.Kind, &g.ResourceID, &g.Version, &subjectKind, &g.Subject.ID, &g.ID, &actions, &expires, &g.GrantedBy, &g.CreatedAt, &sources); err != nil {
		return g, err
	}
	g.Subject.Kind, g.CreatedAt = domain.AccessSubjectKind(subjectKind), g.CreatedAt.UTC()
	if expires != nil {
		g.ExpiresAt = expires.UTC()
	}
	if err := json.Unmarshal(actions, &g.Actions); err != nil {
		return g, fmt.Errorf("access grant %s: stored actions do not read: %w", g.ID, err)
	}
	var stored []storedAccessSource
	if err := json.Unmarshal(sources, &stored); err != nil {
		return g, fmt.Errorf("access grant %s: stored sources do not read: %w", g.ID, err)
	}
	for _, s := range stored {
		g.Sources = append(g.Sources, domain.AccessSource{ID: s.ID, Key: domain.AccessKey{Organization: s.Organization, Kind: s.Kind, ResourceID: s.ResourceID, Version: s.Version,
			Subject: domain.AccessSubject{Kind: domain.AccessSubjectKind(s.SubjectKind), ID: s.SubjectID}}})
	}
	return g, nil
}

const coreAccessKey = `organization_id = $1 AND resource_kind = $2 AND resource_id = $3 AND version = $4 AND subject_kind = $5 AND subject_id = $6`

func accessKeyArgs(key domain.AccessKey) []any {
	return []any{key.Organization, key.Kind, key.ResourceID, key.Version, string(key.Subject.Kind), key.Subject.ID}
}

// AccessGrant answers the grant at key, expired or not.
func (t coreTx) AccessGrant(key domain.AccessKey) (domain.AccessGrant, error) {
	g, err := scanCoreAccessGrant(t.q.QueryRow(t.ctx, `SELECT `+coreAccessColumns+` FROM public.authority_core_access_grants WHERE `+coreAccessKey, accessKeyArgs(key)...))
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.AccessGrant{}, coreMissing("access grant", key.Kind+"/"+key.ResourceID)
	}
	return g, err
}

// bumpAccessRevision moves organization's revision: once per change.
func (t coreTx) bumpAccessRevision(organization string) error {
	_, err := t.q.Exec(t.ctx, `
		INSERT INTO public.authority_core_access_revisions (organization_id, revision) VALUES ($1, 1)
		ON CONFLICT (organization_id) DO UPDATE SET revision = public.authority_core_access_revisions.revision + 1`, organization)
	return err
}

// PutAccessGrant writes g at its natural key, replacing the grant there.
func (t coreTx) PutAccessGrant(g domain.AccessGrant) error {
	if err := t.mustWrite(); err != nil {
		return err
	}
	actions, err := json.Marshal(append([]string{}, g.Actions...))
	if err != nil {
		return err
	}
	stored := make([]storedAccessSource, 0, len(g.Sources))
	for _, s := range g.Sources {
		stored = append(stored, storedAccessSource{Organization: s.Key.Organization, Kind: s.Key.Kind, ResourceID: s.Key.ResourceID, Version: s.Key.Version,
			SubjectKind: string(s.Key.Subject.Kind), SubjectID: s.Key.Subject.ID, ID: s.ID})
	}
	sources, err := json.Marshal(stored)
	if err != nil {
		return err
	}
	var expires *time.Time
	if !g.ExpiresAt.IsZero() {
		until := g.ExpiresAt.UTC()
		expires = &until
	}
	if _, err := t.q.Exec(t.ctx, `
		INSERT INTO public.authority_core_access_grants (`+coreAccessColumns+`)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
		ON CONFLICT (organization_id, resource_kind, resource_id, version, subject_kind, subject_id) DO UPDATE SET
		       id = EXCLUDED.id, actions = EXCLUDED.actions, expires_at = EXCLUDED.expires_at, granted_by = EXCLUDED.granted_by,
		       created_at = EXCLUDED.created_at, sources = EXCLUDED.sources`,
		append(accessKeyArgs(g.AccessKey), g.ID, actions, expires, g.GrantedBy, g.CreatedAt.UTC(), sources)...); err != nil {
		return err
	}
	return t.bumpAccessRevision(g.Organization)
}

// DeleteAccessGrant removes the grant at key and reports whether there was one.
func (t coreTx) DeleteAccessGrant(key domain.AccessKey) (bool, error) {
	if err := t.mustWrite(); err != nil {
		return false, err
	}
	tag, err := t.q.Exec(t.ctx, `DELETE FROM public.authority_core_access_grants WHERE `+coreAccessKey, accessKeyArgs(key)...)
	if err != nil || tag.RowsAffected() == 0 {
		return false, err
	}
	return true, t.bumpAccessRevision(key.Organization)
}

// accessGrantsWhere lists organization's grants where admits, live at now
// (every one when now is zero), ordered by kind, id, version and subject, by
// their bytes, whatever the database's collation.
func (t coreTx) accessGrantsWhere(organization string, now time.Time, where string, args ...any) ([]domain.AccessGrant, error) {
	query := `SELECT ` + coreAccessColumns + ` FROM public.authority_core_access_grants g WHERE organization_id = $1 AND ` + where
	args = append([]any{organization}, args...)
	if !now.IsZero() {
		args = append(args, now.UTC())
		query += fmt.Sprintf(` AND (expires_at IS NULL OR expires_at > $%d)`, len(args))
	}
	rows, err := t.q.Query(t.ctx, query, args...)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (domain.AccessGrant, error) { return scanCoreAccessGrant(row) })
	if err != nil {
		return nil, err
	}
	slices.SortFunc(out, func(a, b domain.AccessGrant) int {
		return cmp.Or(cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.ResourceID, b.ResourceID), cmp.Compare(a.Version, b.Version),
			cmp.Compare(a.Subject.Kind, b.Subject.Kind), cmp.Compare(a.Subject.ID, b.Subject.ID))
	})
	return out, nil
}

// AccessGrantsOn lists organization's grants on any of refs, every version of
// each, that are live at now.
func (t coreTx) AccessGrantsOn(organization string, refs []access.Ref, now time.Time) ([]domain.AccessGrant, error) {
	if len(refs) == 0 {
		return nil, nil
	}
	kinds, ids := make([]string, len(refs)), make([]string, len(refs))
	for i, ref := range refs {
		kinds[i], ids[i] = ref.Kind, ref.ResourceID
	}
	return t.accessGrantsWhere(organization, now, `EXISTS (SELECT 1 FROM unnest($2::text[], $3::text[]) AS r(kind, id) WHERE r.kind = g.resource_kind AND r.id = g.resource_id)`, kinds, ids)
}

// AccessGrantsTo lists organization's grants held by any of subjects that are
// live at now.
func (t coreTx) AccessGrantsTo(organization string, subjects []domain.AccessSubject, now time.Time) ([]domain.AccessGrant, error) {
	if len(subjects) == 0 {
		return nil, nil
	}
	kinds, ids := make([]string, len(subjects)), make([]string, len(subjects))
	for i, s := range subjects {
		kinds[i], ids[i] = string(s.Kind), s.ID
	}
	return t.accessGrantsWhere(organization, now, `EXISTS (SELECT 1 FROM unnest($2::text[], $3::text[]) AS s(kind, id) WHERE s.kind = g.subject_kind AND s.id = g.subject_id)`, kinds, ids)
}

// DeleteAccessGrantsTo removes every grant of organization held by subject and
// answers how many there were; the revision moves once when there were any.
func (t coreTx) DeleteAccessGrantsTo(organization string, subject domain.AccessSubject) (int, error) {
	if err := t.mustWrite(); err != nil {
		return 0, err
	}
	tag, err := t.q.Exec(t.ctx, `DELETE FROM public.authority_core_access_grants WHERE organization_id = $1 AND subject_kind = $2 AND subject_id = $3`,
		organization, string(subject.Kind), subject.ID)
	if err != nil || tag.RowsAffected() == 0 {
		return 0, err
	}
	return int(tag.RowsAffected()), t.bumpAccessRevision(organization)
}

// AccessRevision names the state of organization's grants, from 1.
func (t coreTx) AccessRevision(organization string) (uint64, error) {
	var revision int64
	err := t.q.QueryRow(t.ctx, `SELECT COALESCE((SELECT revision FROM public.authority_core_access_revisions WHERE organization_id = $1), 0)`, organization).Scan(&revision)
	return uint64(revision) + 1, err
}

// AccessSequence is the answer of a store that keeps no order of every change
// that can alter a decision: a zero epoch and the grants' revision.
func (t coreTx) AccessSequence(organization string) (access.Sequence, error) {
	revision, err := t.AccessRevision(organization)
	return access.Sequence{Value: revision}, err
}

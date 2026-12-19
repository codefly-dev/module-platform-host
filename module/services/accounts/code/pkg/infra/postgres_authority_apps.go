//go:build hostedapps

package infra

import (
	"errors"
	"time"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	"github.com/jackc/pgx/v5"
)

var _ authority.AppTx = coreTx{}

// AppPolicy reads the approved projection and its ordered grants in the
// installation's snapshot. An empty set of grants still protects the page.
func (t coreTx) AppPolicy(organization, installationID string) (domain.AppPolicy, error) {
	org, ok := asUUID(organization)
	if !ok {
		return domain.AppPolicy{}, coreMissing("app policy", installationID)
	}
	var p domain.AppPolicy
	err := t.q.QueryRow(t.ctx, `
		SELECT p.organization_id::text, p.installation_id, p.target, p.generation, p.digest,
		       i.app_revision, p.apps, p.suspended,
		       (SELECT jsonb_agg(jsonb_build_object('app', g.app, 'team', g.team_id, 'role', g.role) ORDER BY g.position)
		          FROM public.authority_core_app_grants g
		         WHERE g.organization_id = p.organization_id AND g.installation_id = p.installation_id)
		  FROM public.authority_core_app_policies p
		  JOIN public.authority_core_installations i ON i.organization_id = p.organization_id AND i.id = p.installation_id
		 WHERE p.organization_id = $1 AND p.installation_id = $2`, org, installationID).
		Scan(&p.Organization, &p.InstallationID, &p.Target, &p.Generation, &p.Digest,
			&p.Revision, &p.Apps, &p.Suspended, &p.Grants)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.AppPolicy{}, coreMissing("app policy", installationID)
	}
	return p, err
}

// PutAppPolicy consumes the installation revision Authority just wrote. The
// previous app revision can be several revisions behind (other installation
// changes also move the seal). Never reuse one, even after DeleteAppPolicy.
func (t coreTx) PutAppPolicy(p domain.AppPolicy) error {
	if err := t.mustWrite(); err != nil {
		return err
	}
	org, ok := asUUID(p.Organization)
	if !ok {
		return coreMissing("organization", p.Organization)
	}
	for _, g := range p.Grants {
		if team, ok := asUUID(g.Team); !ok || team.String() != g.Team {
			return coreMissing("team", g.Team)
		}
	}
	tag, err := t.q.Exec(t.ctx, `
		WITH advanced AS (
		    UPDATE public.authority_core_installations SET app_revision = revision
		     WHERE organization_id = $1 AND id = $2 AND target = $3 AND status = 'active'
		       AND revision = $4 AND app_revision < revision
		    RETURNING organization_id, id, target
		)
		INSERT INTO public.authority_core_app_policies
		       (organization_id, installation_id, target, generation, digest, apps, suspended)
		SELECT organization_id, id, target, $5, $6, $7, $8 FROM advanced
		ON CONFLICT (organization_id, installation_id) DO UPDATE SET
		       generation = EXCLUDED.generation, digest = EXCLUDED.digest,
		       apps = EXCLUDED.apps, suspended = EXCLUDED.suspended`,
		org, p.InstallationID, p.Target, p.Revision, p.Generation, p.Digest, p.Apps, p.Suspended)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return authority.ErrConflict
	}
	_, err = t.q.Exec(t.ctx, `
		DELETE FROM public.authority_core_app_grants
		 WHERE organization_id = $1 AND installation_id = $2`, org, p.InstallationID)
	if err != nil || len(p.Grants) == 0 {
		return err
	}
	_, err = t.q.Exec(t.ctx, `
		INSERT INTO public.authority_core_app_grants (organization_id, installation_id, app, team_id, role, position)
		SELECT $1, $2, g->>'app', (g->>'team')::uuid, g->>'role', n
		  FROM jsonb_array_elements($3::jsonb) WITH ORDINALITY AS grants(g, n)`, org, p.InstallationID, p.Grants)
	return err
}

// DeleteAppPolicy removes all app grants by cascade. Repeated uninstalls
// and uninstalls of ordinary installations have nothing to remove.
func (t coreTx) DeleteAppPolicy(organization, installationID string) error {
	if err := t.mustWrite(); err != nil {
		return err
	}
	org, ok := asUUID(organization)
	if !ok {
		return coreMissing("organization", organization)
	}
	_, err := t.q.Exec(t.ctx, `
		DELETE FROM public.authority_core_app_policies
		 WHERE organization_id = $1 AND installation_id = $2`, org, installationID)
	return err
}

var _ authority.AppAdmissionTx = coreTx{}

// Admission markers share the nonce ledger's expiration and replica visibility.
// Their domain-separated keys can never match a capability nonce.
func (t coreTx) PutAppAdmission(key string, now, until time.Time) error {
	if !until.After(now) {
		return domain.Refuse("app admission expired")
	}
	_, err := t.q.Exec(t.ctx, `INSERT INTO public.authority_core_replay(nonce,retain_until) VALUES ($1,$2)`, key, until)
	return err
}

func (t coreTx) AppAdmitted(key string, now time.Time) (bool, error) {
	var ok bool
	err := t.q.QueryRow(t.ctx, `SELECT EXISTS (SELECT FROM public.authority_core_replay WHERE nonce=$1 AND retain_until > GREATEST(now(),$2::timestamptz))`, key, now).Scan(&ok)
	return ok, err
}

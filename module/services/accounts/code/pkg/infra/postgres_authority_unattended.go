package infra

// What the authority core reads for work nobody is present for, over this
// host's Postgres (migration 85): the synthetic identities the host's
// operator configured and what each agent's tools declare
// (business.UnattendedTx). The methods are coreTx's, so both are read in the
// snapshot a decision is made in, and a synthetic identity is removed in the
// transaction that removes every role granted to it.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	"github.com/jackc/pgx/v5"

	"accounts/pkg/business"
)

var (
	_ business.UnattendedStore = AuthorityCoreStore{}
	_ business.UnattendedTx    = coreTx{}
)

// ReadUnattended runs fn over one snapshot of the records: the authority's
// own Read, so a question's snapshot answers it.
func (c AuthorityCoreStore) ReadUnattended(ctx context.Context, fn func(authority.Tx, business.UnattendedTx) error) error {
	return c.Read(ctx, func(tx authority.Tx) error { return fn(tx, tx.(coreTx)) })
}

// WriteUnattended runs fn as one serializable transaction, as Write does. A
// core write made under the transaction's context (coreTx.Context) joins it.
func (c AuthorityCoreStore) WriteUnattended(ctx context.Context, fn func(authority.Tx, business.UnattendedTx) error) error {
	return c.Write(ctx, func(tx authority.Tx) error { return fn(tx, tx.(coreTx)) })
}

// SyntheticIdentity answers the identity configured under id, ErrNotFound
// when none is. An id outside the reserved namespace names none: the table
// admits no such row.
func (t coreTx) SyntheticIdentity(id string) (domain.SyntheticIdentity, error) {
	identity := domain.SyntheticIdentity{ID: id}
	var minters []byte
	err := t.q.QueryRow(t.ctx, `SELECT organization_id, minters FROM public.authority_core_synthetic_identities WHERE id = $1`, id).Scan(&identity.Organization, &minters)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.SyntheticIdentity{}, coreMissing("synthetic identity", id)
	}
	if err != nil {
		return domain.SyntheticIdentity{}, err
	}
	if err := json.Unmarshal(minters, &identity.Minters); err != nil {
		return domain.SyntheticIdentity{}, fmt.Errorf("synthetic identity %s: stored minters do not read: %w", id, err)
	}
	return identity, nil
}

// PutSyntheticIdentity configures one, replacing what was configured under
// its id.
func (t coreTx) PutSyntheticIdentity(identity domain.SyntheticIdentity) error {
	if err := t.mustWrite(); err != nil {
		return err
	}
	minters, err := json.Marshal(identity.Minters)
	if err != nil {
		return err
	}
	_, err = t.q.Exec(t.ctx, `
		INSERT INTO public.authority_core_synthetic_identities (id, organization_id, minters) VALUES ($1, $2, $3)
		ON CONFLICT (id) DO UPDATE SET organization_id = EXCLUDED.organization_id, minters = EXCLUDED.minters`,
		identity.ID, identity.Organization, minters)
	return err
}

// DeleteSyntheticIdentity withdraws one, answering whether it was configured.
func (t coreTx) DeleteSyntheticIdentity(id string) (bool, error) {
	if err := t.mustWrite(); err != nil {
		return false, err
	}
	tag, err := t.q.Exec(t.ctx, `DELETE FROM public.authority_core_synthetic_identities WHERE id = $1`, id)
	return tag.RowsAffected() > 0, err
}

// syntheticGrantStands refuses a role granted to an id of the reserved
// namespace that names no configured identity, read in the transaction that
// writes the grant. The core admits the grant on what the host's
// configuration answered before this transaction wrote; a removal that
// committed in between has already removed the identity's grants, and a
// grant written after it would stand for whoever is configured under the id
// next. Under SERIALIZABLE the two transactions conflict on this read and on
// the removal's read of the grants, so one of them is retried.
func (t coreTx) syntheticGrantStands(g domain.RoleGrant) error {
	if !authority.IsSyntheticID(g.PersonID) {
		return nil
	}
	if _, err := t.SyntheticIdentity(g.PersonID); errors.Is(err, domain.ErrNotFound) {
		return domain.Refuse("%s is not a configured synthetic identity, so it is granted no role", g.PersonID)
	} else if err != nil {
		return err
	}
	return nil
}

// storedAgentTool is one tool of an agent's declaration as stored.
type storedAgentTool struct {
	Name     string        `json:"name"`
	Audience string        `json:"audience"`
	Scopes   []storedScope `json:"scopes,omitempty"`
}

// AgentTools answers what the tools of organization's installation of target
// declare. declared is false when no declaration is kept for it; a kept
// declaration of no tool is declared, with none.
func (t coreTx) AgentTools(organization, target string) ([]domain.AgentTool, bool, error) {
	var raw []byte
	err := t.q.QueryRow(t.ctx, `SELECT tools FROM public.authority_core_agent_tools WHERE organization_id = $1 AND target = $2`, organization, target).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	var stored []storedAgentTool
	if err := json.Unmarshal(raw, &stored); err != nil {
		// Never read as no declaration: that would leave the agent unbounded.
		return nil, false, fmt.Errorf("agent tools of %s at %s: the stored declaration does not read: %w", target, organization, err)
	}
	tools := make([]domain.AgentTool, 0, len(stored))
	for _, tool := range stored {
		tools = append(tools, domain.AgentTool{Name: tool.Name, Audience: tool.Audience, Scopes: loadScopes(tool.Scopes)})
	}
	return tools, true, nil
}

// AgentToolTargets are the targets organization keeps a declaration for, in
// order.
func (t coreTx) AgentToolTargets(organization string) ([]string, error) {
	rows, err := t.q.Query(t.ctx, `SELECT target FROM public.authority_core_agent_tools WHERE organization_id = $1 ORDER BY target`, organization)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// PutAgentTools keeps the whole declaration of organization's installation of
// target, replacing what was kept.
func (t coreTx) PutAgentTools(organization, target string, tools []domain.AgentTool) error {
	if err := t.mustWrite(); err != nil {
		return err
	}
	stored := make([]storedAgentTool, 0, len(tools))
	for _, tool := range tools {
		stored = append(stored, storedAgentTool{Name: tool.Name, Audience: tool.Audience, Scopes: storeScopes(tool.Scopes)})
	}
	raw, err := json.Marshal(stored)
	if err != nil {
		return err
	}
	_, err = t.q.Exec(t.ctx, `
		INSERT INTO public.authority_core_agent_tools (organization_id, target, tools) VALUES ($1, $2, $3)
		ON CONFLICT (organization_id, target) DO UPDATE SET tools = EXCLUDED.tools`, organization, target, raw)
	return err
}

// DeleteAgentTools forgets the declaration, answering whether one was kept.
func (t coreTx) DeleteAgentTools(organization, target string) (bool, error) {
	if err := t.mustWrite(); err != nil {
		return false, err
	}
	tag, err := t.q.Exec(t.ctx, `DELETE FROM public.authority_core_agent_tools WHERE organization_id = $1 AND target = $2`, organization, target)
	return tag.RowsAffected() > 0, err
}

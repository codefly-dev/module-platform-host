package business

// Work nobody is present for, as this host serves it: synthetic identities
// (unattended test identities for smoke tests and evaluation runs) and the
// bound an agent's tools put on what it is issued. Every decision is the
// shared core's (authority.Config.SyntheticIdentities, authority.Config.AgentTools):
// who may mint an identity and where, that its minter is a delivered module
// installed at its organization, what an agent's capability is cut to and
// when one already issued is refused. This host keeps the two records the
// core reads (migration 85) and the operator's acts that write them, each
// journalled in the transaction that makes it.
//
// Neither is a call of a host interface, and no product surface calls them
// yet: configuring an identity or declaring an agent's tools is the host
// operator's act, as suspending an organisation is (authority_core_suspension.go).

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
)

// UnattendedTx is the authority core's transaction as it keeps the records
// of unattended work: the configured synthetic identities and each agent's
// tool declaration.
type UnattendedTx interface {
	// SyntheticIdentity answers the identity configured under id, and an
	// error wrapping domain.ErrNotFound when none is.
	SyntheticIdentity(id string) (domain.SyntheticIdentity, error)
	PutSyntheticIdentity(domain.SyntheticIdentity) error
	// DeleteSyntheticIdentity answers whether one was configured under id.
	DeleteSyntheticIdentity(id string) (bool, error)
	// AgentTools answers the declaration kept for organization's installation
	// of target; declared is false when none is kept.
	AgentTools(organization, target string) (tools []domain.AgentTool, declared bool, err error)
	// AgentToolTargets are the targets organization keeps a declaration for.
	AgentToolTargets(organization string) ([]string, error)
	PutAgentTools(organization, target string, tools []domain.AgentTool) error
	DeleteAgentTools(organization, target string) (bool, error)
}

// UnattendedStore is an authority core store whose transactions keep the
// records of unattended work. A read answers from the snapshot of the
// question asking, when it has one; a write is the core's own serializable
// transaction, and a core write made under its context joins it.
type UnattendedStore interface {
	ReadUnattended(ctx context.Context, fn func(authority.Tx, UnattendedTx) error) error
	WriteUnattended(ctx context.Context, fn func(authority.Tx, UnattendedTx) error) error
}

// ErrUnattendedUnconfigured reports an act on a synthetic identity or an
// agent's tools this host cannot keep: the authority core is not built, or
// its store keeps neither record.
var ErrUnattendedUnconfigured = errors.New("this host keeps no synthetic identities and no agent tool declarations")

// unattendedSource answers the core what this host configured, from the
// store the core decides over (authority.SyntheticSource, authority.AgentToolSource).
//
// The core reads a synthetic identity from inside a transaction of the store
// (its overlay answers Person and Member through this source) and hands the
// source the context it opened that transaction with, never the transaction.
// Inside a question's snapshot (WithAuthoritySnapshot: every Issue and Check
// of the host interface) the read below is answered from that snapshot.
// Outside one it is a second read transaction, opened while the first is
// held, for an id in the reserved namespace alone.
type unattendedSource struct{ store UnattendedStore }

func (u unattendedSource) SyntheticIdentity(ctx context.Context, id string) (domain.SyntheticIdentity, error) {
	var identity domain.SyntheticIdentity
	err := u.store.ReadUnattended(ctx, func(_ authority.Tx, records UnattendedTx) (err error) {
		identity, err = records.SyntheticIdentity(id)
		return err
	})
	if err != nil {
		return domain.SyntheticIdentity{}, err
	}
	return identity, nil
}

// AgentTools answers what the tools of the agent that is principal declare:
// the declaration kept for its organization's installation of its solution.
//
// An agent with no declaration of its own is bounded by its role, its
// binding and its approved reach alone, unless its organization keeps a
// declaration that bounds no agent now (its target is withdrawn or
// uninstalled since it was declared): "no declaration" cannot then be told
// from a declaration that missed, and the agent is refused, never left
// unbounded, until that declaration names an installed solution again or is
// withdrawn.
func (u unattendedSource) AgentTools(ctx context.Context, principal string) ([]domain.AgentTool, bool, error) {
	var tools []domain.AgentTool
	var declared bool
	err := u.store.ReadUnattended(ctx, func(tx authority.Tx, records UnattendedTx) error {
		inst, err := tx.InstallationByPrincipal(principal)
		if errors.Is(err, domain.ErrNotFound) {
			return nil
		}
		if err != nil {
			// Never read as "no declaration": that would leave the agent unbounded.
			return fmt.Errorf("agent %s: its installation could not be read, so its tools cannot bound it: %w", principal, err)
		}
		if tools, declared, err = records.AgentTools(inst.Organization, inst.Target); err != nil || declared {
			return err
		}
		waiting, err := unboundAgentTools(tx, records, inst.Organization)
		if err != nil {
			return err
		}
		if len(waiting) > 0 {
			return domain.Refuse("agent %s (%s at %s) has no tool declaration, and this host keeps one that bounds no agent (%s): until it names an installed solution, or is withdrawn, an agent of %s with no declaration is issued nothing",
				principal, inst.Target, inst.Organization, strings.Join(waiting, "; "), inst.Organization)
		}
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	return tools, declared, nil
}

// unboundAgentTools names each declaration organization keeps that bounds no
// agent now ("<target>: why").
func unboundAgentTools(tx authority.Tx, records UnattendedTx, organization string) ([]string, error) {
	targets, err := records.AgentToolTargets(organization)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, target := range targets {
		why, err := agentOf(tx, organization, target)
		if err != nil {
			return nil, err
		}
		if why != "" {
			out = append(out, target+": "+why)
		}
	}
	return out, nil
}

// agentOf answers why a declaration for organization's installation of
// target bounds no agent now, and nothing when it bounds one: the
// organization is one this host holds, the target a composed solution, and
// it is installed there.
func agentOf(tx authority.Tx, organization, target string) (why string, err error) {
	if _, err := tx.Organization(organization); errors.Is(err, domain.ErrNotFound) {
		return fmt.Sprintf("unknown organization %q", organization), nil
	} else if err != nil {
		return "", err
	}
	m, err := tx.ModuleNamed(target)
	if errors.Is(err, domain.ErrNotFound) || (err == nil && m.Kind != domain.KindSolution) {
		return fmt.Sprintf("%q is no composed solution, so the declaration bounds no agent", target), nil
	}
	if err != nil {
		return "", err
	}
	installations, err := tx.Installations(organization)
	if err != nil {
		return "", err
	}
	if !slices.ContainsFunc(installations, func(inst domain.Installation) bool { return inst.Target == target && inst.Status == domain.Active }) {
		return fmt.Sprintf("%s is not installed at %s, so the declaration bounds no agent", target, organization), nil
	}
	return "", nil
}

// unattendedStore is the store the operator's acts write, with the core they
// are decided beside.
func (s *Service) unattendedStore(operator, what string) (UnattendedStore, *authority.Service, error) {
	if strings.TrimSpace(operator) == "" {
		return nil, nil, fmt.Errorf("%s by the host names the operator who acted", what)
	}
	core, err := s.AuthorityCore()
	if err != nil {
		return nil, nil, err
	}
	store, ok := s.store.(AuthorityCoreStore)
	if !ok {
		return nil, nil, ErrUnattendedUnconfigured
	}
	records, ok := store.AuthorityCoreWithConsent(s.moduleConsent).(UnattendedStore)
	if !ok {
		return nil, nil, ErrUnattendedUnconfigured
	}
	return records, core, nil
}

// journalContext is the context an operator's act is journalled in: the
// transaction that makes it. Each record is platform-scoped, the organization
// named in the payload, as every other change of the core's records is.
func journalContext(tx authority.Tx) (context.Context, error) {
	bound, ok := tx.(boundTx)
	if !ok {
		return nil, errors.New("the authority core's transaction binds no context to record its audit in")
	}
	return bound.Context(), nil
}

// ConfigureSyntheticIdentityAsOperator configures one synthetic identity, or
// replaces the minters of one already configured, as the host's operator.
// It is refused when the id is outside the reserved namespace (every other
// id is, or may become, a real member's, and a synthetic identity is never
// one), when it names no minter, or an organization this host does not hold;
// and an identity is never moved to another organization: it is removed,
// which ends what it was granted, and configured again.
//
// Configuring grants nothing. The identity holds what an administrator
// grants it on an installation, as anyone does, and whether a workload may
// mint it is the core's decision at each mint.
func (s *Service) ConfigureSyntheticIdentityAsOperator(ctx context.Context, operator string, identity domain.SyntheticIdentity) error {
	records, _, err := s.unattendedStore(operator, "a synthetic identity configured")
	if err != nil {
		return err
	}
	if !authority.IsSyntheticID(identity.ID) || identity.ID == authority.SyntheticPrefix {
		return domain.Refuse("synthetic identity %q: its id opens with %q and names something after it; every other id is, or may become, a real member's", identity.ID, authority.SyntheticPrefix)
	}
	minters := slices.Clone(identity.Minters)
	slices.Sort(minters)
	minters = slices.Compact(minters)
	if len(minters) == 0 || slices.Contains(minters, "") {
		return domain.Malformed("synthetic identity %s names no minter, or an empty one: only an allowlisted workload mints one", identity.ID)
	}
	identity.Minters = minters
	return records.WriteUnattended(ctx, func(tx authority.Tx, kept UnattendedTx) error {
		if _, err := tx.Organization(identity.Organization); errors.Is(err, domain.ErrNotFound) {
			return domain.Refuse("synthetic identity %s names organization %q, which this host does not hold", identity.ID, identity.Organization)
		} else if err != nil {
			return err
		}
		switch current, err := kept.SyntheticIdentity(identity.ID); {
		case err == nil && current.Organization != identity.Organization:
			return domain.Refuse("synthetic identity %s is tied to organization %s: it is removed, which ends what it was granted there, before it is configured at %s", identity.ID, current.Organization, identity.Organization)
		case err != nil && !errors.Is(err, domain.ErrNotFound):
			return err
		}
		if err := kept.PutSyntheticIdentity(identity); err != nil {
			return err
		}
		journal, err := journalContext(tx)
		if err != nil {
			return err
		}
		return s.emitTx(journal, "", ActorTypeSystem, EventAuthoritySyntheticIdentityConfigured, "synthetic_identity", identity.ID, "", map[string]any{"organization": identity.Organization, "actor": operator, "identity": identity.ID, "minters": identity.Minters})
	})
}

// RemoveSyntheticIdentityAsOperator withdraws one synthetic identity as the
// host's operator, and answers how many role grants ended with it. Nothing is
// minted for it again, every capability minted for it is refused wherever it
// is next presented, and every role granted to it is removed, so an identity
// configured again under the id starts with none. The id stays reserved.
//
// The identity's row, the removal of each of its grants (the core's
// ForgetSyntheticIdentity, which journals each as a revoke) and this act's
// own record are one transaction: the core's write joins the serializable
// transaction this opens, so there is no instant at which the identity is
// withdrawn and still holds a role, or holds none and is still configured.
// Removing an id nothing configures removes whatever grants stand for it and
// records nothing when there was none.
func (s *Service) RemoveSyntheticIdentityAsOperator(ctx context.Context, operator, id string) (int, error) {
	records, core, err := s.unattendedStore(operator, "a synthetic identity removed")
	if err != nil {
		return 0, err
	}
	if !authority.IsSyntheticID(id) {
		return 0, domain.Refuse("%s is no synthetic identity: only an id opening with %q is removed as one", id, authority.SyntheticPrefix)
	}
	purged := 0
	err = records.WriteUnattended(ctx, func(tx authority.Tx, kept UnattendedTx) error {
		bound, ok := tx.(boundTx)
		if !ok {
			return errors.New("the authority core's transaction binds no context for the removal of a synthetic identity's grants to join")
		}
		current, err := kept.SyntheticIdentity(id)
		configured := err == nil
		if err != nil && !errors.Is(err, domain.ErrNotFound) {
			return err
		}
		if _, err := kept.DeleteSyntheticIdentity(id); err != nil {
			return err
		}
		// Under the transaction's own context the core's write joins it.
		if purged, err = core.ForgetSyntheticIdentity(bound.Context(), id); err != nil {
			return err
		}
		if !configured && purged == 0 {
			return nil
		}
		payload := map[string]any{"actor": operator, "identity": id, "purged": purged}
		if configured {
			payload["organization"] = current.Organization
		}
		journal, err := journalContext(tx)
		if err != nil {
			return err
		}
		return s.emitTx(journal, "", ActorTypeSystem, EventAuthoritySyntheticIdentityRemoved, "synthetic_identity", id, "", payload)
	})
	if err != nil {
		return 0, err
	}
	return purged, nil
}

// DeclareAgentToolsAsOperator states, as the host's operator, what the tools
// of organization's installation of the solution target declare, replacing
// what was declared: its whole set. The core caps the agent's capability by
// it from the next issue and the next check. A declaration of no tool is a
// declaration: the agent is issued nothing.
//
// A declaration that names no agent bounds nobody and reads as a bound, so
// it is refused, never kept: the organization is one this host holds and
// the target a composed solution installed there.
func (s *Service) DeclareAgentToolsAsOperator(ctx context.Context, operator, organization, target string, tools []domain.AgentTool) error {
	records, _, err := s.unattendedStore(operator, "an agent's tools declared")
	if err != nil {
		return err
	}
	names := make([]string, 0, len(tools))
	for _, tool := range tools {
		if tool.Name == "" || tool.Audience == "" {
			return domain.Malformed("agent tools of %s at %s: a tool names itself and the audience it is held at", target, organization)
		}
		names = append(names, tool.Name+"@"+tool.Audience)
	}
	return records.WriteUnattended(ctx, func(tx authority.Tx, kept UnattendedTx) error {
		why, err := agentOf(tx, organization, target)
		if err != nil {
			return err
		}
		if why != "" {
			return domain.Refuse("agent tools of %s at %s: %s", target, organization, why)
		}
		if err := kept.PutAgentTools(organization, target, tools); err != nil {
			return err
		}
		journal, err := journalContext(tx)
		if err != nil {
			return err
		}
		return s.emitTx(journal, "", ActorTypeSystem, EventAuthorityAgentToolsDeclared, "agent_tools", target, "", map[string]any{"organization": organization, "actor": operator, "target": target, "tools": names})
	})
}

// WithdrawAgentToolsAsOperator forgets the declaration for one agent as the
// host's operator: it is bounded by its role, its binding and its approved
// reach alone again. Withdrawing one that is not kept changes and records
// nothing.
func (s *Service) WithdrawAgentToolsAsOperator(ctx context.Context, operator, organization, target string) error {
	records, _, err := s.unattendedStore(operator, "an agent's tools withdrawn")
	if err != nil {
		return err
	}
	return records.WriteUnattended(ctx, func(tx authority.Tx, kept UnattendedTx) error {
		existed, err := kept.DeleteAgentTools(organization, target)
		if err != nil || !existed {
			return err
		}
		journal, err := journalContext(tx)
		if err != nil {
			return err
		}
		return s.emitTx(journal, "", ActorTypeSystem, EventAuthorityAgentToolsWithdrawn, "agent_tools", target, "", map[string]any{"organization": organization, "actor": operator, "target": target})
	})
}

// SetAuthorityDecisionObserver sets what is told each decision the core
// tells this host (authority.Config.Decisions), admitted checks and resource
// listings included, before the journal decides what of it to record; nil
// tells nobody. It is a tap for a test or a diagnostic, in this process and
// kept by whoever sets it: the audit journal stays the record, and it does
// not record an admitted check (recordAuthorityDecision).
func (s *Service) SetAuthorityDecisionObserver(observe func(authority.Decision)) {
	state := s.authorityCoreState()
	if observe == nil {
		state.observer.Store(nil)
		return
	}
	state.observer.Store(&observe)
}

// tellAuthorityDecision is the core's decision hook: the observer, when one
// is set, then the journal.
func (s *Service) tellAuthorityDecision(ctx context.Context, d authority.Decision) error {
	if observe := s.authorityCoreState().observer.Load(); observe != nil {
		(*observe)(d)
	}
	// Capture the core's verified identity, including on a refused call.
	// The mesh admission record commits after the read snapshot closes.
	if dst, ok := ctx.Value(meshDecisionKey{}).(*authority.Decision); ok && d.Kind == authority.DecisionCheck && d.ID == dst.ID {
		*dst = d
	}
	return s.recordAuthorityDecision(ctx, d)
}

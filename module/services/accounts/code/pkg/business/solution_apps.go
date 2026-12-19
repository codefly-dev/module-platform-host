//go:build hostedapps

package business

import (
	"context"
	"errors"
	"fmt"
	"strconv"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	delivery "github.com/codefly-dev/authority/libraries/delivery/go"
)

func markAppDecision(payload map[string]any, d authority.Decision) {
	if d.App == "" && d.Kind != "app.activate" {
		return
	}
	if d.App != "" {
		payload["app"] = d.App
	}
	if d.AppDigest != "" {
		payload["digest"] = d.AppDigest
	}
	payload["revision"] = strconv.FormatUint(d.AppRevision, 10)
	payload["installation"], payload["operation"] = d.Installation, d.Operation
	if d.Binding != "" {
		payload["binding"] = d.Binding
	}
	if d.Method != "" {
		payload["method"] = d.Method
	}
}

// RecordAppRefusal uses the same journal as the issuer for decisions made
// before issuance. Never pass a ticket, session credential or module reply.
func (s *Service) RecordAppRefusal(ctx context.Context, who authority.Person, r authority.AppRequest, kind string, cause error) {
	code, reason := "unavailable", "app decision unavailable"
	var refusal *domain.Refusal
	if errors.As(cause, &refusal) {
		code = map[domain.Code]string{domain.Invalid: "invalid", domain.Denied: "denied", domain.NotFound: "not_found", domain.Precondition: "precondition"}[refusal.Code]
		reason = refusal.Reason
	}
	operation := r.Operation
	if operation == "" {
		operation = kind
	}
	_ = s.recordAuthorityDecision(ctx, authority.Decision{
		Kind: authority.DecisionKind("app." + kind), Outcome: authority.Refused, Code: code, Reason: reason,
		Organization: who.Organization, Owner: who.ID, Actor: who.ID, Installation: r.InstallationID,
		App: r.App, Operation: operation, AppDigest: r.Digest, AppRevision: r.Revision,
	})
}

// OrdinarySolutionPage answers only whether a verified organization still
// uses the original admission path. A team cast or role view can never use
// this check to read app grants or obtain authority for a protected page.
func (s *Service) OrdinarySolutionPage(ctx context.Context, org, installation string) (bool, error) {
	store, ok := s.store.(AuthorityCoreStore)
	if !ok {
		return false, ErrAuthorityCoreUnconfigured
	}
	ordinary := false
	err := store.AuthorityCoreWithConsent(s.moduleConsent).Read(ctx, func(tx authority.Tx) error {
		inst, err := tx.Installation(installation)
		if err != nil {
			return err
		}
		if inst.Organization != org || inst.Status != domain.Active {
			return domain.Refuse("no active installation in this organization")
		}
		apps, ok := tx.(authority.AppTx)
		if !ok {
			return ErrAuthorityCoreUnconfigured
		}
		_, err = apps.AppPolicy(org, installation)
		if errors.Is(err, domain.ErrNotFound) {
			ordinary = true
			return nil
		}
		return err
	})
	return ordinary, err
}

// SolutionAppProjection re-verifies the exact applied generation, including
// its authority document. Only the signed bytes contribute actions. Neither a
// pending update nor an editable registration can supply a destination.
func (s *Service) SolutionAppProjection(ctx context.Context, target string) (domain.AppPolicy, error) {
	rows, err := s.ListSolutionHostBindings(ctx)
	if err != nil {
		return domain.AppPolicy{}, err
	}
	var p domain.AppPolicy
	for _, row := range rows {
		if row == nil || row.Applied == nil || row.Applied.Removed {
			continue
		}
		m, err := row.AppliedManifest()
		if err != nil {
			return domain.AppPolicy{}, err
		}
		if m == nil || m.Alias != target {
			continue
		}
		if p.Target != "" {
			return domain.AppPolicy{}, fmt.Errorf("ambiguous applied app target")
		}
		if len(m.Apps) == 0 {
			return domain.AppPolicy{}, domain.Missing("signed app projection")
		}
		_, signed, doc, err := s.verifyDeliveredGeneration(ctx, target, row.BindingID, m.Generation)
		if err != nil {
			return domain.AppPolicy{}, err
		}
		if signed == nil || doc == nil || delivery.Digest(signed.Payload()) != row.Applied.Digest {
			return domain.AppPolicy{}, fmt.Errorf("missing or inconsistent signed app projection")
		}
		verified, err := signed.Manifest()
		if err != nil {
			return domain.AppPolicy{}, err
		}
		if verified.Removed || verified.Alias != target || verified.Binding != row.BindingID ||
			verified.Generation != m.Generation || verified.Authority == nil || len(verified.Apps) == 0 {
			return domain.AppPolicy{}, fmt.Errorf("app projection differs from its applied binding")
		}
		p = domain.AppPolicy{Target: target, Digest: row.Applied.Digest, Generation: m.Generation, Apps: verified.Apps}
	}
	if p.Target == "" {
		return domain.AppPolicy{}, domain.Missing("signed app projection")
	}
	return p, nil
}

// EnableSolutionApps opens the app RPCs for this host instance. Call only
// during startup after checking the host's storage and deployment mode.
func (s *Service) EnableSolutionApps()       { s.solutionAppsEnabled = true }
func (s *Service) SolutionAppsEnabled() bool { return s.solutionAppsEnabled }

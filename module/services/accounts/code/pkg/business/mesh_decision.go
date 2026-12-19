package business

import (
	"context"
	"errors"
	"time"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/core/workcontext"
	"github.com/google/uuid"
)

type meshDecisionKey struct{}

// CheckMeshMethod is a synchronous, uncached decision. The enforcer supplies
// the configured destination and method, never an audience from the bearer.
// An allow is returned only after its independent audit transaction commits.
func (s *Service) CheckMeshMethod(ctx context.Context, token, audience, method string) (string, bool, error) {
	id, verified, err := s.verifiedMeshMethod(ctx, token, audience, method)
	return id, verified != nil, err
}

// Keep the verified identity inside Accounts. A refusal or failed audit
// must never release a verified context, even if the signature was valid.
func (s *Service) verifiedMeshMethod(ctx context.Context, token, audience, method string) (string, *workcontext.Verified, error) {
	if audience == "" || method == "" {
		return "", nil, errors.New("mesh check requires a destination and method")
	}
	core, err := s.AuthorityCore()
	if err != nil {
		return "", nil, err
	}
	id := uuid.NewString()
	d := authority.Decision{ID: id}
	var verified *workcontext.Verified
	err = s.WithAuthoritySnapshot(ctx, func(ctx context.Context) error {
		ctx = context.WithValue(ctx, meshDecisionKey{}, &d)
		var refusal, checkErr error
		verified, _, refusal, checkErr = core.CheckMethod(authority.WithDecisionID(ctx, id), token, audience, method, false)
		return errors.Join(refusal, checkErr)
	})
	allow := err == nil && verified != nil && d.Outcome == authority.Admitted && !d.Claimed && !d.Advisory
	if !allow && d.Outcome != authority.Refused {
		d.Outcome, d.Code = authority.Refused, authority.CodeInternal
	}
	// Preserve evidence if the caller disconnected during verification.
	auditCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	if err := s.writeMeshDecision(auditCtx, d, audience, method); err != nil {
		return "", nil, errors.Join(ErrAuthorityDecisionUnrecorded, err)
	}
	if !allow {
		return id, nil, nil
	}
	return id, verified, nil
}

func (s *Service) writeMeshDecision(ctx context.Context, d authority.Decision, audience, method string) error {
	data := map[string]any{"decision_id": d.ID, "audience": audience, "method": method, "outcome": string(d.Outcome)}
	if d.Code != "" {
		data["code"] = d.Code
	}
	org := ""
	if _, err := uuid.Parse(d.Organization); err == nil && !d.Claimed {
		org = d.Organization
		for key, value := range map[string]string{"owner": d.Owner, "actor": d.Actor, "binding": d.Binding, "installation": d.Installation, "delegation": d.Delegation} {
			if value != "" {
				data[key] = value
			}
		}
	}
	// The system records the decision. Only verified identities enter the payload.
	return s.emitObservation(ctx, "", ActorTypeSystem, EventAuthorityMeshDecision, "authority_decision", d.ID, org, data)
}

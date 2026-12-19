package business

import (
	"context"
	"errors"
	"time"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/google/uuid"
)

type meshDecisionKey struct{}

// CheckMeshMethod is a synchronous, uncached decision. The enforcer supplies
// the configured destination and method, never an audience from the bearer.
// An allow is returned only after its independent audit transaction commits.
func (s *Service) CheckMeshMethod(ctx context.Context, token, audience, method string) (string, bool, error) {
	if audience == "" || method == "" {
		return "", false, errors.New("mesh check requires a destination and method")
	}
	core, err := s.AuthorityCore()
	if err != nil {
		return "", false, err
	}
	id := uuid.NewString()
	d := authority.Decision{ID: id}
	err = s.WithAuthoritySnapshot(ctx, func(ctx context.Context) error {
		ctx = context.WithValue(ctx, meshDecisionKey{}, &d)
		_, _, refusal, err := core.CheckMethod(authority.WithDecisionID(ctx, id), token, audience, method, false)
		return errors.Join(refusal, err)
	})
	allow := err == nil && d.Outcome == authority.Admitted && !d.Claimed && !d.Advisory
	if !allow && d.Outcome != authority.Refused {
		d.Outcome, d.Code = authority.Refused, authority.CodeInternal
	}
	// Preserve evidence if the caller disconnected during verification.
	auditCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	if err := s.writeMeshDecision(auditCtx, d, audience, method); err != nil {
		return "", false, errors.Join(ErrAuthorityDecisionUnrecorded, err)
	}
	return id, allow, nil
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

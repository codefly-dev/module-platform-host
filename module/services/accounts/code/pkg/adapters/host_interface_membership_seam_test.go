package adapters

// The membership seam: how a test holds a membership change of this host open
// between its steps, so that an issuance racing it lands inside the change
// every time and not once in thousands of rounds.
//
// It is a seam of the test harness's store and of nothing else. Production
// code has no hook, no nil-checked callback and no build tag for it: the
// service is built on a business.Store, the harness builds it on installFaults
// (the decorator that already carries the harness's other faults), and the
// decorator runs pause after the store's own write has returned. The
// service's path is the production one, unchanged: RemoveTeamMember,
// AddTeamMember and the group feed's RecordIdentityProviderGroupTeams each
// call the store inside the transaction they opened, so the pause runs inside
// that transaction, after the membership row is written and the person's
// epoch moved (one statement: the row's trigger, migration 86), and before
// the audit record and the commit. That is the only gap this host has: the
// row and the epoch cannot be told apart in time, and what a racing issuance
// can still see is the state before the uncommitted change.
//
// The conformance suite's optional WidenMembershipChange hook (authority
// conformance v0.3.0) is this function; testHostTeams holds that the pause
// runs where this says it does.

import "context"

// widenMembershipChange makes every membership write of the harness's store
// (a member added or removed, a group feed's application) call pause before
// it returns to the service, until restore is called.
func (f *installFaults) widenMembershipChange(pause func()) (restore func()) {
	f.mu.Lock()
	f.widen = pause
	f.mu.Unlock()
	return func() {
		f.mu.Lock()
		f.widen = nil
		f.mu.Unlock()
	}
}

func (f *installFaults) pauseMembershipChange() {
	f.mu.Lock()
	pause := f.widen
	f.mu.Unlock()
	if pause != nil {
		pause()
	}
}

func (f *installFaults) RemoveTeamMember(ctx context.Context, teamID, userID string) error {
	if err := f.PostgresStore.RemoveTeamMember(ctx, teamID, userID); err != nil {
		return err
	}
	f.pauseMembershipChange()
	return nil
}

func (f *installFaults) RecordIdentityProviderGroupTeams(ctx context.Context, orgID, userID string, teams []string, version uint64, digest string) error {
	if err := f.PostgresStore.RecordIdentityProviderGroupTeams(ctx, orgID, userID, teams, version, digest); err != nil {
		return err
	}
	f.pauseMembershipChange()
	return nil
}

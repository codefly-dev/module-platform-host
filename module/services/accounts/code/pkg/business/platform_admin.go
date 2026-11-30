package business

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/codefly-dev/core/wool"
	"github.com/google/uuid"
	"google.golang.org/protobuf/types/known/timestamppb"

	"accounts/pkg/auth"
	gen "accounts/pkg/gen/saas/accounts/v1"
)

// Platform role hierarchy for handler authorization checks. Transport admission
// comes from the shared RPC policy; resource-sensitive role checks stay here.
var platformRoleLevel = map[string]int{
	"super_admin": 3,
	"billing":     2,
	"support":     1,
}

// The platform-administration refusals a person can act on. Each sentence is
// what the caller reads, so it names the rule and never the call path.
var (
	ErrPlatformRoleRequired               = errors.New("this action needs a higher platform role")
	ErrImpersonationJustificationRequired = errors.New("impersonation requires a justification")
	ErrImpersonationTargetInactive        = errors.New("the target user is not active; only an active user can be impersonated")
)

// PlatformRoleRank returns the privilege level of a platform role, higher being
// more privileged; an unknown or empty role ranks 0. Handler-layer gates share
// this ordering so the two authorization layers cannot drift.
func PlatformRoleRank(role string) int {
	return platformRoleLevel[role]
}

// requirePlatformRole checks that the actor has at least the given platform role.
// An impersonated request holds no platform authority at all: the effective
// subject's grants are not the actor's to borrow, and the actor's own grants do
// not follow them into someone else's session. Denying here also denies nested
// impersonation, since ImpersonateUser sits behind this gate.
func (s *Service) requirePlatformRole(ctx context.Context, actorID, minRole string) error {
	if auth.ImpersonatedRequest(ctx) {
		return fmt.Errorf("%w: platform authority is unavailable to an impersonated session", ErrPlatformRoleRequired)
	}
	role, err := s.store.GetPlatformRole(ctx, actorID)
	if err != nil {
		return err
	}
	if role == "" {
		return fmt.Errorf("%w: not a platform admin", ErrPlatformRoleRequired)
	}
	if PlatformRoleRank(role) < PlatformRoleRank(minRole) {
		return fmt.Errorf("%w: have %s, need %s", ErrPlatformRoleRequired, role, minRole)
	}
	return nil
}

// SearchUsers searches all users across orgs (platform admin only).
func (s *Service) SearchUsers(ctx context.Context, actorID string, req *gen.SearchUsersRequest) (*gen.SearchUsersResponse, error) {
	w := wool.Get(ctx).In("SearchUsers")

	if err := s.requirePlatformRole(ctx, actorID, "support"); err != nil {
		return nil, w.Wrapf(err, "permission denied")
	}

	var (
		users     []*gen.User
		nextToken string
	)
	if err := s.store.WithControlPlane(ctx, func(ctx context.Context) error {
		var err error
		users, nextToken, err = s.store.SearchUsers(ctx, req.Query, req.PageSize, req.PageToken)
		return err
	}); err != nil {
		return nil, w.Wrapf(err, "search failed")
	}

	return &gen.SearchUsersResponse{
		Users:         users,
		NextPageToken: nextToken,
	}, nil
}

// SuspendUser suspends a user account (super_admin only).
//
// A suspension deactivates the identity exactly as a deletion does, and it
// carries the same administrative-continuity consequence — but unlike a
// deletion it is not refused for it. Suspension is how a compromised account is
// contained, and an invariant about who can administer an organization must not
// be the reason a credential in somebody else's hands stays live. The
// organizations left without an administrator are recorded on the audit event
// and reported to the operator instead, because the cost of containing the
// account is theirs to repair and they have the authority to.
func (s *Service) SuspendUser(ctx context.Context, actorID string, req *gen.SuspendUserRequest) error {
	w := wool.Get(ctx).In("SuspendUser")

	if err := s.requirePlatformRole(ctx, actorID, "super_admin"); err != nil {
		return w.Wrapf(err, "permission denied")
	}

	var stranded []string
	var revoked []RevokedSession
	if err := s.store.WithControlPlane(ctx, func(ctx context.Context) error {
		var err error
		// Taken even though nothing here is refused: holding each organization's
		// administration lock across the status write is what keeps a concurrent
		// removal from counting this identity as an administrator it no longer
		// is, and what makes the recorded list the one that actually committed.
		stranded, err = s.organizationsStrandedByDeactivation(ctx, req.UserId)
		if err != nil {
			return err
		}
		// Before the status write, whose trigger revokes the same rows and
		// reports none of them: the rows named here are what the access
		// markers below are written for.
		revoked, err = s.store.RevokeAllUserSessions(ctx, req.UserId, SessionRevokedUserNotActive)
		if err != nil {
			return err
		}
		if err := s.store.UpdateUserStatus(ctx, req.UserId, "suspended"); err != nil {
			return err
		}
		// Include earlier committed revocations so retrying a suspension
		// retries markers lost to a transient revocation-store failure.
		previous, err := s.store.InvalidatedUserSessions(ctx, req.UserId)
		if err != nil {
			return err
		}
		revoked = append(revoked, previous...)
		if len(stranded) == 0 {
			return s.emitTx(ctx, actorID, "user", EventUserSuspended, "user", req.UserId, "")
		}
		return s.emitTx(ctx, actorID, "user", EventUserSuspended, "user", req.UserId, "",
			map[string]any{"organizations_without_administrator": stranded})
	}); err != nil {
		return w.Wrapf(err, "cannot suspend user")
	}
	// Suspension contains a compromised account, and the gateway admits an
	// already-issued access token from the revocation list alone: without the
	// markers the credential being contained stays usable for its whole lifetime.
	containmentErr := s.publishSessionRevocations(ctx, revoked)

	message := fmt.Sprintf("Security: user %s suspended by %s (reason: %s)", req.UserId, actorID, req.Reason)
	if len(stranded) > 0 {
		message += fmt.Sprintf(" — organizations left without an administrator: %s", strings.Join(stranded, ", "))
	}
	s.notifySlack(ctx, message)
	return containmentErr
}

// UnsuspendUser reactivates a suspended user account (super_admin only).
func (s *Service) UnsuspendUser(ctx context.Context, actorID string, req *gen.UnsuspendUserRequest) error {
	w := wool.Get(ctx).In("UnsuspendUser")

	if err := s.requirePlatformRole(ctx, actorID, "super_admin"); err != nil {
		return w.Wrapf(err, "permission denied")
	}

	if err := s.store.WithControlPlane(ctx, func(ctx context.Context) error {
		if err := s.store.UpdateUserStatus(ctx, req.UserId, "active"); err != nil {
			return err
		}
		return s.emitTx(ctx, actorID, "user", EventUserUnsuspended, "user", req.UserId, "")
	}); err != nil {
		return w.Wrapf(err, "cannot unsuspend user")
	}
	return nil
}

// ImpersonationReasonMinRunes is the floor the justification must clear once
// surrounding whitespace is removed. The request contract carries the same
// number, but buf.validate measures the string as sent: padding a single
// character out to the contract's length satisfies it while recording nothing,
// so the floor that actually counts is applied here, to the trimmed value.
const ImpersonationReasonMinRunes = 10

// ImpersonateUser issues a token whose real actor is the calling platform admin
// and whose effective subject is the target (support+ only). The minted Identity
// keeps the actor as UserID and names the target through ActingAsUserID; every
// transport projects that pair onto auth.RequestIdentity, so downstream
// authorization runs as the target while audit stays attributable to the actor.
//
// The session is deliberately narrow. It carries no platform role, and
// requirePlatformRole denies platform authority to any request already acting as
// someone else — which is also what forbids impersonating from inside an
// impersonated session. The target must be an active account: a suspended or
// deleted user cannot be stepped into, so a support session can never outlive the
// account's own lifecycle. The token TTL is capped independently by the minter.
func (s *Service) ImpersonateUser(ctx context.Context, actorID string, req *gen.ImpersonateUserRequest) (*gen.ImpersonateUserResponse, error) {
	w := wool.Get(ctx).In("ImpersonateUser")

	if s.minter == nil {
		return nil, w.NewError("auth path not wired: minter missing")
	}
	if err := s.requirePlatformRole(ctx, actorID, "support"); err != nil {
		return nil, w.Wrapf(err, "permission denied")
	}

	// Measured in runes on the trimmed value: the transport floor counts the
	// string as sent, so it passes "         ." while what gets recorded is ".".
	// The justification stays out of the error — it is free text about a named
	// customer, and wool masks field keys, never their values.
	reason := strings.TrimSpace(req.Reason)
	if len([]rune(reason)) < ImpersonationReasonMinRunes {
		return nil, ErrImpersonationJustificationRequired
	}

	// Cross-tenant lookups: a platform admin impersonating any user needs to see
	// the target's account state, orgs and role regardless of the caller's own
	// tenant. WithControlPlane elevates for the reads; the impersonation session
	// that gets minted carries the resolved orgID so downstream tenant-scoped ops
	// run correctly under the target's org.
	var (
		target *gen.User
		orgs   []*gen.Organization
	)
	if err := s.store.WithControlPlane(ctx, func(ctx context.Context) error {
		t, err := s.store.GetUser(ctx, req.UserId)
		if err != nil {
			return err
		}
		target = t
		os, err := s.store.ListOrganizationsForUser(ctx, req.UserId)
		orgs = os
		return err
	}); err != nil {
		return nil, w.Wrapf(err, "cannot resolve target user")
	}
	if target.GetStatus() != gen.UserStatus_USER_STATUS_ACTIVE {
		return nil, ErrImpersonationTargetInactive
	}

	// The target's organizations come back ordered by name, so a target in
	// several organizations always yields the same session org rather than
	// whichever row the planner returned first.
	orgID := ""
	orgRole := ""
	if len(orgs) > 0 {
		orgID = orgs[0].Id
		var members []*gen.OrgMembership
		if err := s.store.WithControlPlane(ctx, func(ctx context.Context) error {
			ms, err := s.store.ListOrgMembers(ctx, orgID)
			members = ms
			return err
		}); err != nil {
			return nil, w.Wrapf(err, "cannot list org members")
		}
		for _, m := range members {
			if m.UserId == req.UserId {
				orgRole = m.Role.String()
				break
			}
		}
	}

	actorUUID, err := ParseID(actorID)
	if err != nil {
		return nil, w.Wrapf(err, "parse actor id")
	}
	targetUUID, err := ParseID(req.UserId)
	if err != nil {
		return nil, w.Wrapf(err, "parse target id")
	}
	var orgUUID uuid.UUID
	if orgID != "" {
		orgUUID, err = ParseID(orgID)
		if err != nil {
			return nil, w.Wrapf(err, "parse org id")
		}
	}

	// PlatformRole is intentionally EMPTY on an impersonation token. It used to
	// carry the TARGET's platform role, so a `support` admin impersonating a
	// `super_admin` inherited super-admin — a privilege escalation. Impersonation
	// grants the target's ORG context (orgID + orgRole) for support/debugging,
	// never platform-admin powers; the actor uses their own token for those.
	identity := &auth.Identity{
		UserID:         actorUUID,
		OrgID:          orgUUID,
		OrgRole:        orgRole,
		PlatformRole:   "",
		SessionID:      NewID(),
		ActingAsUserID: targetUUID,
	}
	pair, err := s.minter.Mint(ctx, identity)
	if err != nil {
		return nil, w.Wrapf(err, "mint impersonation token")
	}

	// Impersonation changes no row, so there is no mutation for the record to be
	// atomic with — but the token must not reach the caller unless the record is
	// committed, so the write is what gates the response. The session id ties
	// this record to the one StopImpersonation writes, so the two sides of a
	// support-access window reconcile to each other rather than by timestamp
	// proximity.
	if err := s.store.WithControlPlane(ctx, func(ctx context.Context) error {
		return s.emitTx(ctx, actorID, "user", EventPlatformImpersonated, "user", req.UserId, "",
			map[string]any{"reason": reason, "session_id": identity.SessionID.String()})
	}); err != nil {
		return nil, w.Wrapf(err, "cannot record impersonation")
	}

	return &gen.ImpersonateUserResponse{
		AccessToken: pair.AccessToken,
		ExpiresIn:   expiresInSeconds(pair.AccessTokenExpiresAt),
	}, nil
}

// StopImpersonation ends the caller's own impersonation session: it kills the
// session's access tokens and closes the audit window ImpersonateUser opened.
//
// Being impersonated is itself the authorization, and the session to end is
// derived from the verified identity. There is deliberately no target in the
// request, so no operator can end another's window — accepting a caller-supplied
// session id here would repeat the defect #676 closed in StartTask.
//
// requirePlatformRole cannot gate this one. It withholds platform authority from
// every impersonated request by design, which is what forbids nesting; routing
// the way out through it would leave an impersonated session no way out at all.
func (s *Service) StopImpersonation(ctx context.Context) (*gen.StopImpersonationResponse, error) {
	w := wool.Get(ctx).In("StopImpersonation")

	if s.minter == nil {
		return nil, w.NewError("auth path not wired: minter missing")
	}
	identity, ok := auth.VerifiedRequestIdentity(ctx)
	if !ok || !identity.Impersonated() {
		return nil, w.NewError("not an impersonated session")
	}
	// A verified JWT always carries a sid; an identity installed any other way
	// (an API key's) may not.
	// Without one there is no window to name, and reporting a stop that closed
	// nothing is the exact failure this RPC exists to end.
	if identity.SessionID == uuid.Nil {
		return nil, w.NewError("impersonated session carries no session id")
	}
	sessionID := identity.SessionID.String()

	// The access-token marker is written first because it is the only thing that
	// can take effect before the token's natural expiry, and it is deliberately
	// not allowed to fail the stop: the durable close below is what the audit
	// trail and every "is this window open" reader consult. Its outcome travels
	// into the record instead, because a marker that was never written — or a
	// deployment with no revocation store at all, where every revoke succeeds and
	// revokes nothing — must not be recorded as a token that died.
	tokenRevoked := s.minter.AccessRevocationEnabled()
	if tokenRevoked {
		if err := s.minter.RevokeSessionAccess(ctx, sessionID); err != nil {
			w.Warn("impersonation access-token revocation failed; the window is still closed durably",
				wool.ErrField(err))
			tokenRevoked = false
		}
	}

	subjectID := identity.EffectiveSubjectID()
	var durationSeconds int64
	var closed bool
	if err := s.store.WithControlPlane(ctx, func(ctx context.Context) error {
		// The window's row belongs to the admin while this request runs as the
		// target, so it is unreachable under the caller's own row scope. Closing
		// it and reading when it opened is one statement, so the duration
		// recorded is the one that was actually committed.
		startedAt, didClose, err := s.store.CloseImpersonationSession(ctx, sessionID, "stopped_by_operator")
		if err != nil {
			return err
		}
		closed = didClose
		if !didClose {
			// Already closed, or never persisted. Either way the window is not
			// open, and a second close record would make the trail show more
			// ends than starts.
			return nil
		}
		// created_at is the database clock and this is the service clock, so a
		// skewed pair can run backwards. A window cannot last a negative time,
		// and a compliance record must not say it did.
		if elapsed := time.Since(startedAt); elapsed > 0 {
			durationSeconds = int64(elapsed.Seconds())
		}
		return s.emitTx(ctx, subjectID, "user", EventPlatformImpersonationEnded, "user", subjectID, "",
			map[string]any{
				"session_id":           sessionID,
				"duration_seconds":     durationSeconds,
				"access_token_revoked": tokenRevoked,
			})
	}); err != nil {
		return nil, w.Wrapf(err, "cannot close impersonation session")
	}

	return &gen.StopImpersonationResponse{
		DurationSeconds:    durationSeconds,
		AccessTokenRevoked: tokenRevoked,
		AlreadyClosed:      !closed,
	}, nil
}

// ListActiveSessions lists active sessions for a user (support+ only).
func (s *Service) ListActiveSessions(ctx context.Context, actorID string, req *gen.ListActiveSessionsRequest) (*gen.ListActiveSessionsResponse, error) {
	w := wool.Get(ctx).In("ListActiveSessions")

	if err := s.requirePlatformRole(ctx, actorID, "support"); err != nil {
		return nil, w.Wrapf(err, "permission denied")
	}

	// sessions.user_id is a uuid column, so an unparseable id reaches Postgres
	// as a failed cast rather than an empty result — an internal error where the
	// caller supplied bad input.
	if req.UserId != "" {
		if _, err := ParseID(req.UserId); err != nil {
			return nil, w.Wrapf(err, "invalid user id")
		}
	}

	var sessions []*Session
	if err := s.store.WithControlPlane(ctx, func(ctx context.Context) error {
		var err error
		sessions, err = s.store.ListActiveSessions(ctx, req.UserId, req.PageSize)
		return err
	}); err != nil {
		return nil, w.Wrapf(err, "cannot list sessions")
	}

	var infos []*gen.SessionInfo
	for _, sess := range sessions {
		infos = append(infos, &gen.SessionInfo{
			// family_id is the stable per-device session identifier. Row ids
			// rotate with refresh tokens and must not leak into management UX.
			Id:             sess.FamilyID,
			UserId:         sess.UserID,
			ActingAsUserId: sess.ActingAsUserID,
			IpAddress:      sess.IPAddress,
			DeviceInfo:     sess.DeviceInfo,
			CreatedAt:      timestamppb.New(sess.CreatedAt),
			LastActiveAt:   timestamppb.New(sess.LastActiveAt),
			IdleExpiresAt:  timestamppb.New(sess.IdleExpiresAt),
			ExpiresAt:      timestamppb.New(sess.ExpiresAt),
		})
	}

	return &gen.ListActiveSessionsResponse{Sessions: infos}, nil
}

// RevokeSession force-logs-out one active device family by id (support+ only). A platform
// admin acts across all users, so the write rides WithControlPlane (RLS would otherwise scope
// the sessions table to the caller).
func (s *Service) RevokeSession(ctx context.Context, actorID string, req *gen.RevokeSessionRequest) error {
	w := wool.Get(ctx).In("RevokeSession")

	if err := s.requirePlatformRole(ctx, actorID, "support"); err != nil {
		return w.Wrapf(err, "permission denied")
	}

	reason := req.Reason
	if reason == "" {
		reason = "revoked_by_admin"
	}
	var revokedSessionIDs []string
	if err := s.store.WithControlPlane(ctx, func(ctx context.Context) error {
		var err error
		revokedSessionIDs, err = s.store.RevokeSession(ctx, req.SessionId, reason)
		if err != nil {
			return err
		}
		return s.emitTx(ctx, actorID, "user", EventSessionRevoked, "session", req.SessionId, "")
	}); err != nil {
		return w.Wrapf(err, "cannot revoke session")
	}

	// Killing the refresh family leaves the victim's outstanding access tokens
	// valid until their natural TTL on every path, so the access half is ended
	// by markers: one per revoked row, and one for the family itself. The row
	// ids alone reached only the family's current session — every refresh mints
	// a new one — so the access token minted before the last refresh survived
	// the kill.
	s.revokeSessionAccess(ctx, append(revokedSessionIDs, req.SessionId))

	return nil
}

// GrantPlatformRole grants a platform role to a user (super_admin only).
func (s *Service) GrantPlatformRole(ctx context.Context, actorID string, req *gen.GrantPlatformRoleRequest) error {
	w := wool.Get(ctx).In("GrantPlatformRole")

	if err := s.requirePlatformRole(ctx, actorID, "super_admin"); err != nil {
		return w.Wrapf(err, "permission denied")
	}

	if err := s.store.WithControlPlane(ctx, func(ctx context.Context) error {
		if err := s.store.GrantPlatformRole(ctx, req.UserId, req.PlatformRole, actorID); err != nil {
			return err
		}
		return s.emitTx(ctx, actorID, "user", EventPlatformRoleGranted, "user", req.UserId, "")
	}); err != nil {
		return w.Wrapf(err, "cannot grant platform role")
	}
	// A token minted before the grant states the old platform role.
	s.revokeInvalidatedSessionAccess(ctx, req.UserId)

	// Notify the user about their new platform role
	_ = s.NotifyUser(
		ctx,
		req.UserId,
		NotificationCategorySecurity,
		"Platform role granted",
		fmt.Sprintf("You've been granted %s role", req.PlatformRole),
	)
	s.notifySlack(ctx, fmt.Sprintf("Platform role granted: user %s → %s (by %s)", req.UserId, req.PlatformRole, actorID))

	return nil
}

// RevokePlatformRole removes a user's platform admin status (super_admin only).
//
// The widest authority this host grants, so it is the narrowing the log exists
// for most: appended to the external record and receipted BEFORE the row goes,
// with the delete and the receipt's commit in one transaction. A host that
// cannot witness the append refuses — a platform role restored by a database
// restore is an administrator nobody revoked.
//
// The caller's own authorisation is checked BEFORE the append, so a refused
// request appends nothing: an entry for an operation that was never permitted
// would be a revocation in the record that did not happen.
func (s *Service) RevokePlatformRole(ctx context.Context, actorID string, req *gen.RevokePlatformRoleRequest) error {
	w := wool.Get(ctx).In("RevokePlatformRole")

	if err := s.requirePlatformRole(ctx, actorID, "super_admin"); err != nil {
		return w.Wrapf(err, "permission denied")
	}

	if err := s.narrow(ctx, func(ctx context.Context) error {
		if err := s.store.RevokePlatformRole(ctx, req.UserId); err != nil {
			return err
		}
		return s.emitTx(ctx, actorID, "user", EventPlatformRoleRevoked, "user", req.UserId, "")
	}); err != nil {
		return w.Wrapf(err, "cannot revoke platform role")
	}
	// The revocation that matters most to end now: an issued access token
	// still states the platform role until its marker is written.
	s.revokeInvalidatedSessionAccess(ctx, req.UserId)
	return nil
}

// ListPlatformAdmins returns all platform admins (super_admin only).
func (s *Service) ListPlatformAdmins(ctx context.Context, actorID string) (*gen.ListPlatformAdminsResponse, error) {
	w := wool.Get(ctx).In("ListPlatformAdmins")

	if err := s.requirePlatformRole(ctx, actorID, "super_admin"); err != nil {
		return nil, w.Wrapf(err, "permission denied")
	}

	admins, err := s.store.ListPlatformAdmins(ctx)
	if err != nil {
		return nil, w.Wrapf(err, "cannot list platform admins")
	}

	var entries []*gen.PlatformAdminEntry
	for _, a := range admins {
		entries = append(entries, &gen.PlatformAdminEntry{
			UserId:       a.UserID,
			PlatformRole: a.PlatformRole,
			GrantedBy:    a.GrantedBy,
			GrantedAt:    timestamppb.New(a.GrantedAt),
		})
	}

	return &gen.ListPlatformAdminsResponse{Admins: entries}, nil
}

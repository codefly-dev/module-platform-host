package adapters

import (
	"context"
	"testing"

	"github.com/google/uuid"

	"accounts/pkg/auth"
)

// TestHasScopedRole is the header-only authorization primitive: a handler can
// decide a scoped operation from context alone, no callback to accounts. A miss
// is conclusive unless the grants were truncated.
func TestHasScopedRole(t *testing.T) {
	ctx := withScopedRoles(context.Background(), map[string][]string{
		"module-a": {"analyst"},
		"module-b": {"admin", "editor"},
	})

	assertScopedRole := func(scope, role string, wantGranted, wantConclusive bool) {
		t.Helper()
		granted, conclusive := HasScopedRole(ctx, scope, role)
		if granted != wantGranted || conclusive != wantConclusive {
			t.Errorf("HasScopedRole(%q,%q) = (%v,%v), want (%v,%v)",
				scope, role, granted, conclusive, wantGranted, wantConclusive)
		}
	}

	assertScopedRole("module-a", "analyst", true, true)
	assertScopedRole("module-b", "editor", true, true)
	// Misses are conclusive denials while the grant set is complete.
	assertScopedRole("module-a", "admin", false, true)
	assertScopedRole("module-c", "analyst", false, true)

	if granted, conclusive := HasScopedRole(context.Background(), "module-a", "analyst"); granted || !conclusive {
		t.Errorf("empty context: got (%v,%v), want (false,true)", granted, conclusive)
	}
}

// TestHasScopedRoleInconclusiveWhenTruncated proves a miss under truncation is
// NOT a denial — the caller must fall back to CheckPermission.
func TestHasScopedRoleInconclusiveWhenTruncated(t *testing.T) {
	ctx := withScopedRolesTruncated(
		withScopedRoles(context.Background(), map[string][]string{"module-a": {"analyst"}}),
		true,
	)

	// A present grant is still conclusive.
	if granted, conclusive := HasScopedRole(ctx, "module-a", "analyst"); !granted || !conclusive {
		t.Errorf("present grant: got (%v,%v), want (true,true)", granted, conclusive)
	}
	// A miss is inconclusive: the header is incomplete.
	if granted, conclusive := HasScopedRole(ctx, "module-z", "analyst"); granted || conclusive {
		t.Errorf("truncated miss: got (%v,%v), want (false,false)", granted, conclusive)
	}
}

// verifiedScopedRolesContext is the context a request holds once the access
// token it presented verified to identity.
func verifiedScopedRolesContext(t *testing.T, identity *auth.Identity) context.Context {
	t.Helper()
	ctx, err := authenticatePresentedCredential(context.Background(),
		&fixedAccessMinter{identity: identity}, "any", "/saas.accounts.v1.UserService/GetSelf", "test")
	if err != nil {
		t.Fatalf("authenticate the presented token: %v", err)
	}
	return ctx
}

// TestVerifiedTokenCarriesScopedRoles proves a handler authorizes from the
// scoped roles the verified access token carries.
func TestVerifiedTokenCarriesScopedRoles(t *testing.T) {
	ctx := verifiedScopedRolesContext(t, &auth.Identity{
		UserID:      uuid.MustParse("11111111-1111-1111-1111-111111111111"),
		OrgID:       uuid.MustParse("22222222-2222-2222-2222-222222222222"),
		ScopedRoles: map[string][]string{"module-a": {"analyst"}},
	})

	if granted, conclusive := HasScopedRole(ctx, "module-a", "analyst"); !granted || !conclusive {
		t.Fatalf("expected conclusive scoped role from the token, got (%v,%v) from %v",
			granted, conclusive, ScopedRolesFromContext(ctx))
	}
	if ScopedRolesTruncatedFromContext(ctx) {
		t.Fatal("no truncation claim → must not report truncated")
	}
}

// TestVerifiedTokenCarriesTruncationSignal proves the incomplete-grants signal
// reaches the handler so a service knows to fall back to CheckPermission rather
// than treating an absent grant as a denial.
func TestVerifiedTokenCarriesTruncationSignal(t *testing.T) {
	ctx := verifiedScopedRolesContext(t, &auth.Identity{
		UserID:               uuid.MustParse("11111111-1111-1111-1111-111111111111"),
		OrgID:                uuid.MustParse("22222222-2222-2222-2222-222222222222"),
		ScopedRoles:          map[string][]string{"module-a": {"analyst"}},
		ScopedRolesTruncated: true,
	})

	if !ScopedRolesTruncatedFromContext(ctx) {
		t.Fatal("expected truncation signal from the token")
	}
}

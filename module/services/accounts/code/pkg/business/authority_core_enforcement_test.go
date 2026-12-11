package business

import (
	"testing"
	"time"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/stretchr/testify/require"

	authorityv1 "accounts/pkg/gen/host/authority/v1"
	compositionv1 "accounts/pkg/gen/host/composition/v1"
)

// The three settings read as an operator writes them, and a value that does
// not read fails instead of leaving the host on a setting nobody chose.
func TestAuthorityEnforcementReadsWhatAnOperatorWrote(t *testing.T) {
	zero, err := ParseAuthorityEnforcement("", "", "")
	require.NoError(t, err)
	require.Empty(t, zero.InProcessModules)
	require.False(t, zero.permitsInProcess("notes"), "no module is permitted the in-process profile unless listed")
	require.False(t, zero.RequireProfile)
	require.Equal(t, uint32(authority.DefaultMaxFreshness/time.Second), zero.MaxFreshnessSeconds(), "the ceiling a host sets none of is the core's default")
	require.Equal(t, uint32(60), zero.MaxFreshnessSeconds())

	set, err := ParseAuthorityEnforcement(" notes, vault ,notes,", "45s", "true")
	require.NoError(t, err)
	require.Equal(t, []string{"notes", "vault"}, set.InProcessModules)
	require.True(t, set.permitsInProcess("vault"))
	require.False(t, set.permitsInProcess("notes-other"), "a listed name permits that module alone")
	require.Equal(t, 45*time.Second, set.MaxFreshness)
	require.Equal(t, uint32(45), set.MaxFreshnessSeconds())
	require.True(t, set.RequireProfile)

	// None, as an operator writes it, is none for the core too (negative):
	// zero would be read as the default.
	none, err := ParseAuthorityEnforcement("", "0", "false")
	require.NoError(t, err)
	require.Negative(t, none.MaxFreshness)
	require.Equal(t, uint32(0), none.MaxFreshnessSeconds())

	for name, bad := range map[string][3]string{
		"a ceiling that is no duration":       {"", "sixty", ""},
		"a bare number":                       {"", "60", ""},
		"a negative ceiling":                  {"", "-1s", ""},
		"a ceiling past the longest":          {"", "61m", ""},
		"a ceiling of a fraction of a second": {"", "1500ms", ""},
		"a requirement that is no boolean":    {"", "", "yes please"},
	} {
		_, err := ParseAuthorityEnforcement(bad[0], bad[1], bad[2])
		require.Error(t, err, name)
	}
}

// What a host states is what its core is built with.
func TestTheAuthorityCoreIsBuiltWithWhatTheHostStatesOfEnforcement(t *testing.T) {
	s := &Service{}
	require.Empty(t, s.AuthorityEnforcement().InProcessModules)
	listed := []string{"notes"}
	s.SetAuthorityEnforcement(AuthorityEnforcement{InProcessModules: listed, MaxFreshness: 45 * time.Second, RequireProfile: true})
	listed[0] = "changed-after"
	got := s.AuthorityEnforcement()
	require.Equal(t, []string{"notes"}, got.InProcessModules, "what was set is kept, not what the caller's slice became")
	require.Equal(t, 45*time.Second, got.MaxFreshness)
	require.True(t, got.RequireProfile)
	require.Empty(t, s.RefusedModules())
	// The list is what the core asks of this host, and it is asked as it
	// stands: the modules listed when the core asks, not when it was built.
	require.True(t, s.permitsInProcess("notes"))
	require.False(t, s.permitsInProcess("changed-after"))
	s.SetAuthorityEnforcement(AuthorityEnforcement{})
	require.False(t, s.permitsInProcess("notes"), "a module no longer listed is no longer permitted the profile, without the core being built again")
}

// The profile a delivery names and the freshness each method declares are
// read from the authority's document as written: the core decides both, and
// can only decide what it is handed.
func TestTheAuthorityDocumentCarriesItsEnforcementProfileAndDeclaredFreshness(t *testing.T) {
	read := []*authorityv1.WorkScopeV1{{ResourceKind: "acme.note", Actions: []string{"read"}}}
	for _, profile := range []string{"hop", "in-process", "sidecar", ""} {
		doc := documentOf(&compositionv1.AuthorityManifestV1{Module: "notes", Generation: 3, Enforcement: profile, Methods: []*compositionv1.MethodPolicyV1{
			{Method: "/acme.Notes/Read", Requires: read, FreshnessSeconds: 30},
			{Method: "/acme.Notes/Live", Requires: read},
		}})
		require.Equal(t, profile, doc.Enforcement, "the profile is read as named, for the core to hold to the ones the contract names")
		require.Len(t, doc.Methods, 2)
		require.Equal(t, uint32(30), doc.Methods[0].FreshnessSeconds)
		require.Zero(t, doc.Methods[1].FreshnessSeconds)
	}
}

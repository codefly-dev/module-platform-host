package adapters

// Teams fed by identity-provider groups: this host's part of the production
// profile (conformance.GroupTeamsCase), and the cases that hold the versioned
// group feed and the sign-in's group claim on this host's own store.
//
// The identity provider is a fake: an OpenID Connect server in the test that
// signs ID tokens carrying a groups claim. Everything on the host's side of
// it is real: the sign-in (business.Service.Authenticate with an
// authorization code) exchanges the code at the provider's token endpoint,
// verifies the token against its published keys, resolves the person and
// applies the groups the token asserts through the authority core's versioned
// group feed over Postgres. The production case's hooks change a group at the
// provider and have the person sign in, which is how this host learns of it.

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	conformance "github.com/codefly-dev/authority/libraries/conformance/go"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"accounts/pkg/auth"
	"accounts/pkg/auth/oidc"
	"accounts/pkg/business"
	gen "accounts/pkg/gen/saas/accounts/v1"
	"accounts/pkg/infra/storetx"
)

// The production profile's group cast, in the harness's fixture: two people
// the provider holds in productionGroup, which feeds productionGroupTeam, and
// a third whose answers the versioned feed is held to.
const (
	productionGroup       = "conformance-production"
	productionGroupTeam   = "Production group team"
	productionGroupMember = "00000000-0000-7000-8000-0000000000fa"
	productionGroupOther  = "00000000-0000-7000-8000-0000000000fb"
	groupFeedPerson       = "00000000-0000-7000-8000-0000000000fc"
	// The provider the fixture's people are known by, and the redirect the
	// fake provider's sign-ins name.
	groupsProviderName = "email"
	groupsRedirectURI  = "https://app.acme.test/auth/callback"
)

// groupsProviderPerson is one person as the fake provider knows them: the
// subject and email its tokens carry, which are the fixture's.
type groupsProviderPerson struct{ subject, email string }

var groupsProviderPeople = map[string]groupsProviderPerson{
	productionGroupMember: {"fixture-group-member", "group-member@acme.test"},
	productionGroupOther:  {"fixture-group-other", "group-other@acme.test"},
	groupFeedPerson:       {"fixture-group-feed", "group-feed@acme.test"},
}

// groupsIdentityProvider is the fake identity provider: it keeps each
// person's groups, publishes its signing key and redeems an authorization
// code for an RS256 ID token that carries them.
type groupsIdentityProvider struct {
	t        *testing.T
	key      *rsa.PrivateKey
	server   *httptest.Server
	clientID string
	secret   string

	// signIns serialises sign-ins: one wires the provider's stack on the
	// service for its own duration.
	signIns sync.Mutex

	mu     sync.Mutex
	groups map[string][]string // by subject
	codes  map[string]groupsProviderCode
	// claim is the name the provider issues groups under; omitClaim leaves
	// the claim out of the next tokens, as a provider not configured to
	// release groups does.
	claim     string
	omitClaim bool
}

type groupsProviderCode struct{ subject, email, nonce string }

func newGroupsIdentityProvider(t *testing.T) *groupsIdentityProvider {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	p := &groupsIdentityProvider{t: t, key: key, clientID: "accounts-conformance", secret: "conformance-secret",
		groups: map[string][]string{}, codes: map[string]groupsProviderCode{}, claim: oidc.DefaultGroupsClaim}
	mux := http.NewServeMux()
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]any{{"kty": "RSA", "use": "sig", "kid": "groups-1", "alg": "RS256",
			"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()), "e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes())}}})
	})
	mux.HandleFunc("/token", p.token)
	p.server = httptest.NewServer(mux)
	t.Cleanup(p.server.Close)
	return p
}

func (p *groupsIdentityProvider) issuer() string { return p.server.URL + "/issuer" }

// token redeems a code once, for an ID token signed with the provider's key.
func (p *groupsIdentityProvider) token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil || r.PostForm.Get("client_id") != p.clientID || r.PostForm.Get("client_secret") != p.secret {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"invalid_client"}`))
		return
	}
	p.mu.Lock()
	code, ok := p.codes[r.PostForm.Get("code")]
	delete(p.codes, r.PostForm.Get("code"))
	claims := jwt.MapClaims{"iss": p.issuer(), "aud": p.clientID, "sub": code.subject, "email": code.email, "email_verified": true, "nonce": code.nonce,
		"iat": time.Now().Unix(), "exp": time.Now().Add(10 * time.Minute).Unix()}
	if !p.omitClaim {
		// An array, empty for a person in no group: the provider's answer.
		claims[p.claim] = append([]string{}, p.groups[code.subject]...)
	}
	p.mu.Unlock()
	if !ok {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
		return
	}
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = "groups-1"
	signed, err := token.SignedString(p.key)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"access_token": signed, "id_token": signed, "token_type": "Bearer", "expires_in": 600})
}

// setMember puts the person in group at the provider, or takes them out.
func (p *groupsIdentityProvider) setMember(subject, group string, in bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	groups := slices.DeleteFunc(slices.Clone(p.groups[subject]), func(g string) bool { return g == group })
	if in {
		groups = append(groups, group)
	}
	p.groups[subject] = groups
}

// signIn is one sign-in of person through the provider, on svc: the
// provider's stack is wired on the service as work.go wires an OIDC
// provider's (a validator over its published keys reading readClaim, empty
// for the default; a code exchanger at its token endpoint; the signed state
// and the request policy), the person is handed a code, and the host's
// sign-in redeems it.
func (p *groupsIdentityProvider) signIn(ctx context.Context, svc *business.Service, person, readClaim string) (*gen.AuthenticateResponse, error) {
	known, ok := groupsProviderPeople[person]
	if !ok {
		return nil, fmt.Errorf("the fake identity provider knows no person %s", person)
	}
	p.signIns.Lock()
	defer p.signIns.Unlock()
	validator, err := oidc.New(oidc.Config{ProviderName: groupsProviderName, Issuer: p.issuer(), JWKSURL: p.server.URL + "/jwks", Audience: p.clientID, GroupsClaim: readClaim})
	if err != nil {
		return nil, err
	}
	exchanger, err := oidc.NewExchanger(oidc.ExchangerConfig{TokenURL: p.server.URL + "/token", ClientID: p.clientID, ClientSecret: p.secret})
	if err != nil {
		return nil, err
	}
	signer, err := auth.NewOAuthStateSigner([]byte("conformance OAuth state signing seed with sufficient entropy"))
	if err != nil {
		return nil, err
	}
	policy, err := auth.NewOAuthRequestPolicy(groupsProviderName, []string{groupsRedirectURI})
	if err != nil {
		return nil, err
	}
	svc.SetTokenValidator(validator)
	svc.SetCodeExchanger(oidc.AsBusinessExchanger(exchanger))
	svc.SetOAuthStateSigner(signer)
	svc.SetOAuthRequestPolicy(policy)
	defer func() {
		svc.SetTokenValidator(nil)
		svc.SetCodeExchanger(nil)
		svc.SetOAuthStateSigner(nil)
		svc.SetOAuthRequestPolicy(nil)
	}()
	state, err := signer.Mint(groupsProviderName, groupsRedirectURI)
	if err != nil {
		return nil, err
	}
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	code := hex.EncodeToString(raw)
	p.mu.Lock()
	p.codes[code] = groupsProviderCode{subject: known.subject, email: known.email, nonce: auth.OIDCNonceForState(state)}
	p.mu.Unlock()
	return svc.Authenticate(ctx, &gen.AuthenticateRequest{Provider: groupsProviderName, Authentication: &gen.AuthenticateRequest_OauthCode{OauthCode: &gen.OAuthCodeAuthentication{
		Code: code, RedirectUri: groupsRedirectURI, State: state, CodeVerifier: strings.Repeat("v", 43)}}})
}

// productionGroups is this host's part of the production profile and the
// fake provider behind it.
type productionGroups struct {
	conformance.GroupTeamsCase
	provider *groupsIdentityProvider
}

// productionGroupsCase is this host's GroupTeamsCase, for the production
// profile's fixture (conformance.ProductionCase.Groups). current answers the
// service of the process serving now: the provider outlives a restart of the
// host, and delivers each change to whichever process then serves.
func productionGroupsCase(t *testing.T, ctx context.Context, current func() *business.Service) *conformance.GroupTeamsCase {
	t.Helper()
	return &newProductionGroups(t, ctx, current).GroupTeamsCase
}

// newProductionGroups maps productionGroup to its team and signs both of its
// people in through the provider, which holds them in the group: on return
// they are in the team because the provider said so, and for no other reason.
// RemoveFromGroup and AddToGroup change the group at the provider and have
// the person sign in, the one way this host learns of a change.
func newProductionGroups(t *testing.T, ctx context.Context, current func() *business.Service) *productionGroups {
	t.Helper()
	provider := newGroupsIdentityProvider(t)
	team := teamNamed(t, ctx, current(), fixtureOrganization, productionGroupTeam)
	require.NoError(t, current().MapIdentityProviderGroup(ctx, conformanceAlex, fixtureOrganization, productionGroup, team))
	deliver := func(in bool) func(context.Context, string, string) error {
		return func(ctx context.Context, person, group string) error {
			known, ok := groupsProviderPeople[person]
			if !ok {
				return fmt.Errorf("the fake identity provider knows no person %s", person)
			}
			provider.setMember(known.subject, group, in)
			_, err := provider.signIn(ctx, current(), person, "")
			return err
		}
	}
	for _, person := range []string{productionGroupMember, productionGroupOther} {
		require.NoError(t, deliver(true)(ctx, person, productionGroup), "the provider holds %s in %s", person, productionGroup)
	}
	return &productionGroups{provider: provider, GroupTeamsCase: conformance.GroupTeamsCase{
		Group: productionGroup, Team: team, MemberToken: "fixture-group-member", OtherMemberToken: "fixture-group-other",
		RemoveFromGroup: deliver(false), AddToGroup: deliver(true)}}
}

func testHostIdentityProviderGroups(t *testing.T, ctx context.Context, h teamsHarness) {
	refused := func(t *testing.T, err error, code codes.Code, reason string) {
		t.Helper()
		require.Equal(t, code, status.Code(err), "%v", err)
		require.Contains(t, status.Convert(err).Message(), reason)
	}
	members := func(t *testing.T, team string) []string {
		t.Helper()
		var out []string
		require.NoError(t, h.store.WithControlPlane(ctx, func(ctx context.Context) error {
			rows, err := storetx.Tx(ctx).Query(ctx, `SELECT user_id::text FROM public.team_members WHERE team_id = $1 ORDER BY 1`, team)
			if err != nil {
				return err
			}
			defer rows.Close()
			out = nil
			for rows.Next() {
				var id string
				if err := rows.Scan(&id); err != nil {
					return err
				}
				out = append(out, id)
			}
			return rows.Err()
		}))
		return out
	}
	personEpoch := func(t *testing.T, person string) uint64 {
		t.Helper()
		var epoch uint64
		require.NoError(t, h.store.AuthorityCore().Read(ctx, func(tx authority.Tx) (err error) { epoch, err = tx.PersonEpoch(person); return err }))
		return epoch
	}
	// applied is the answer the store records as last applied to the person.
	applied := func(t *testing.T, person string) (version uint64) {
		t.Helper()
		require.NoError(t, h.store.WithControlPlane(ctx, func(ctx context.Context) (err error) {
			version, _, err = h.store.AppliedIdentityProviderGroups(ctx, fixtureOrganization, person)
			return err
		}))
		return version
	}
	journaled := func(t *testing.T, event business.EventType, resource string) int {
		t.Helper()
		var count int
		require.NoError(t, h.store.WithControlPlane(ctx, func(ctx context.Context) error {
			return storetx.Tx(ctx).QueryRow(ctx, `SELECT count(*) FROM public.audit_events WHERE event_type = $1 AND resource_id = $2`, string(event), resource).Scan(&count)
		}))
		return count
	}
	// The probe of the teams cases, installed at Acme: what a group-fed team
	// is granted here, so its members are issued and checked over the wire.
	all, err := h.core.Installations(ctx, authority.Person{ID: conformanceAlex, Organization: fixtureOrganization, SessionID: "conformance-harness"}, fixtureOrganization)
	require.NoError(t, err)
	i := slices.IndexFunc(all, func(inst domain.Installation) bool {
		return inst.Target == teamsSolution && inst.Status == domain.Active
	})
	require.GreaterOrEqual(t, i, 0, "%s is installed active at Acme", teamsSolution)
	probe := all[i].ID
	grant := func(t *testing.T, role, team string) {
		t.Helper()
		_, err := h.core.GrantRoleAsHost(ctx, authority.RoleRequest{Organization: fixtureOrganization, InstallationID: probe, Role: role, TeamID: team})
		require.NoError(t, err)
	}

	groups := newProductionGroups(t, ctx, func() *business.Service { return h.svc })
	team := groups.Team

	t.Run("groups: a sign-in through the identity provider reads the group claim: a person the provider holds in a group is in the team it feeds, and removed from the group they leave it on their next sign-in, their capabilities alone ending", func(t *testing.T) {
		// Both people signed in through the provider while it held them in the
		// group (newProductionGroups): that alone put them in the team.
		require.Equal(t, []string{productionGroupMember, productionGroupOther}, members(t, team), "the group claim of each sign-in seated its person")
		require.Equal(t, uint64(1), applied(t, productionGroupMember), "the first answer applied to a person is version 1 of the feed")

		// The steps of the production profile's group case, through the same
		// hooks, on a page of this harness.
		member, _ := h.signIn(t, ctx, groups.MemberToken)
		other, _ := h.signIn(t, ctx, groups.OtherMemberToken)
		_, err := h.issue(member)
		refused(t, err, codes.PermissionDenied, "holds no role")
		grant(t, domain.UserRole, team)
		held, err := h.issue(member)
		require.NoError(t, err)
		kept, err := h.issue(other)
		require.NoError(t, err)
		_, err = h.check(ctx, held)
		require.NoError(t, err)
		_, err = h.check(ctx, kept)
		require.NoError(t, err)

		// The same answer again, at another sign-in: nothing moves, nothing
		// ends, and the feed stays at the version applied.
		epoch := personEpoch(t, productionGroupMember)
		records := journaled(t, business.EventTeamIdentityProviderGroupsApplied, productionGroupMember)
		_, err = groups.provider.signIn(ctx, h.svc, productionGroupMember, "")
		require.NoError(t, err)
		require.Equal(t, uint64(1), applied(t, productionGroupMember), "an assertion naming the groups already applied carries the version already applied")
		require.Equal(t, epoch, personEpoch(t, productionGroupMember))
		_, err = h.check(ctx, held)
		require.NoError(t, err, "a sign-in that changes no membership ends nothing")

		// A token that carries no group claim says nothing of the person's
		// groups: it is never read as "in no group".
		groups.provider.omitClaim = true
		_, err = groups.provider.signIn(ctx, h.svc, productionGroupMember, "")
		groups.provider.omitClaim = false
		require.NoError(t, err)
		require.Contains(t, members(t, team), productionGroupMember, "a token without the claim removed nobody")
		_, err = h.check(ctx, held)
		require.NoError(t, err)

		// Removed at the provider: on their next sign-in the person leaves the
		// team, what they were issued is refused and they are issued nothing.
		otherEpoch := personEpoch(t, productionGroupOther)
		require.NoError(t, groups.RemoveFromGroup(ctx, productionGroupMember, groups.Group))
		require.Equal(t, []string{productionGroupOther}, members(t, team))
		require.Equal(t, uint64(2), applied(t, productionGroupMember), "another answer is the next version")
		require.Greater(t, personEpoch(t, productionGroupMember), epoch)
		require.Equal(t, records+1, journaled(t, business.EventTeamIdentityProviderGroupsApplied, productionGroupMember), "the change is one row of the audit journal")
		_, err = h.check(ctx, held)
		refused(t, err, codes.PermissionDenied, "revoked")
		member, _ = h.signIn(t, ctx, groups.MemberToken)
		_, err = h.issue(member)
		refused(t, err, codes.PermissionDenied, "holds no role")
		// The other member of the group is untouched: the very capability
		// they held before still checks, and their epoch did not move.
		_, err = h.check(ctx, kept)
		require.NoError(t, err, "another member of the group lost theirs")
		require.Equal(t, otherEpoch, personEpoch(t, productionGroupOther), "one person's removal moved another's epoch")
		_, err = h.issue(other)
		require.NoError(t, err)

		// Put back at the provider: issued again from their next sign-in, and
		// nothing issued before the removal is revived; the other member's
		// capability stands through the return too.
		require.NoError(t, groups.AddToGroup(ctx, productionGroupMember, groups.Group))
		require.Equal(t, []string{productionGroupMember, productionGroupOther}, members(t, team))
		again, err := h.issue(member)
		require.NoError(t, err)
		_, err = h.check(ctx, again)
		require.NoError(t, err)
		_, err = h.check(ctx, held)
		refused(t, err, codes.PermissionDenied, "revoked")
		_, err = h.check(ctx, kept)
		require.NoError(t, err, "putting one member back ended a capability another already held")
		require.Equal(t, otherEpoch, personEpoch(t, productionGroupOther))

		// The session the sign-in through the provider opens is this host's:
		// it is issued what the team's role gives.
		signedIn, err := groups.provider.signIn(ctx, h.svc, productionGroupMember, "")
		require.NoError(t, err)
		require.NotEmpty(t, signedIn.GetAccessToken())
		require.Equal(t, productionGroupMember, signedIn.GetUser().GetUuid(), "the provider's subject resolved to the fixture's person")
	})

	t.Run("groups: the claim the groups are read from is configuration, and defaults to groups", func(t *testing.T) {
		// The provider issues the person's groups under another name. Read
		// from the default claim, its tokens carry no answer: nothing moves.
		groups.provider.claim = "memberOf"
		t.Cleanup(func() { groups.provider.claim = oidc.DefaultGroupsClaim })
		groups.provider.setMember("fixture-group-member", groups.Group, false)
		_, err := groups.provider.signIn(ctx, h.svc, productionGroupMember, "")
		require.NoError(t, err)
		require.Contains(t, members(t, team), productionGroupMember, "the default claim is groups: a token that names them elsewhere answers nothing")
		// Configured to read that claim, the same provider's answer applies.
		_, err = groups.provider.signIn(ctx, h.svc, productionGroupMember, "memberOf")
		require.NoError(t, err)
		require.NotContains(t, members(t, team), productionGroupMember, "the configured claim is the one read")
		groups.provider.setMember("fixture-group-member", groups.Group, true)
		_, err = groups.provider.signIn(ctx, h.svc, productionGroupMember, "memberOf")
		require.NoError(t, err)
		require.Contains(t, members(t, team), productionGroupMember)
	})

	t.Run("groups: the feed is versioned: versions only increase, one version names one answer, a baseline bounds a run of them, and the membership, the answer recorded and the epoch move in one transaction", func(t *testing.T) {
		const group = "feed-probe"
		feedTeam := teamNamed(t, ctx, h.svc, fixtureOrganization, "Feed team")
		require.NoError(t, h.svc.MapIdentityProviderGroup(ctx, conformanceAlex, fixtureOrganization, group, feedTeam))
		// One group feeds one team.
		require.ErrorIs(t, h.svc.MapIdentityProviderGroup(ctx, conformanceAlex, fixtureOrganization, group, team), business.ErrIdentityProviderGroupFeedsAnotherTeam)
		answer := func(version, baseline uint64, groups ...string) (business.IdentityProviderGroupChange, error) {
			return h.svc.ApplyVersionedIdentityProviderGroups(ctx, fixtureOrganization, groupFeedPerson, business.IdentityProviderGroupAnswer{Groups: groups, Version: version, Baseline: baseline})
		}
		grant(t, domain.UserRole, feedTeam)
		person, _ := h.signIn(t, ctx, "fixture-group-feed")

		// An answer with no version is no answer.
		_, err := answer(0, 0, group)
		require.Error(t, err)
		require.Empty(t, members(t, feedTeam))

		change, err := answer(5, 0, group)
		require.NoError(t, err)
		require.Equal(t, business.IdentityProviderGroupChange{Added: []string{feedTeam}}, change)
		require.Equal(t, []string{groupFeedPerson}, members(t, feedTeam))
		require.Equal(t, uint64(5), applied(t, groupFeedPerson))
		token, err := h.issue(person)
		require.NoError(t, err)

		// The same answer at the same version is a no-op.
		epoch := personEpoch(t, groupFeedPerson)
		change, err = answer(5, 0, group)
		require.NoError(t, err)
		require.Equal(t, business.IdentityProviderGroupChange{}, change)
		require.Equal(t, epoch, personEpoch(t, groupFeedPerson))

		// Another answer at the version applied is refused and changes nothing.
		_, err = answer(5, 0)
		require.ErrorIs(t, err, authority.ErrConflictingGroups)
		// An older answer is refused and changes nothing, whatever it says.
		_, err = answer(4, 0)
		require.ErrorIs(t, err, authority.ErrStaleGroups)
		require.Equal(t, []string{groupFeedPerson}, members(t, feedTeam))
		require.Equal(t, uint64(5), applied(t, groupFeedPerson))
		require.Equal(t, epoch, personEpoch(t, groupFeedPerson))
		_, err = h.check(ctx, token)
		require.NoError(t, err, "a refused answer ended nothing")

		// A crash after every write and before the commit leaves the
		// membership, the answer recorded and the epoch where they were: the
		// version was not consumed, so the same answer applies afterwards.
		died := errors.New("the process died before the commit")
		_, err = h.svc.ApplyVersionedIdentityProviderGroups(business.WithIdentityProviderGroupFault(ctx, died), fixtureOrganization, groupFeedPerson,
			business.IdentityProviderGroupAnswer{Version: 6})
		require.ErrorIs(t, err, died)
		require.Equal(t, []string{groupFeedPerson}, members(t, feedTeam), "the removal did not commit")
		require.Equal(t, uint64(5), applied(t, groupFeedPerson), "nor did the answer")
		require.Equal(t, epoch, personEpoch(t, groupFeedPerson), "nor the epoch")
		_, err = h.check(ctx, token)
		require.NoError(t, err)

		// A newer answer applies: the person leaves, and what they held ends.
		change, err = answer(6, 0)
		require.NoError(t, err)
		require.Equal(t, business.IdentityProviderGroupChange{Removed: []string{feedTeam}}, change)
		require.Empty(t, members(t, feedTeam))
		require.Greater(t, personEpoch(t, groupFeedPerson), epoch)
		_, err = h.check(ctx, token)
		refused(t, err, codes.PermissionDenied, "revoked")
		// The answer that seated them, arriving late, does not put them back.
		_, err = answer(5, 0, group)
		require.ErrorIs(t, err, authority.ErrStaleGroups)
		require.Empty(t, members(t, feedTeam), "a late answer undid a newer one")

		// An answer of another baseline than the organisation's is refused,
		// however high its version.
		_, err = answer(100, 1, group)
		require.ErrorIs(t, err, authority.ErrOtherBaseline)
		// The provider's counter started again: the operator moves the
		// organisation to its new baseline, with a reason, on the record.
		require.Error(t, h.svc.RebaselineIdentityProviderGroups(ctx, "", fixtureOrganization, 1, "the directory was rebuilt"), "a re-baseline names its operator")
		require.Error(t, h.svc.RebaselineIdentityProviderGroups(ctx, "conformance-operator", fixtureOrganization, 1, ""), "and its reason")
		moved := journaled(t, business.EventTeamIdentityProviderGroupsRebaselined, fixtureOrganization)
		require.NoError(t, h.svc.RebaselineIdentityProviderGroups(ctx, "conformance-operator", fixtureOrganization, 1, "the directory was rebuilt"))
		require.Equal(t, moved+1, journaled(t, business.EventTeamIdentityProviderGroupsRebaselined, fixtureOrganization))
		require.Error(t, h.svc.RebaselineIdentityProviderGroups(ctx, "conformance-operator", fixtureOrganization, 1, "again"), "a baseline only moves forward")
		// The first answer under the new baseline applies whatever its
		// version, and an answer of the old one is refused from then on.
		change, err = answer(1, 1, group)
		require.NoError(t, err)
		require.Equal(t, business.IdentityProviderGroupChange{Added: []string{feedTeam}}, change)
		_, err = answer(7, 0)
		require.ErrorIs(t, err, authority.ErrOtherBaseline)
		require.Equal(t, []string{groupFeedPerson}, members(t, feedTeam))

		// The people the provider's sign-ins feed are ordered by this host
		// under the organisation's baseline as it now stands: their next
		// answer applies.
		require.NoError(t, groups.RemoveFromGroup(ctx, productionGroupMember, groups.Group))
		require.NotContains(t, members(t, team), productionGroupMember)
		require.NoError(t, groups.AddToGroup(ctx, productionGroupMember, groups.Group))
		require.Contains(t, members(t, team), productionGroupMember)
	})

	// Left as the production profile's case expects to find it: both people
	// in the group and in the team, which holds no role on the suite's page.
	require.Equal(t, []string{productionGroupMember, productionGroupOther}, members(t, team))
}

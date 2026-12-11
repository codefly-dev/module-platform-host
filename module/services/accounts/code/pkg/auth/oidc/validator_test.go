package oidc_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"

	"accounts/pkg/auth"
	"accounts/pkg/auth/oidc"
)

// fakeIdP serves a JWKS for a generated RSA key and can mint RS256 tokens
// with arbitrary claims. Exercises the OIDC validator without a network
// dependency on any real provider.
type fakeIdP struct {
	t      *testing.T
	priv   *rsa.PrivateKey
	kid    string
	server *httptest.Server
	issuer string
}

func newFakeIdP(t *testing.T) *fakeIdP {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	fi := &fakeIdP{t: t, priv: priv, kid: "test-kid-1"}
	mux := http.NewServeMux()
	mux.HandleFunc("/jwks", fi.serveJWKS)
	fi.server = httptest.NewServer(mux)
	fi.issuer = "https://idp.test/tenant"
	t.Cleanup(fi.server.Close)
	return fi
}

func (f *fakeIdP) jwksURL() string { return f.server.URL + "/jwks" }

func (f *fakeIdP) serveJWKS(w http.ResponseWriter, _ *http.Request) {
	n := base64.RawURLEncoding.EncodeToString(f.priv.N.Bytes())
	e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(f.priv.E)).Bytes())
	_ = json.NewEncoder(w).Encode(map[string]any{
		"keys": []map[string]any{{
			"kty": "RSA", "use": "sig", "kid": f.kid, "alg": "RS256", "n": n, "e": e,
		}},
	})
}

func (f *fakeIdP) sign(t *testing.T, claims jwt.MapClaims) string {
	t.Helper()
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = f.kid
	signed, err := token.SignedString(f.priv)
	require.NoError(t, err)
	return signed
}

func (f *fakeIdP) validClaims() jwt.MapClaims {
	now := time.Now()
	return jwt.MapClaims{
		"iss":             f.issuer,
		"aud":             "test-audience",
		"sub":             "user_01ABCXYZ",
		"email":           "user@acme.com",
		"email_verified":  true,
		"organization_id": "org_01DEFGHI",
		"iat":             now.Unix(),
		"nbf":             now.Add(-time.Second).Unix(),
		"exp":             now.Add(15 * time.Minute).Unix(),
	}
}

func newValidator(t *testing.T, fi *fakeIdP) *oidc.Validator {
	t.Helper()
	v, err := oidc.New(oidc.Config{
		ProviderName: "test-provider",
		Issuer:       fi.issuer,
		JWKSURL:      fi.jwksURL(),
		Audience:     "test-audience",
	})
	require.NoError(t, err)
	return v
}

// ============================================================================

func TestNew_ValidatesRequiredFields(t *testing.T) {
	_, err := oidc.New(oidc.Config{})
	require.Error(t, err)

	_, err = oidc.New(oidc.Config{ProviderName: "x"})
	require.Error(t, err)

	_, err = oidc.New(oidc.Config{ProviderName: "x", Issuer: "y"})
	require.Error(t, err)
}

func TestNew_RequiresAudienceBinding(t *testing.T) {
	base := oidc.Config{ProviderName: "x", Issuer: "y", JWKSURL: "z"}

	// No binding at all: construction must fail closed.
	_, err := oidc.New(base)
	require.ErrorContains(t, err, "audience binding")

	// A ClientIDClaim without a ClientID is not a binding: an empty ClientID
	// would accept any token carrying an empty claim.
	half := base
	half.ClientIDClaim = "client_id"
	_, err = oidc.New(half)
	require.ErrorContains(t, err, "audience binding")

	// Either full binding satisfies the requirement.
	withAud := base
	withAud.Audience = "api://acme"
	_, err = oidc.New(withAud)
	require.NoError(t, err)

	withClientID := base
	withClientID.ClientIDClaim = "client_id"
	withClientID.ClientID = "client_123"
	_, err = oidc.New(withClientID)
	require.NoError(t, err)
}

func TestValidate_WrongOrAbsentAudienceRejected(t *testing.T) {
	ctx := context.Background()
	fi := newFakeIdP(t)
	v := newValidator(t, fi) // configured with Audience "test-audience"

	wrong := fi.validClaims()
	wrong["aud"] = "someone-elses-audience"
	_, err := v.Validate(ctx, fi.sign(t, wrong))
	require.ErrorIs(t, err, auth.ErrTokenWrongAudience)

	// An absent aud is likewise rejected: with an audience configured, jwt/v5
	// treats the claim as required and rejects the token outright.
	absent := fi.validClaims()
	delete(absent, "aud")
	_, err = v.Validate(ctx, fi.sign(t, absent))
	require.Error(t, err)
}

func TestValidate_Happy(t *testing.T) {
	ctx := context.Background()
	fi := newFakeIdP(t)
	v := newValidator(t, fi)

	claims, err := v.Validate(ctx, fi.sign(t, fi.validClaims()))
	require.NoError(t, err)
	require.Equal(t, "test-provider", claims.Provider)
	require.Equal(t, "user_01ABCXYZ", claims.Subject)
	require.Equal(t, "user@acme.com", claims.Email)
	require.True(t, claims.EmailVerified)
	require.Equal(t, "org_01DEFGHI", claims.ProviderOrgID)
	require.False(t, claims.ExpiresAt.IsZero())
}

func TestValidate_NameClaimMapping(t *testing.T) {
	ctx := context.Background()
	fi := newFakeIdP(t)
	v := newValidator(t, fi)

	// The standard `name` claim populates the display name.
	withName := fi.validClaims()
	withName["name"] = "Alice Example"
	claims, err := v.Validate(ctx, fi.sign(t, withName))
	require.NoError(t, err)
	require.Equal(t, "Alice Example", claims.DisplayName)

	// When `name` is absent, `given_name` is the fallback.
	withGiven := fi.validClaims()
	withGiven["given_name"] = "Alice"
	claims, err = v.Validate(ctx, fi.sign(t, withGiven))
	require.NoError(t, err)
	require.Equal(t, "Alice", claims.DisplayName)

	// A provider that asserts no name leaves the display name empty rather than
	// failing — it is purely presentational.
	claims, err = v.Validate(ctx, fi.sign(t, fi.validClaims()))
	require.NoError(t, err)
	require.Empty(t, claims.DisplayName)
}

func TestValidate_EmailVerifiedClaimMapping(t *testing.T) {
	ctx := context.Background()
	fi := newFakeIdP(t)
	v := newValidator(t, fi)

	cases := []struct {
		name  string
		value any
		want  bool
	}{
		{"boolean true", true, true},
		{"boolean false", false, false},
		{"string true", "true", true},
		{"string false", "false", false},
		{"absent claim", nil, false},
		{"unexpected shape", 1, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := fi.validClaims()
			if tc.name == "absent claim" {
				delete(c, "email_verified")
			} else {
				c["email_verified"] = tc.value
			}
			claims, err := v.Validate(ctx, fi.sign(t, c))
			require.NoError(t, err)
			require.Equal(t, tc.want, claims.EmailVerified)
		})
	}
}

func TestValidate_Expired(t *testing.T) {
	ctx := context.Background()
	fi := newFakeIdP(t)
	v := newValidator(t, fi)

	c := fi.validClaims()
	c["exp"] = time.Now().Add(-1 * time.Hour).Unix()
	c["iat"] = time.Now().Add(-2 * time.Hour).Unix()
	c["nbf"] = time.Now().Add(-2 * time.Hour).Unix()

	_, err := v.Validate(ctx, fi.sign(t, c))
	require.Error(t, err)
	require.True(t, errors.Is(err, auth.ErrTokenExpired))
}

func TestValidate_WrongIssuer(t *testing.T) {
	ctx := context.Background()
	fi := newFakeIdP(t)
	v := newValidator(t, fi)

	c := fi.validClaims()
	c["iss"] = "https://attacker.example.com"

	_, err := v.Validate(ctx, fi.sign(t, c))
	require.Error(t, err)
	require.True(t, errors.Is(err, auth.ErrTokenWrongIssuer))
}

func TestValidate_MissingEmail(t *testing.T) {
	ctx := context.Background()
	fi := newFakeIdP(t)
	v := newValidator(t, fi)

	c := fi.validClaims()
	delete(c, "email")

	_, err := v.Validate(ctx, fi.sign(t, c))
	require.Error(t, err)
	require.True(t, errors.Is(err, auth.ErrMissingEmail))
}

func TestValidate_AllowsProviderAdapterToSupplyEmailAndChecksClientIDClaim(t *testing.T) {
	ctx := context.Background()
	fi := newFakeIdP(t)
	v, err := oidc.New(oidc.Config{
		ProviderName:      "workos",
		Issuer:            fi.issuer,
		JWKSURL:           fi.jwksURL(),
		OrgClaim:          "org_id",
		AllowMissingEmail: true,
		ClientIDClaim:     "client_id",
		ClientID:          "client_123",
	})
	require.NoError(t, err)

	c := fi.validClaims()
	delete(c, "email")
	c["client_id"] = "client_123"
	c["org_id"] = "org_123"
	claims, err := v.Validate(ctx, fi.sign(t, c))
	require.NoError(t, err)
	require.Empty(t, claims.Email)
	require.Equal(t, "org_123", claims.ProviderOrgID)

	c["client_id"] = "different-client"
	_, err = v.Validate(ctx, fi.sign(t, c))
	require.ErrorIs(t, err, auth.ErrTokenWrongAudience)
}

func TestValidate_UnknownKid(t *testing.T) {
	ctx := context.Background()
	fi := newFakeIdP(t)
	v := newValidator(t, fi)

	otherPriv, _ := rsa.GenerateKey(rand.Reader, 2048)
	tk := jwt.NewWithClaims(jwt.SigningMethodRS256, fi.validClaims())
	tk.Header["kid"] = "unknown-kid"
	signed, _ := tk.SignedString(otherPriv)

	_, err := v.Validate(ctx, signed)
	require.Error(t, err)
}

func TestValidate_WrongSignature(t *testing.T) {
	ctx := context.Background()
	fi := newFakeIdP(t)
	v := newValidator(t, fi)

	otherPriv, _ := rsa.GenerateKey(rand.Reader, 2048)
	tk := jwt.NewWithClaims(jwt.SigningMethodRS256, fi.validClaims())
	tk.Header["kid"] = fi.kid
	signed, _ := tk.SignedString(otherPriv)

	_, err := v.Validate(ctx, signed)
	require.Error(t, err)
	require.True(t, errors.Is(err, auth.ErrTokenSignature))
}

func TestValidate_AlgNoneRejected(t *testing.T) {
	ctx := context.Background()
	fi := newFakeIdP(t)
	v := newValidator(t, fi)

	header := `{"alg":"none","typ":"JWT","kid":"` + fi.kid + `"}`
	payload := fmt.Sprintf(`{"iss":%q,"sub":"x","email":"x@y.com","exp":9999999999}`, fi.issuer)
	enc := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	forged := enc(header) + "." + enc(payload) + "."

	_, err := v.Validate(ctx, forged)
	require.Error(t, err)
}

func TestValidate_JWKSCaching(t *testing.T) {
	ctx := context.Background()
	fi := newFakeIdP(t)

	calls := 0
	mux := http.NewServeMux()
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		calls++
		fi.serveJWKS(w, r)
	})
	cachingServer := httptest.NewServer(mux)
	t.Cleanup(cachingServer.Close)

	v, err := oidc.New(oidc.Config{
		ProviderName: "test",
		Issuer:       fi.issuer,
		JWKSURL:      cachingServer.URL + "/jwks",
		Audience:     "test-audience",
		CacheTTL:     5 * time.Minute,
	})
	require.NoError(t, err)

	for range 10 {
		_, err := v.Validate(ctx, fi.sign(t, fi.validClaims()))
		require.NoError(t, err)
	}
	require.Equal(t, 1, calls, "JWKS must be fetched exactly once across 10 validations")
}

// ============================================================================
// Presets
// ============================================================================

func TestAuth0Config(t *testing.T) {
	c := oidc.Auth0Config("acme.auth0.com", "https://api.acme.com")
	require.Equal(t, "auth0", c.ProviderName)
	require.Equal(t, "https://acme.auth0.com/", c.Issuer)
	require.Contains(t, c.JWKSURL, "well-known/jwks.json")
	require.Equal(t, "https://api.acme.com", c.Audience)
	require.Equal(t, "org_id", c.OrgClaim)
}

func TestClerkConfig(t *testing.T) {
	c := oidc.ClerkConfig("clerk.acme.com", "clerk-app-audience")
	require.Equal(t, "clerk", c.ProviderName)
	require.Equal(t, "https://clerk.acme.com", c.Issuer)
	require.Equal(t, "clerk-app-audience", c.Audience)

	// The preset must build a validator without further configuration.
	_, err := oidc.New(c)
	require.NoError(t, err)
}

func TestGoogleConfig(t *testing.T) {
	c := oidc.GoogleConfig("client-id.apps.googleusercontent.com")
	require.Equal(t, "google", c.ProviderName)
	require.Equal(t, "https://accounts.google.com", c.Issuer)
	require.Equal(t, "client-id.apps.googleusercontent.com", c.Audience)
	require.Equal(t, "", c.OrgClaim)
}

// ============================================================================
// Preset → Validator smoke: make sure presets plug into the generic New.
// ============================================================================

func TestWorkOSStyleClaimMappingWithFakeJWKS(t *testing.T) {
	ctx := context.Background()
	fi := newFakeIdP(t)

	// Mirror the WorkOS claim mapping the composition root applies from
	// discovery + IDENTITY_* configuration (see buildDiscoveredOIDCStack): the
	// organization under "org_id", the application bound through the "client_id"
	// claim, and a verified email supplied from the token-exchange response
	// rather than the signed token.
	cfg := oidc.Config{
		ProviderName:      "workos",
		Issuer:            fi.issuer,
		JWKSURL:           fi.jwksURL(),
		OrgClaim:          "org_id",
		ClientIDClaim:     "client_id",
		ClientID:          "client_01ABC",
		AllowMissingEmail: true,
	}

	v, err := oidc.New(cfg)
	require.NoError(t, err)

	workOSClaims := fi.validClaims()
	delete(workOSClaims, "organization_id")
	workOSClaims["org_id"] = "org_01DEFGHI"
	workOSClaims["client_id"] = "client_01ABC"
	claims, err := v.Validate(ctx, fi.sign(t, workOSClaims))
	require.NoError(t, err)
	require.Equal(t, "workos", claims.Provider)
	require.Equal(t, "org_01DEFGHI", claims.ProviderOrgID,
		"WorkOS mapping must use the 'org_id' claim name")
}

func TestValidateWithNonce(t *testing.T) {
	ctx := context.Background()
	fi := newFakeIdP(t)
	v := newValidator(t, fi)

	t.Run("matching nonce accepted", func(t *testing.T) {
		claims := fi.validClaims()
		claims["nonce"] = "nonce-abc123"
		got, err := v.ValidateWithNonce(ctx, fi.sign(t, claims), "nonce-abc123")
		require.NoError(t, err)
		require.Equal(t, "user_01ABCXYZ", got.Subject)
	})

	t.Run("mismatched nonce rejected", func(t *testing.T) {
		claims := fi.validClaims()
		claims["nonce"] = "nonce-abc123"
		_, err := v.ValidateWithNonce(ctx, fi.sign(t, claims), "nonce-different")
		require.ErrorIs(t, err, auth.ErrTokenWrongNonce)
	})

	t.Run("absent nonce rejected when one is expected", func(t *testing.T) {
		_, err := v.ValidateWithNonce(ctx, fi.sign(t, fi.validClaims()), "nonce-abc123")
		require.ErrorIs(t, err, auth.ErrTokenWrongNonce)
	})

	t.Run("empty expected nonce skips the check", func(t *testing.T) {
		got, err := v.ValidateWithNonce(ctx, fi.sign(t, fi.validClaims()), "")
		require.NoError(t, err)
		require.Equal(t, "user_01ABCXYZ", got.Subject)
	})
}

// The groups a verified token asserts feed teams, so "no answer" and "in no
// group" must never be confused: only a well-formed claim is an answer.
func TestValidate_GroupsClaim(t *testing.T) {
	fi := newFakeIdP(t)
	read := func(t *testing.T, claim string, set func(jwt.MapClaims)) *auth.Claims {
		t.Helper()
		v, err := oidc.New(oidc.Config{ProviderName: "workos", Issuer: fi.issuer, JWKSURL: fi.jwksURL(), Audience: "api://test", GroupsClaim: claim})
		require.NoError(t, err)
		claims := fi.validClaims()
		claims["aud"] = "api://test"
		set(claims)
		out, err := v.Validate(context.Background(), fi.sign(t, claims))
		require.NoError(t, err)
		return out
	}
	for name, tc := range map[string]struct {
		claim    string
		set      func(jwt.MapClaims)
		groups   []string
		asserted bool
	}{
		"the default claim is groups":              {"", func(c jwt.MapClaims) { c["groups"] = []string{"eng", "ops"} }, []string{"eng", "ops"}, true},
		"an empty array is an answer: no group":    {"", func(c jwt.MapClaims) { c["groups"] = []string{} }, []string{}, true},
		"one string is one group":                  {"", func(c jwt.MapClaims) { c["groups"] = "eng" }, []string{"eng"}, true},
		"an absent claim is no answer":             {"", func(jwt.MapClaims) {}, nil, false},
		"a null claim is no answer":                {"", func(c jwt.MapClaims) { c["groups"] = nil }, nil, false},
		"a claim that is not strings is no answer": {"", func(c jwt.MapClaims) { c["groups"] = []any{"eng", 7} }, nil, false},
		"a claim moved out of the token is no answer": {"", func(c jwt.MapClaims) {
			c["_claim_names"] = map[string]any{"groups": "src1"}
		}, nil, false},
		"the configured claim is the one read": {"memberOf", func(c jwt.MapClaims) {
			c["memberOf"] = []string{"eng"}
			c["groups"] = []string{"other"}
		}, []string{"eng"}, true},
		"and the default one is then ignored": {"memberOf", func(c jwt.MapClaims) { c["groups"] = []string{"other"} }, nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			out := read(t, tc.claim, tc.set)
			require.Equal(t, tc.asserted, out.GroupsAsserted)
			require.Equal(t, tc.groups, out.Groups)
		})
	}
}

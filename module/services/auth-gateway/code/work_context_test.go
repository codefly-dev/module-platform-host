package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
	"github.com/codefly-dev/core/workcontext"
	carrier "github.com/codefly-dev/sdk-go/workcontext"
	"github.com/stretchr/testify/require"
)

func mustEd25519(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	return pub, priv
}

func jwksDocument(keys map[string]ed25519.PublicKey) string {
	document := struct {
		Keys []map[string]string `json:"keys"`
	}{}
	for kid, pub := range keys {
		document.Keys = append(document.Keys, map[string]string{
			"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig",
			"kid": kid, "x": base64.RawURLEncoding.EncodeToString(pub),
		})
	}
	raw, _ := json.Marshal(document)
	return string(raw)
}

// jwksServer serves the given JWKS document and counts how many times it was
// fetched, so tests can assert that unknown key ids do not stampede refetches.
func jwksServer(t *testing.T, document string, hits *int64) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if hits != nil {
			atomic.AddInt64(hits, 1)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(document))
	}))
	t.Cleanup(server.Close)
	return server
}

// edgeCapability describes a capability an edge test presents, minted by core's
// own Authority exactly as accounts mints one.
type edgeCapability struct {
	Audience string
	Tenant   string
	Owner    string
	Session  string
	Now      func() time.Time
	// Installation is the seal; empty seals to "installation-1".
	Installation string
	// Issuer defaults to the issuer this edge trusts.
	Issuer string
}

// mintCapability signs c with core's Authority under kid/priv, sealed against
// an in-memory seal source holding the owner as a person who bears no
// execution. The edge consults no live state, so the source only has to let
// the mint succeed.
func mintCapability(t *testing.T, kid string, priv ed25519.PrivateKey, c edgeCapability) string {
	t.Helper()
	if c.Tenant == "" {
		c.Tenant = "tenant-1"
	}
	if c.Owner == "" {
		c.Owner = "user-1"
	}
	if c.Installation == "" {
		c.Installation = "installation-1"
	}
	if c.Issuer == "" {
		c.Issuer = workContextIssuer
	}
	seals := workcontext.NewMemorySealSource()
	require.NoError(t, seals.Put(c.Owner, workcontext.Seal{InstallationID: c.Installation, InstallationRevision: 1}))
	require.NoError(t, seals.PutEpoch(c.Owner, 1))
	authority := &workcontext.Authority{
		Issuer: c.Issuer, KeyID: kid, Key: priv,
		Revisions: workcontext.FixedRevision(1), Seals: seals, Now: c.Now,
	}
	token, _, err := authority.Start(context.Background(), workcontext.StartInput{
		TenantID:           c.Tenant,
		OwnerPrincipalID:   c.Owner,
		OwnerPrincipalKind: "human",
		OrganizationID:     c.Tenant,
		TaskID:             "task-1",
		Audience:           c.Audience,
		AuthorityScopes:    []*basev1.WorkScopeV1{{ResourceKind: "audit", Actions: []string{"read"}}},
		InstallationID:     c.Installation,
		SessionID:          c.Session,
		TTL:                5 * time.Minute,
	})
	require.NoError(t, err)
	return token
}

func mintWorkContext(t *testing.T, kid string, priv ed25519.PrivateKey, now func() time.Time) string {
	t.Helper()
	return mintCapability(t, kid, priv, edgeCapability{Audience: "solution:demo", Session: "session-1", Now: now})
}

// inspect is the edge check reduced to its verdict.
func inspect(v *workContextVerifier, ctx context.Context, token string, permitted ...string) error {
	_, err := v.Inspect(ctx, token, permitted...)
	return err
}

func TestWorkContextVerifier_ValidTokenPasses(t *testing.T) {
	pub, priv := mustEd25519(t)
	const kid = "key-1"
	server := jwksServer(t, jwksDocument(map[string]ed25519.PublicKey{kid: pub}), nil)

	verifier := newWorkContextVerifier(server.URL)
	err := inspect(verifier, context.Background(), mintWorkContext(t, kid, priv, nil), "solution:demo")
	require.NoError(t, err)
}

func TestWorkContextVerifier_ForgedSignatureFailsClosed(t *testing.T) {
	pub, _ := mustEd25519(t)
	_, attacker := mustEd25519(t)
	const kid = "key-1"
	server := jwksServer(t, jwksDocument(map[string]ed25519.PublicKey{kid: pub}), nil)

	verifier := newWorkContextVerifier(server.URL)
	// Claims the published key id but is signed by a key the JWKS never lists.
	err := inspect(verifier, context.Background(), mintWorkContext(t, kid, attacker, nil), "solution:demo")
	require.ErrorIs(t, err, errInvalidWorkContext)
	require.ErrorIs(t, err, workcontext.ErrInvalid)
}

func TestWorkContextVerifier_ExpiredTokenFailsClosed(t *testing.T) {
	pub, priv := mustEd25519(t)
	const kid = "key-1"
	server := jwksServer(t, jwksDocument(map[string]ed25519.PublicKey{kid: pub}), nil)

	past := func() time.Time { return time.Now().Add(-time.Hour) }
	verifier := newWorkContextVerifier(server.URL)
	err := inspect(verifier, context.Background(), mintWorkContext(t, kid, priv, past), "solution:demo")
	require.ErrorIs(t, err, errInvalidWorkContext)
	require.ErrorIs(t, err, workcontext.ErrInvalid)
}

func TestWorkContextVerifier_ForeignEncodingRetainsCoreRefusal(t *testing.T) {
	_, priv := mustEd25519(t)
	payload := []byte(`{"kind":"foreign"}`)
	token := base64.RawURLEncoding.EncodeToString(payload) + "." +
		base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, payload))
	verifier := newWorkContextVerifier("http://127.0.0.1:0")
	err := inspect(verifier, context.Background(), token, "solution:demo")
	require.ErrorIs(t, err, errInvalidWorkContext)
	require.ErrorIs(t, err, workcontext.ErrNotACoreToken)
}

func TestWorkContextVerifier_JWKSUnreachableFailsClosed(t *testing.T) {
	_, priv := mustEd25519(t)
	server := jwksServer(t, jwksDocument(map[string]ed25519.PublicKey{"key-1": priv.Public().(ed25519.PublicKey)}), nil)
	url := server.URL
	server.Close()

	verifier := newWorkContextVerifier(url)
	err := inspect(verifier, context.Background(), mintWorkContext(t, "key-1", priv, nil), "solution:demo")
	// An upstream outage retains the same edge classification. The HTTP boundary
	// must not reveal its underlying transport cause.
	require.ErrorIs(t, err, errInvalidWorkContext)
}

func TestWorkContextVerifier_UnknownKeyIDDoesNotStampede(t *testing.T) {
	pub, _ := mustEd25519(t)
	_, other := mustEd25519(t)
	var hits int64
	server := jwksServer(t, jwksDocument(map[string]ed25519.PublicKey{"key-1": pub}), &hits)

	verifier := newWorkContextVerifier(server.URL)
	ctx := context.Background()
	for i := 0; i < 5; i++ {
		err := inspect(verifier, ctx, mintWorkContext(t, "rotated-away", other, nil), "solution:demo")
		require.ErrorIs(t, err, errInvalidWorkContext)
	}
	// One warm fetch plus at most one unknown-key probe within the cache window.
	require.LessOrEqual(t, atomic.LoadInt64(&hits), int64(2))
}

func TestWorkContextVerifier_PicksUpRotatedKey(t *testing.T) {
	current, currentPriv := mustEd25519(t)
	next, nextPriv := mustEd25519(t)

	var document atomic.Pointer[string]
	only := jwksDocument(map[string]ed25519.PublicKey{"key-1": current})
	document.Store(&only)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(*document.Load()))
	}))
	t.Cleanup(server.Close)

	verifier := newWorkContextVerifier(server.URL)
	ctx := context.Background()
	require.NoError(t, inspect(verifier, ctx, mintWorkContext(t, "key-1", currentPriv, nil), "solution:demo"))

	// Rotate: publish key-2 alongside key-1. The cache is still fresh, so the
	// unknown-key probe — not a TTL refresh — must discover the new key.
	rotated := jwksDocument(map[string]ed25519.PublicKey{"key-1": current, "key-2": next})
	document.Store(&rotated)
	require.NoError(t, inspect(verifier, ctx, mintWorkContext(t, "key-2", nextPriv, nil), "solution:demo"))
}

func TestWorkContextVerifier_ConcurrentColdRequestsShareOneFetch(t *testing.T) {
	pub, priv := mustEd25519(t)
	const kid = "key-1"
	document := jwksDocument(map[string]ed25519.PublicKey{kid: pub})

	var hits int64
	// A deliberate delay widens the window so every goroutine reaches the fetch
	// while the cache is still cold; without single-flight each would issue its
	// own request (and, on the outage path, its own serialized 2s round-trip).
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt64(&hits, 1)
		time.Sleep(50 * time.Millisecond)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(document))
	}))
	t.Cleanup(server.Close)

	verifier := newWorkContextVerifier(server.URL)
	token := mintWorkContext(t, kid, priv, nil)

	const workers = 20
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- inspect(verifier, context.Background(), token, "solution:demo")
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	require.Equal(t, int64(1), atomic.LoadInt64(&hits), "concurrent cold requests must coalesce into one JWKS fetch")
}

func TestWorkContextVerifier_RefreshWarmsKeys(t *testing.T) {
	pub, priv := mustEd25519(t)
	const kid = "key-1"
	server := jwksServer(t, jwksDocument(map[string]ed25519.PublicKey{kid: pub}), nil)
	url := server.URL

	verifier := newWorkContextVerifier(url)
	require.NoError(t, verifier.Refresh(context.Background()))

	// Keys are warm, so a valid token verifies from cache even once the
	// publisher is unreachable.
	server.Close()
	err := inspect(verifier, context.Background(), mintWorkContext(t, kid, priv, nil), "solution:demo")
	require.NoError(t, err)
}

func TestWorkContextVerifier_RefreshFailsClosedWhenUnreachable(t *testing.T) {
	server := jwksServer(t, `{"keys":[]}`, nil)
	url := server.URL
	server.Close()

	verifier := newWorkContextVerifier(url)
	require.ErrorIs(t, verifier.Refresh(context.Background()), errInvalidWorkContext)
}

func TestParseJWKS_RejectsEmptyKeySet(t *testing.T) {
	_, err := parseJWKS([]byte(`{"keys":[]}`))
	require.Error(t, err)
}

// TestWorkContextVerifier_MalformedJWKSFailsClosedAsInvalid keeps the property
// the parse-level test used to assert directly: parseJWKS is shared with the
// access-token path and so returns a bare error, and it is this path that must
// still fold a publisher serving an unusable key set into the single invalid
// sentinel rather than leaking a distinct error class.
func TestWorkContextVerifier_MalformedJWKSFailsClosedAsInvalid(t *testing.T) {
	_, priv := mustEd25519(t)
	for name, document := range map[string]string{
		"empty key set":  `{"keys":[]}`,
		"not json":       `{"keys":`,
		"missing key id": `{"keys":[{"kty":"OKP","crv":"Ed25519","alg":"EdDSA","x":"AAAA"}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			server := jwksServer(t, document, nil)
			verifier := newWorkContextVerifier(server.URL)
			err := inspect(verifier, context.Background(), mintWorkContext(t, "key-1", priv, nil), "solution:demo")
			require.ErrorIs(t, err, errInvalidWorkContext)
		})
	}
}

// TestWorkContextVerifier_UnknownKeyIDDoesNotBlockARotatedKey is the Work
// Context half of the probe-budget regression. It matters more here than on the
// access-token path: warmWorkContextKeys runs once at boot and never refreshes,
// so nothing but the probe or a TTL expiry would have reopened a window that
// one unrecognised key id had exhausted.
func TestWorkContextVerifier_UnknownKeyIDDoesNotBlockARotatedKey(t *testing.T) {
	current, currentPriv := mustEd25519(t)
	next, nextPriv := mustEd25519(t)

	var document atomic.Pointer[string]
	only := jwksDocument(map[string]ed25519.PublicKey{"key-1": current})
	document.Store(&only)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(*document.Load()))
	}))
	t.Cleanup(server.Close)

	verifier := newWorkContextVerifier(server.URL)
	advance := freezeClock(verifier.cache)
	ctx := context.Background()
	require.NoError(t, inspect(verifier, ctx, mintWorkContext(t, "key-1", currentPriv, nil), "solution:demo"))

	// One presented capability names a key id nobody publishes.
	_, attacker := mustEd25519(t)
	require.ErrorIs(t, inspect(verifier, ctx, mintWorkContext(t, "rotated-away", attacker, nil), "solution:demo"),
		errInvalidWorkContext)

	// The rotation lands while the cache is still fresh.
	rotated := jwksDocument(map[string]ed25519.PublicKey{"key-1": current, "key-2": next})
	document.Store(&rotated)

	advance(jwksProbeInterval)
	require.NoError(t, inspect(verifier, ctx, mintWorkContext(t, "key-2", nextPriv, nil), "solution:demo"),
		"an unrecognised key id must not deny the probe to a genuinely rotated-in key")
}

func TestParseJWKS_SkipsNonEd25519Keys(t *testing.T) {
	pub, _ := mustEd25519(t)
	document := fmt.Sprintf(
		`{"keys":[{"kty":"RSA","kid":"rsa-1"},{"kty":"OKP","crv":"Ed25519","use":"sig","kid":"ed-1","x":%q}]}`,
		base64.RawURLEncoding.EncodeToString(pub),
	)
	keys, err := parseJWKS([]byte(document))
	require.NoError(t, err)
	require.Len(t, keys, 1)
	require.Contains(t, keys, "ed-1")
}

func TestGateway_InvalidWorkContextReturns401(t *testing.T) {
	pub, wcPriv := mustEd25519(t)
	_, attacker := mustEd25519(t)
	past := func() time.Time { return time.Now().Add(-time.Hour) }
	for _, test := range []struct {
		name        string
		token       string
		unreachable bool
	}{
		{name: "malformed", token: "not-a-valid-work-context"},
		{name: "foreign encoding", token: "e30.c2ln"},
		{name: "forged signature", token: mintWorkContext(t, "key-1", attacker, nil)},
		{name: "expired", token: mintWorkContext(t, "key-1", wcPriv, past)},
		{name: "unknown key", token: mintWorkContext(t, "unknown", wcPriv, nil)},
		{name: "JWKS unavailable", token: mintWorkContext(t, "key-1", wcPriv, nil), unreachable: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			gw, apiFake, _, accessPriv := newGatewayHarness(t)
			server := jwksServer(t, jwksDocument(map[string]ed25519.PublicKey{"key-1": pub}), nil)
			gw.workContext = newWorkContextVerifier(server.URL)
			if test.unreachable {
				server.Close()
			}
			req := httptest.NewRequest(http.MethodGet, "/v1/users", nil)
			req.Header.Set("Authorization", "Bearer "+signValidToken(t, accessPriv))
			req.Header.Set(carrier.HeaderName, test.token)
			w := httptest.NewRecorder()
			gw.ServeHTTP(w, req)

			require.Equal(t, http.StatusUnauthorized, w.Code)
			require.Equal(t, "invalid work context", w.Body.String())
			require.Nil(t, apiFake.lastHeaders, "invalid Work Context must not reach the upstream")
		})
	}
}

func TestGateway_ValidWorkContextForwards(t *testing.T) {
	gw, apiFake, _, priv := newGatewayHarness(t)
	pub, wcPriv := mustEd25519(t)
	const kid = "key-1"
	server := jwksServer(t, jwksDocument(map[string]ed25519.PublicKey{kid: pub}), nil)
	gw.workContext = newWorkContextVerifier(server.URL)

	token := mintWorkContext(t, kid, wcPriv, nil)
	req := httptest.NewRequest(http.MethodGet, "/v1/users", nil)
	req.Header.Set("Authorization", "Bearer "+signValidToken(t, priv))
	req.Header.Set(carrier.HeaderName, token)
	w := httptest.NewRecorder()
	gw.ServeHTTP(w, req)

	require.Equal(t, http.StatusOK, w.Code)
	require.NotNil(t, apiFake.lastHeaders)
	require.Equal(t, token, apiFake.lastHeaders.Get(carrier.HeaderName),
		"a verified Work Context is forwarded unchanged to the callee")
}

func TestGateway_NoWorkContextHeaderUnaffected(t *testing.T) {
	gw, apiFake, _, priv := newGatewayHarness(t)
	// Configured verifier, but no header presented: request must route normally.
	gw.workContext = newWorkContextVerifier("http://127.0.0.1:0")

	req := httptest.NewRequest(http.MethodGet, "/v1/users", nil)
	req.Header.Set("Authorization", "Bearer "+signValidToken(t, priv))
	w := httptest.NewRecorder()
	gw.ServeHTTP(w, req)

	require.Equal(t, http.StatusOK, w.Code)
	require.NotNil(t, apiFake.lastHeaders)
}

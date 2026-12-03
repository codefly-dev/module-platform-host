package main

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	authorityv1 "github.com/codefly-dev/authority/libraries/authority-client/go/gen/host/authority/v1"
	"github.com/codefly-dev/authority/libraries/authority-client/go/keyset"
	clientwork "github.com/codefly-dev/authority/libraries/authority-client/go/workcontext"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
	"github.com/codefly-dev/core/workcontext"
	carrier "github.com/codefly-dev/sdk-go/workcontext"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/encoding/protojson"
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

const workContextIssuer = legacyTokenIssuer

// edgeKeysClient uses the public Keys RPC, with JSON over HTTP so the fixtures
// can serve, rotate and corrupt an actual response deterministically.
type edgeKeysClient struct{ url string }

func (c edgeKeysClient) Keys(ctx context.Context, req *authorityv1.KeysRequest, _ ...grpc.CallOption) (*authorityv1.KeysResponse, error) {
	client := connect.NewClient[authorityv1.KeysRequest, authorityv1.KeysResponse](http.DefaultClient, c.url+authorityv1.AuthorityService_Keys_FullMethodName, connect.WithProtoJSON())
	reply, err := client.CallUnary(ctx, connect.NewRequest(req))
	if err != nil {
		return nil, err
	}
	return reply.Msg, nil
}

func workContextKeysDocument(keys map[string]ed25519.PublicKey) string {
	reply := &authorityv1.KeysResponse{Issuer: workContextIssuer}
	for id, key := range keys {
		reply.Keys = append(reply.Keys, &authorityv1.PublicKey{KeyId: id, PublicKey: key, Algorithm: workcontext.Algorithm, Purpose: "work-context"})
	}
	return protojson.Format(reply)
}

// publishedKeysServer serves the authority Keys response and counts how many times it was
// fetched, so tests can assert that unknown key ids do not stampede refetches.
func publishedKeysServer(t *testing.T, document string, hits *int64) *httptest.Server {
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
	Agent    string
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
func mintCapability(t *testing.T, kid string, priv crypto.Signer, c edgeCapability) string {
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
		Issuer: c.Issuer, KeyID: kid, Signer: priv,
		Revisions: workcontext.FixedRevision(1), Seals: seals, Now: c.Now,
	}
	kind := "human"
	if c.Agent != "" {
		kind = "agent"
	}
	token, _, err := authority.Start(context.Background(), workcontext.StartInput{
		TenantID:           c.Tenant,
		OwnerPrincipalID:   c.Owner,
		OwnerPrincipalKind: kind, OwnerAgentID: c.Agent,
		OrganizationID:  c.Tenant,
		TaskID:          "task-1",
		Audience:        c.Audience,
		AuthorityScopes: []*basev1.WorkScopeV1{{ResourceKind: "audit", Actions: []string{"read"}}},
		InstallationID:  c.Installation,
		SessionID:       c.Session,
		TTL:             5 * time.Minute,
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
	server := publishedKeysServer(t, workContextKeysDocument(map[string]ed25519.PublicKey{kid: pub}), nil)

	verifier := newWorkContextVerifier(edgeKeysClient{server.URL})
	err := inspect(verifier, context.Background(), mintWorkContext(t, kid, priv, nil), "solution:demo")
	require.NoError(t, err)
}

func TestWorkContextVerifier_ForgedSignatureFailsClosed(t *testing.T) {
	pub, _ := mustEd25519(t)
	_, attacker := mustEd25519(t)
	const kid = "key-1"
	server := publishedKeysServer(t, workContextKeysDocument(map[string]ed25519.PublicKey{kid: pub}), nil)

	verifier := newWorkContextVerifier(edgeKeysClient{server.URL})
	// Claims the published key id but is signed by a key the JWKS never lists.
	err := inspect(verifier, context.Background(), mintWorkContext(t, kid, attacker, nil), "solution:demo")
	require.ErrorIs(t, err, errInvalidWorkContext)
}

func TestWorkContextVerifier_ExpiredTokenFailsClosed(t *testing.T) {
	pub, priv := mustEd25519(t)
	const kid = "key-1"
	server := publishedKeysServer(t, workContextKeysDocument(map[string]ed25519.PublicKey{kid: pub}), nil)

	past := func() time.Time { return time.Now().Add(-time.Hour) }
	verifier := newWorkContextVerifier(edgeKeysClient{server.URL})
	err := inspect(verifier, context.Background(), mintWorkContext(t, kid, priv, past), "solution:demo")
	require.ErrorIs(t, err, errInvalidWorkContext)
}

func TestWorkContextVerifier_KeyDiscoveryUnreachableFailsClosed(t *testing.T) {
	_, priv := mustEd25519(t)
	server := publishedKeysServer(t, workContextKeysDocument(map[string]ed25519.PublicKey{"key-1": priv.Public().(ed25519.PublicKey)}), nil)
	url := server.URL
	server.Close()

	verifier := newWorkContextVerifier(edgeKeysClient{url})
	err := inspect(verifier, context.Background(), mintWorkContext(t, "key-1", priv, nil), "solution:demo")
	// An upstream outage must read as the same invalid sentinel, not a distinct
	// transport error class that would leak the dependency being down.
	require.ErrorIs(t, err, errInvalidWorkContext)
}

func TestWorkContextVerifier_UnknownKeyIDDoesNotStampede(t *testing.T) {
	pub, _ := mustEd25519(t)
	_, other := mustEd25519(t)
	var hits int64
	server := publishedKeysServer(t, workContextKeysDocument(map[string]ed25519.PublicKey{"key-1": pub}), &hits)

	verifier := newWorkContextVerifier(edgeKeysClient{server.URL})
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
	only := workContextKeysDocument(map[string]ed25519.PublicKey{"key-1": current})
	document.Store(&only)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(*document.Load()))
	}))
	t.Cleanup(server.Close)

	verifier := newWorkContextVerifier(edgeKeysClient{server.URL})
	ctx := context.Background()
	require.NoError(t, inspect(verifier, ctx, mintWorkContext(t, "key-1", currentPriv, nil), "solution:demo"))

	// Rotate: publish key-2 alongside key-1. The cache is still fresh, so the
	// unknown-key probe — not a TTL refresh — must discover the new key.
	rotated := workContextKeysDocument(map[string]ed25519.PublicKey{"key-1": current, "key-2": next})
	document.Store(&rotated)
	require.NoError(t, inspect(verifier, ctx, mintWorkContext(t, "key-2", nextPriv, nil), "solution:demo"))
}

func TestWorkContextVerifier_ConcurrentColdRequestsShareOneFetch(t *testing.T) {
	pub, priv := mustEd25519(t)
	const kid = "key-1"
	document := workContextKeysDocument(map[string]ed25519.PublicKey{kid: pub})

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

	verifier := newWorkContextVerifier(edgeKeysClient{server.URL})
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
	server := publishedKeysServer(t, workContextKeysDocument(map[string]ed25519.PublicKey{kid: pub}), nil)
	url := server.URL

	verifier := newWorkContextVerifier(edgeKeysClient{url})
	require.NoError(t, verifier.Refresh(context.Background()))

	// Keys are warm, so a valid token verifies from cache even once the
	// publisher is unreachable.
	server.Close()
	err := inspect(verifier, context.Background(), mintWorkContext(t, kid, priv, nil), "solution:demo")
	require.NoError(t, err)
}

func TestWorkContextVerifier_RefreshFailsClosedWhenUnreachable(t *testing.T) {
	server := publishedKeysServer(t, `{"keys":[]}`, nil)
	url := server.URL
	server.Close()

	verifier := newWorkContextVerifier(edgeKeysClient{url})
	require.ErrorIs(t, verifier.Refresh(context.Background()), errInvalidWorkContext)
}

func TestParseJWKS_RejectsEmptyKeySet(t *testing.T) {
	_, err := parseJWKS([]byte(`{"keys":[]}`))
	require.Error(t, err)
}

// The edge answers one error class for every unusable discovery response.
func TestWorkContextVerifier_MalformedKeysFailClosedAsInvalid(t *testing.T) {
	_, priv := mustEd25519(t)
	for name, document := range map[string]string{
		"empty key set":  `{"keys":[]}`,
		"not json":       `{"keys":`,
		"missing key id": `{"issuer":"test","keys":[{"algorithm":"Ed25519","publicKey":"AAAA"}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			server := publishedKeysServer(t, document, nil)
			verifier := newWorkContextVerifier(edgeKeysClient{server.URL})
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
	only := workContextKeysDocument(map[string]ed25519.PublicKey{"key-1": current})
	document.Store(&only)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(*document.Load()))
	}))
	t.Cleanup(server.Close)

	verifier := newWorkContextVerifier(edgeKeysClient{server.URL})
	advance := freezeClock(verifier.cache)
	ctx := context.Background()
	require.NoError(t, inspect(verifier, ctx, mintWorkContext(t, "key-1", currentPriv, nil), "solution:demo"))

	// One presented capability names a key id nobody publishes.
	_, attacker := mustEd25519(t)
	require.ErrorIs(t, inspect(verifier, ctx, mintWorkContext(t, "rotated-away", attacker, nil), "solution:demo"),
		errInvalidWorkContext)

	// The rotation lands while the cache is still fresh.
	rotated := workContextKeysDocument(map[string]ed25519.PublicKey{"key-1": current, "key-2": next})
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
	gw, apiFake, _, priv := newGatewayHarness(t)
	pub, _ := mustEd25519(t)
	server := publishedKeysServer(t, workContextKeysDocument(map[string]ed25519.PublicKey{"key-1": pub}), nil)
	gw.workContext = newWorkContextVerifier(edgeKeysClient{server.URL})

	req := httptest.NewRequest(http.MethodGet, "/v1/users", nil)
	req.Header.Set("Authorization", "Bearer "+signValidToken(t, priv))
	req.Header.Set(carrier.HeaderName, "not-a-valid-work-context")
	w := httptest.NewRecorder()
	gw.ServeHTTP(w, req)

	require.Equal(t, http.StatusUnauthorized, w.Code)
	require.Nil(t, apiFake.lastHeaders, "invalid Work Context must not reach the upstream")
}

func TestGateway_ValidWorkContextForwards(t *testing.T) {
	gw, apiFake, _, priv := newGatewayHarness(t)
	pub, wcPriv := mustEd25519(t)
	const kid = "key-1"
	server := publishedKeysServer(t, workContextKeysDocument(map[string]ed25519.PublicKey{kid: pub}), nil)
	gw.workContext = newWorkContextVerifier(edgeKeysClient{server.URL})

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
	gw.workContext = newWorkContextVerifier(edgeKeysClient{"http://127.0.0.1:0"})

	req := httptest.NewRequest(http.MethodGet, "/v1/users", nil)
	req.Header.Set("Authorization", "Bearer "+signValidToken(t, priv))
	w := httptest.NewRecorder()
	gw.ServeHTTP(w, req)

	require.Equal(t, http.StatusOK, w.Code)
	require.NotNil(t, apiFake.lastHeaders)
}

// Exercise actual HTTP transport through the Platform Host gateway and its upstream.
// Both triggers use the same signing key and independently authenticated session.
func TestGatewayForwardsMLDSAWorkContexts(t *testing.T) {
	gw, _, _, sessionKey := newGatewayHarness(t)
	signer, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)
	algorithm, public, err := workcontext.MarshalVerificationKey(signer.Public())
	require.NoError(t, err)
	const kid = "pq-signing-key"
	issuer := "local-authority"
	document := protojson.Format(&authorityv1.KeysResponse{Issuer: issuer, Keys: []*authorityv1.PublicKey{{KeyId: kid, Algorithm: algorithm, PublicKey: public, Purpose: "work-context"}}})
	keyServer := publishedKeysServer(t, document, nil)
	keys := edgeKeysClient{keyServer.URL}
	gw.workContext = newWorkContextVerifier(keys)
	published, err := keys.Keys(t.Context(), &authorityv1.KeysRequest{})
	require.NoError(t, err)
	trust, err := keyset.TrustFromKeys(published)
	require.NoError(t, err)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		signed, err := clientwork.AuthenticateToken(r.Header.Get(carrier.HeaderName), "solution:demo", trust)
		if err != nil {
			http.Error(w, "invalid work context", http.StatusUnauthorized)
			return
		}
		_, _ = fmt.Fprintf(w, "%s/%s", signed.Context().GetOwnerPrincipalKind(), signed.Context().GetOwnerPrincipalId())
	}))
	t.Cleanup(backend.Close)
	gw.upstreams["accounts"], err = url.Parse(backend.URL)
	require.NoError(t, err)
	server := httptest.NewServer(gw)
	t.Cleanup(server.Close)
	for _, tc := range []struct{ owner, kind, agent string }{{"person-a", "human", ""}, {"installation-a", "agent", "solution"}} {
		t.Run(tc.owner, func(t *testing.T) {
			token := mintCapability(t, kid, signer, edgeCapability{Issuer: issuer, Owner: tc.owner, Agent: tc.agent, Audience: "solution:demo"})
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL+"/v1/users", nil)
			require.NoError(t, err)
			req.Header.Set("Authorization", "Bearer "+signValidToken(t, sessionKey))
			req.Header.Set(carrier.HeaderName, token)
			resp, err := server.Client().Do(req)
			require.NoError(t, err)
			defer func() { require.NoError(t, resp.Body.Close()) }()
			require.Equal(t, http.StatusOK, resp.StatusCode)
			body, err := io.ReadAll(resp.Body)
			require.NoError(t, err)
			require.Equal(t, tc.kind+"/"+tc.owner, string(body))
			t.Logf("forwarded %d-byte Work Context header value", len(token))
		})
	}
}

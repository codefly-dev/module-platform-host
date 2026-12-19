package business_test

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"accounts/pkg/business"
	"accounts/pkg/datasource/apisource"
	"accounts/pkg/datasource/connector/connectortest"
	"accounts/pkg/datasource/operations"
	gen "accounts/pkg/gen/saas/accounts/v1"

	"github.com/codefly-dev/sdk-go/receipts"
	"github.com/stretchr/testify/require"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type operationStore struct {
	*datasourceFakeStore
	declarations []operations.Declaration
	attempts     map[string]business.SourceOperationAttempt
	allowed      bool
	denyRead     bool
	beforeLock   func()
}

func (s *operationStore) LockDatasourceSourceCredentialRef(ctx context.Context, org, source string) (string, error) {
	if s.beforeLock != nil {
		s.beforeLock()
	}
	return s.datasourceFakeStore.LockDatasourceSourceCredentialRef(ctx, org, source)
}

func (s *operationStore) GetOrgMembership(context.Context, string, string) (*gen.OrgMembership, error) {
	return &gen.OrgMembership{Role: gen.OrgRole_ORG_ROLE_ADMIN}, nil
}
func (s *operationStore) CanReadScopeNode(_ context.Context, _, _ string, _ gen.SubjectKind, _ string, action, _ string) (bool, error) {
	return s.allowed && !(s.denyRead && action == "read"), nil
}
func (s *operationStore) ListSourceOperations(context.Context, string, string) ([]operations.Declaration, error) {
	return s.declarations, nil
}
func (s *operationStore) ReplaceSourceOperations(_ context.Context, _, _ string, d []operations.Declaration) error {
	s.declarations = d
	return nil
}
func (s *operationStore) GetSourceOperationAttempt(_ context.Context, _, id string) (*business.SourceOperationAttempt, error) {
	a, ok := s.attempts[id]
	if !ok {
		return nil, nil
	}
	return &a, nil
}
func (s *operationStore) CreateSourceOperationAttempt(_ context.Context, a business.SourceOperationAttempt) (bool, error) {
	if _, ok := s.attempts[a.EffectID]; ok {
		return false, nil
	}
	s.attempts[a.EffectID] = a
	return true, nil
}
func (s *operationStore) DeleteSourceOperationAttempt(_ context.Context, _, id string) error {
	delete(s.attempts, id)
	return nil
}

type operationFixture struct {
	service        *business.Service
	store          *operationStore
	secret         string
	calls          int
	responseStatus int
	responseBody   string
	loseReply      bool
	provider       *httptest.Server
}

func newOperationFixture(t *testing.T) *operationFixture {
	t.Helper()
	seed := make([]byte, 48)
	_, err := rand.Read(seed)
	require.NoError(t, err)
	f := &operationFixture{secret: base64.RawURLEncoding.EncodeToString(seed), responseStatus: 200, responseBody: `{}`}
	f.provider = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		f.calls++
		if r.Header.Get("Authorization") != "Bearer "+f.secret {
			t.Error("provider did not receive source credential")
		}
		if f.loseReply {
			conn, _, err := w.(http.Hijacker).Hijack()
			require.NoError(t, err)
			_ = conn.Close()
			return
		}
		w.WriteHeader(f.responseStatus)
		_, _ = w.Write([]byte(f.responseBody))
	}))
	t.Cleanup(f.provider.Close)
	f.store = &operationStore{datasourceFakeStore: newDatasourceFakeStore(), attempts: map[string]business.SourceOperationAttempt{}, allowed: true}
	cipher := purposeCipher{}
	ref, err := cipher.EncryptSecret(t.Context(), business.DatasourceConnectorSecretPurpose("source"), f.secret)
	require.NoError(t, err)
	f.store.sources["source"] = &business.DatasourceSource{ID: "source", OrgID: "org", Provider: business.DatasourceProviderAPI, BoundaryNodeID: "boundary", CredentialSecretRef: ref, API: &business.APIDatasourceConfig{BaseURL: f.provider.URL, CredentialKind: business.APICredentialKindBearer}}
	f.service, err = business.NewService(f.store)
	require.NoError(t, err)
	f.service.SetDatasourceConnector(cipher, nil, "")
	// Only the provider transport is substituted; apisource's HTTP and resolved-IP
	// guard have their own transport suite. Business still owns every declaration,
	// authority, cipher, scheduler, durable-attempt and output decision here.
	f.service.SetSourceOperationClientForTest(func(cfg apisource.Config, credential string) business.APIOperationClient {
		return operationHTTPClient{credential: credential}
	})
	return f
}

type operationHTTPClient struct{ credential string }

func (c operationHTTPClient) Do(ctx context.Context, method, target string, body []byte) (*apisource.Result, error) {
	req, err := http.NewRequestWithContext(ctx, method, target, strings.NewReader(string(body)))
	if err != nil {
		return nil, &apisource.Failure{Reason: "transport failed"}
	}
	req.Header.Set("Authorization", "Bearer "+c.credential)
	// Match the production single-exchange transport. A shared default
	// transport can transparently resend a GET after a lost reused connection.
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 30 * time.Second}
	res, err := client.Do(req)
	if err != nil {
		return nil, &apisource.Failure{Reason: "transport failed"}
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return nil, &apisource.Failure{Reason: "provider refused", ProviderStatus: res.StatusCode, RetryAfter: time.Minute}
	}
	data, err := io.ReadAll(res.Body)
	if err != nil {
		return nil, &apisource.Failure{Reason: "reply lost"}
	}
	return &apisource.Result{Body: data, StatusCode: res.StatusCode}, nil
}
func (f *operationFixture) Declare(t *testing.T, declarations []operations.Declaration) {
	t.Helper()
	f.store.declarations = nil
	for _, d := range declarations {
		admitted, err := operations.Admit(d)
		require.NoError(t, err)
		f.store.declarations = append(f.store.declarations, admitted)
	}
}
func (f *operationFixture) Invoke(ctx context.Context, name, effect string, input json.RawMessage) error {
	return f.invokeExpected(ctx, name, effect, input, "")
}
func (f *operationFixture) invokeExpected(ctx context.Context, name, effect string, input json.RawMessage, expected string) error {
	digest := sha256.Sum256(append([]byte(name+expected), input...))
	ctx = receipts.WithEffect(ctx, receipts.Effect{ID: effect, Tenant: "org", Method: "/saas.accounts.v1.DatasourceService/InvokeSourceOperation", RequestDigest: digest[:]})
	_, err := f.service.InvokeSourceOperation(ctx, business.SourceHolderFor("actor", ""), "actor", "org", "source", name, expected, input, func(context.Context, *business.SourceOperationResult) error { return nil })
	return err
}
func (f *operationFixture) ProviderReply(code int, body string, lose bool) {
	f.responseStatus = code
	f.responseBody = body
	f.loseReply = lose
}
func (f *operationFixture) ProviderCalls() int { return f.calls }
func (f *operationFixture) Credential() string { return f.secret }

func TestAPIOperationsConformance(t *testing.T) {
	connectortest.RunOperations(t, func(t *testing.T) connectortest.OperationsFixture { return newOperationFixture(t) })
}

func TestSourceOperationReplacedBeforeFirstInvocation(t *testing.T) {
	f := newOperationFixture(t)
	d := connectortest.OperationDeclaration()
	f.Declare(t, []operations.Declaration{d})
	admitted := f.store.declarations[0].Digest
	d.Effect = operations.Mutation
	f.Declare(t, []operations.Declaration{d})
	require.NotEqual(t, admitted, f.store.declarations[0].Digest)
	err := f.invokeExpected(t.Context(), d.Name, "first-call", json.RawMessage(`{"id":"a"}`), admitted)
	require.Equal(t, codes.FailedPrecondition, status.Code(err), "a caller that admitted the old read must not execute the replacement")
	require.Zero(t, f.calls)
	require.Empty(t, f.store.attempts)
}

func TestSourceOperationExpectedDeclarationAtDispatch(t *testing.T) {
	for _, change := range []string{"unchanged", "effect", "route", "schema", "under lock"} {
		t.Run(change, func(t *testing.T) {
			f := newOperationFixture(t)
			d := connectortest.OperationDeclaration()
			f.Declare(t, []operations.Declaration{d})
			expected := f.store.declarations[0].Digest
			switch change {
			case "effect", "under lock":
				d.Effect = operations.Mutation
			case "route":
				d.Path = "/replacement/{id}"
			case "schema":
				d.OutputSchema = json.RawMessage(`{"type":"object","properties":{"value":{"type":"string"}},"additionalProperties":false}`)
			}
			if change == "under lock" {
				f.store.beforeLock = func() { f.Declare(t, []operations.Declaration{d}) }
			} else {
				f.Declare(t, []operations.Declaration{d})
			}
			err := f.invokeExpected(t.Context(), d.Name, "first-call", json.RawMessage(`{"id":"a"}`), expected)
			if change == "unchanged" {
				require.NoError(t, err)
				require.Equal(t, 1, f.calls)
				return
			}
			require.Equal(t, codes.FailedPrecondition, status.Code(err))
			require.Zero(t, f.calls)
			require.Empty(t, f.store.attempts)
		})
	}
}

func TestSourceOperationCurrentAuthorityAndDeclaration(t *testing.T) {
	f := newOperationFixture(t)
	f.Declare(t, []operations.Declaration{connectortest.OperationDeclaration()})
	effect := "11111111-1111-4111-8111-111111111111"
	require.NoError(t, f.Invoke(t.Context(), "read_item", effect, json.RawMessage(`{"id":"a"}`)))
	f.store.allowed = false
	require.Equal(t, codes.PermissionDenied, status.Code(f.Invoke(t.Context(), "read_item", effect, json.RawMessage(`{"id":"a"}`))))
	f.store.allowed = true
	f.store.sources["source"].PersonalOwnerUserID = "other"
	require.Equal(t, codes.PermissionDenied, status.Code(f.Invoke(t.Context(), "read_item", effect, json.RawMessage(`{"id":"a"}`))))
	f.store.sources["source"].PersonalOwnerUserID = ""
	d := connectortest.OperationDeclaration()
	d.Path = "/changed/{id}"
	f.Declare(t, []operations.Declaration{d})
	require.Equal(t, codes.FailedPrecondition, status.Code(f.Invoke(t.Context(), "read_item", effect, json.RawMessage(`{"id":"a"}`))))
	require.Equal(t, 1, f.calls)
}

func TestSourceOperationTransportOutputRefusal(t *testing.T) {
	for _, effect := range []string{operations.ReadOnly, operations.Mutation} {
		t.Run(effect, func(t *testing.T) {
			f := newOperationFixture(t)
			d := connectortest.OperationDeclaration()
			d.Effect = effect
			f.Declare(t, []operations.Declaration{d})
			f.service.SetSourceOperationClientForTest(func(apisource.Config, string) business.APIOperationClient {
				return operationFailureClient{&apisource.Failure{Reason: "response exceeds declared bound", ProviderStatus: 200, OutputRefused: true}}
			})
			err := f.Invoke(t.Context(), d.Name, "11111111-1111-4111-8111-111111111111", json.RawMessage(`{"id":"a"}`))
			require.Equal(t, codes.FailedPrecondition, status.Code(err))
			if effect == operations.Mutation {
				require.Contains(t, err.Error(), "outcome is unknown")
			}
		})
	}
}

type operationFailureClient struct{ err error }

func (c operationFailureClient) Do(context.Context, string, string, []byte) (*apisource.Result, error) {
	return nil, c.err
}

func TestSourceOperationAuditContainsOnlyOutcomeMetadata(t *testing.T) {
	f := newOperationFixture(t)
	f.Declare(t, []operations.Declaration{connectortest.OperationDeclaration()})
	audit := &recordingAudit{}
	f.service.SetAuditEmitter(audit)
	require.NoError(t, f.Invoke(t.Context(), "read_item", "11111111-1111-4111-8111-111111111111", json.RawMessage(`{"id":"private-input-value"}`)))
	rows := audit.entriesOf(business.EventDatasourceOperationInvoked)
	require.Len(t, rows, 1)
	require.Equal(t, "committed", rows[0].Payload["outcome"])
	encoded, err := json.Marshal(rows)
	require.NoError(t, err)
	require.NotContains(t, string(encoded), "private-input-value")
	connectortest.AssertNoCredentialSegments(t, []string{f.secret}, string(encoded))
}

func TestReadOnlyCommitFailureCanRetrySameEffect(t *testing.T) {
	for _, effect := range []string{operations.ReadOnly, operations.Mutation} {
		t.Run(effect, func(t *testing.T) {
			f := newOperationFixture(t)
			d := connectortest.OperationDeclaration()
			d.Effect = effect
			f.Declare(t, []operations.Declaration{d})
			digest := sha256.Sum256([]byte("request"))
			ctx := receipts.WithEffect(t.Context(), receipts.Effect{ID: "commit-failed", Tenant: "org", Method: business.SourceOperationMethod, RequestDigest: digest[:]})
			_, err := f.service.InvokeSourceOperation(ctx, business.SourceHolderFor("actor", ""), "actor", "org", "source", d.Name, "", []byte(`{"id":"a"}`), func(context.Context, *business.SourceOperationResult) error { return errors.New("commit unavailable") })
			if effect == operations.ReadOnly {
				require.Equal(t, codes.Unavailable, status.Code(err))
			} else {
				require.Equal(t, codes.FailedPrecondition, status.Code(err))
			}
			_, err = f.service.InvokeSourceOperation(ctx, business.SourceHolderFor("actor", ""), "actor", "org", "source", d.Name, "", []byte(`{"id":"a"}`), func(context.Context, *business.SourceOperationResult) error { return nil })
			if effect == operations.ReadOnly {
				require.NoError(t, err)
				require.Equal(t, 2, f.calls)
			} else {
				require.Equal(t, codes.FailedPrecondition, status.Code(err))
				require.Equal(t, 1, f.calls)
			}
		})
	}
}

func TestSourceOperationSDKErrorDetails(t *testing.T) {
	f := newOperationFixture(t)
	f.Declare(t, []operations.Declaration{connectortest.OperationDeclaration()})
	err := f.Invoke(t.Context(), "read_item", "schema", json.RawMessage(`{"id":false}`))
	require.Equal(t, codes.InvalidArgument, status.Code(err))
	var violation *errdetails.BadRequest
	for _, detail := range status.Convert(err).Details() {
		if value, ok := detail.(*errdetails.BadRequest); ok {
			violation = value
		}
	}
	require.NotNil(t, violation)
	require.Equal(t, "/id", violation.FieldViolations[0].Field)
	f.ProviderReply(403, "private provider body", false)
	err = f.Invoke(t.Context(), "read_item", "refusal", json.RawMessage(`{"id":"a"}`))
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
	var info *errdetails.ErrorInfo
	for _, detail := range status.Convert(err).Details() {
		if value, ok := detail.(*errdetails.ErrorInfo); ok {
			info = value
		}
	}
	require.NotNil(t, info)
	require.Equal(t, "SOURCE_PROVIDER_REFUSED", info.Reason)
	require.Equal(t, "403", info.Metadata["provider_status"])
	require.NotContains(t, err.Error(), "private provider body")
}

func TestSourceReadProtectionFollowsEffect(t *testing.T) {
	for _, method := range []string{"GET", "POST"} {
		t.Run(method, func(t *testing.T) {
			f := newOperationFixture(t)
			d := connectortest.OperationDeclaration()
			d.Method = method
			f.Declare(t, []operations.Declaration{d})
			f.store.denyRead = true
			call := func() error {
				return f.invokeExpected(t.Context(), d.Name, "read-effect", json.RawMessage(`{"id":"a"}`), f.store.declarations[0].Digest)
			}
			require.Equal(t, codes.PermissionDenied, status.Code(call()))
			require.Zero(t, f.calls)
			f.store.denyRead = false
			f.store.beforeLock = func() { f.store.denyRead = true }
			require.Equal(t, codes.PermissionDenied, status.Code(call()))
			require.Zero(t, f.calls)
			f.store.beforeLock = nil
			f.store.denyRead = false
			checks := 0
			ctx := business.WithSourceOperationRecheck(t.Context(), func(context.Context) error {
				checks++
				if checks == 2 {
					return status.Error(codes.PermissionDenied, "read revoked")
				}
				return nil
			})
			require.Equal(t, codes.PermissionDenied, status.Code(f.invokeExpected(ctx, d.Name, "read-effect", json.RawMessage(`{"id":"a"}`), f.store.declarations[0].Digest)))
			require.Equal(t, 1, f.calls)
			legacy := f.store.attempts["read-effect"]
			legacy.ProtectOutput = false
			f.store.attempts["read-effect"] = legacy
			require.NoError(t, call())
			require.True(t, f.store.attempts["read-effect"].ProtectOutput)
		})
	}
}

//go:build hostedapps

package adapters

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	"github.com/stretchr/testify/require"
)

func TestSolutionAppRejectsAmbiguousRequests(t *testing.T) {
	for _, raw := range []string{
		`{"kind":"inspect","installationId":"a","installationId":"b"}`,
		`{"kind":"inspect","installationId":"a","\u006bind":"inspect"}`,
		`{"Kind":"inspect","installationId":"a"}`,
		`{"kind":"inspect","installationId":"a","organization":"other"}`,
		`{"kind":"inspect","installationId":"a"}{}`,
		`{"kind":"activate","installationId":"a","digest":"b","revision":null}`,
		`{"kind":"activate","installationId":"a","digest":"b","revision":9007199254740992}`,
		`{"kind":"grant","installationId":"a","digest":"b","revision":1,"app":"x","role":"solution","team":"c"}`,
		`{"kind":"run","installationId":"a","app":"x","operation":"a.b","ticket":"c","digest":"d","revision":1,"call":{}}`,
	} {
		_, err := readAppCommand(strings.NewReader(raw))
		require.Error(t, err, raw)
	}
	for _, bad := range []string{`{"kind":"activate","installationId":"a","digest":"b","revision":0}`, `{"kind":"activate","installationId":"a","digest":"b","revision":0,"installationRevision":0}`} {
		if _, err := readAppCommand(strings.NewReader(bad)); err == nil {
			t.Fatal("accepted activation without installation revision")
		}
	}
	q, err := readAppCommand(strings.NewReader(`{"kind":"activate","installationId":"a","digest":"b","revision":0,"installationRevision":3}`))
	require.NoError(t, err)
	require.Equal(t, "a", q.InstallationID)
}

func TestSolutionAppRequiresOneTrustedEdge(t *testing.T) {
	h := &appHandler{edge: func(context.Context, string) error { return errors.New("untrusted") }}
	for _, values := range [][]string{nil, {"fake"}, {"one", "two"}} {
		r := httptest.NewRequest(http.MethodPost, solutionAppsPath, strings.NewReader(`{"kind":"check-legacy","target":"x"}`))
		r.Header.Set("Content-Type", "application/json")
		for _, v := range values {
			r.Header.Add("X-Codefly-App-Actor", v)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		require.Equal(t, 403, w.Code)
	}
}

func TestSolutionAppIgnoresForwardedIdentity(t *testing.T) {
	checked := false
	h := appHandler{
		edge:   func(context.Context, string) error { return nil },
		issuer: func() (appAuthority, error) { return staticAppAccess{}, nil },
		person: func(r *http.Request) (context.Context, authority.Person, error) {
			checked = true
			require.Empty(t, r.Header.Values("X-Act"))
			require.Empty(t, r.Header.Values("X-User-Id"))
			require.Empty(t, r.Header.Values("X-Org-Id"))
			require.Equal(t, "Bearer viewer", r.Header.Get("Authorization"))
			return r.Context(), authority.Person{}, domain.Refuse("no verified session")
		},
	}
	r := httptest.NewRequest(http.MethodPost, solutionAppsPath, strings.NewReader(`{"kind":"inspect","installationId":"i"}`))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Codefly-App-Actor", "gateway")
	r.Header.Set("Authorization", "Bearer viewer")
	r.Header.Set("X-Act", "asserted")
	r.Header.Set("X-User-Id", "manager")
	r.Header.Set("X-Org-Id", "other")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	require.True(t, checked)
	require.Equal(t, http.StatusForbidden, w.Code)
}

func TestSolutionAppTicketBindsSessionAndOperationOnce(t *testing.T) {
	h := &appHandler{}
	who := authority.Person{ID: "p", SessionID: "s", Organization: "org"}
	a := authority.AppRequest{Organization: "org", InstallationID: "i", App: "view", Operation: "thing.read", Revision: 4, Digest: "release"}
	issue := func() appCommand {
		token, err := h.tickets.give(who, a)
		require.NoError(t, err)
		return appCommand{AppRequest: a, Ticket: token, Kind: "run"}
	}
	for _, edit := range []func(*authority.Person, *appCommand){
		func(p *authority.Person, _ *appCommand) { p.SessionID = "next" },
		func(_ *authority.Person, q *appCommand) { q.Organization = "other" },
		func(_ *authority.Person, q *appCommand) { q.Operation = "thing.list" },
		func(_ *authority.Person, q *appCommand) { q.Revision++ },
		func(_ *authority.Person, q *appCommand) { q.App = "edit" },
		func(_ *authority.Person, q *appCommand) { q.Digest = "new" },
	} {
		person, q := who, issue()
		original := q
		edit(&person, &q)
		require.False(t, h.tickets.take(person, q))
		require.False(t, h.tickets.take(who, original))
	}
	expired := issue()
	e := h.tickets.entries[expired.Ticket]
	e.expires = time.Now().Add(-time.Second)
	h.tickets.entries[expired.Ticket] = e
	require.False(t, h.tickets.take(who, expired))
	q := issue()
	var winners atomic.Int32
	var group sync.WaitGroup
	for range 8 {
		group.Go(func() {
			if h.tickets.take(who, q) {
				winners.Add(1)
			}
		})
	}
	group.Wait()
	require.Equal(t, int32(1), winners.Load())
}

type staticAppAccess struct {
	appAuthority
	result authority.AppAccess
}

func (s staticAppAccess) AppAccess(context.Context, authority.Person, authority.AppRequest) (authority.AppAccess, error) {
	return s.result, nil
}

func TestSolutionAppWithdrawalCannotRestoreLegacyAccess(t *testing.T) {
	h := appHandler{
		person: func(r *http.Request) (context.Context, authority.Person, error) {
			return r.Context(), authority.Person{ID: "p", SessionID: "s", Organization: "org"}, nil
		},
		edge: func(context.Context, string) error { return nil },
		issuer: func() (appAuthority, error) {
			return staticAppAccess{result: authority.AppAccess{Policy: domain.AppPolicy{Revision: 4, Target: "desk"}}}, nil
		},
		projection: func(context.Context, string) (domain.AppPolicy, error) {
			return domain.AppPolicy{}, domain.Missing("withdrawn")
		},
	}
	r := httptest.NewRequest("POST", solutionAppsPath, strings.NewReader(`{"kind":"inspect","installationId":"i"}`))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Codefly-App-Actor", "edge")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	require.Equal(t, 409, w.Code)
}

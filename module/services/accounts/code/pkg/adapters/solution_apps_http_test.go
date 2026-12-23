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
		return appCommand{AppRequest: a, Ticket: token[0], Kind: "run"}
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
		enabled: true,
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

func TestSolutionAppDisabledInspectsOnlyOrdinaryInstallations(t *testing.T) {
	h := appHandler{
		edge: func(context.Context, string) error { return nil },
		person: func(r *http.Request) (context.Context, authority.Person, error) {
			return r.Context(), authority.Person{ID: "person", SessionID: "session", Organization: "org"}, nil
		},
		issuer: func() (appAuthority, error) { return staticAppAccess{}, nil },
		ordinary: func(_ context.Context, org, id string) (bool, error) {
			require.Equal(t, "org", org)
			switch id {
			case "ordinary":
				return true, nil
			case "protected":
				return false, nil
			default:
				return false, errors.New("unavailable")
			}
		},
	}
	for _, tc := range []struct {
		body   string
		status int
		marker string
	}{
		{`{"kind":"inspect","installationId":"ordinary"}`, 404, "ordinary/v1"},
		{`{"kind":"inspect","installationId":"protected"}`, 403, ""},
		{`{"kind":"inspect","installationId":"missing"}`, 503, ""},
		{`{"kind":"activate","installationId":"ordinary","digest":"b","revision":0,"installationRevision":3}`, 403, ""},
	} {
		r := httptest.NewRequest(http.MethodPost, solutionAppsPath, strings.NewReader(tc.body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-Codefly-App-Actor", "gateway")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		require.Equal(t, tc.status, w.Code, tc.body)
		require.Equal(t, tc.marker, w.Header().Get("X-Codefly-App-Access"))
	}
}

func TestSolutionAppTicketCapacityIsSharedFairly(t *testing.T) {
	var tickets appTickets
	person := authority.Person{ID: "p", Organization: "org", SessionID: "session"}
	request := authority.AppRequest{Organization: "org", InstallationID: "i", App: "a", Operation: "items.read"}
	for range 511 {
		_, err := tickets.give(person, request)
		require.NoError(t, err)
	}
	_, err := tickets.give(person, request, request)
	require.Error(t, err)
	require.Len(t, tickets.entries, 511)
	_, err = tickets.give(person, request)
	require.NoError(t, err)
	_, err = tickets.give(person, request)
	require.Error(t, err)
	other := authority.Person{ID: "other", Organization: "org", SessionID: "other"}
	_, err = tickets.give(other, request)
	require.NoError(t, err)
	for key, entry := range tickets.entries {
		entry.expires = time.Now().Add(-time.Second)
		tickets.entries[key] = entry
	}
	_, err = tickets.give(person, request)
	require.NoError(t, err)
	require.Len(t, tickets.entries, 1)
}

func TestSolutionAppRecordsUnscopedSessionRefusal(t *testing.T) {
	recorded := 0
	h := appHandler{
		issuer: func() (appAuthority, error) { return staticAppAccess{}, nil },
		person: func(r *http.Request) (context.Context, authority.Person, error) {
			return r.Context(), authority.Person{ID: "verified"}, nil
		},
		refuse: func(_ context.Context, who authority.Person, q authority.AppRequest, kind string, err error) {
			recorded++
			require.Equal(t, "verified", who.ID)
			require.Empty(t, who.Organization)
			require.Empty(t, q.Organization)
			require.Equal(t, "inspect", kind)
			require.Error(t, err)
		},
	}
	_, err := h.execute(httptest.NewRequest(http.MethodPost, solutionAppsPath, nil), appCommand{Kind: "inspect"})
	require.Error(t, err)
	require.Equal(t, 1, recorded)
}

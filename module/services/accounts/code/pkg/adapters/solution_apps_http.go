package adapters

import (
	"context"
	"encoding/json"
	"errors"
	"mime"
	"net/http"
	"slices"

	"accounts/pkg/auth"
	"accounts/pkg/business"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	"github.com/codefly-dev/core/workcontext"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const solutionAppsPath = "/internal/solution-apps"

// Only this positive determination admits a legacy frontend. A failed
// lookup of the installation, caller or signed delivery must never do so.
var errOrdinaryPage = errors.New("ordinary installation")

type appAuthority interface {
	AppAccess(context.Context, authority.Person, authority.AppRequest) (authority.AppAccess, error)
	ChangeAppAccess(context.Context, authority.Person, authority.AppChange) (domain.AppPolicy, error)
	IssueForApp(context.Context, authority.Person, authority.AppRequest) (authority.Issued, error)
	AppTargetProtected(context.Context, string, string) (bool, error)
}

type appHandler struct {
	enabled    bool
	activate   func(context.Context, authority.Person, authority.AppChange) error
	edge       func(context.Context, string) error
	person     func(*http.Request) (context.Context, authority.Person, error)
	issuer     func() (appAuthority, error)
	projection func(context.Context, string) (domain.AppPolicy, error)
	ordinary   func(context.Context, string, string) (bool, error)
	refuse     func(context.Context, authority.Person, authority.AppRequest, string, error)
	tickets    appTickets
}

// RegisterSolutionApps installs a private, workload-authenticated route.
// The gateway alone consumes the run response. It contains a credential.
func RegisterSolutionApps(s *business.Service) {
	// codefly:gateway-route-exempt Private gateway-to-Accounts exchange returns a credential.
	RegisterHTTPRoute(solutionAppsPath, newAppHandler(s))
}

func newAppHandler(s *business.Service) *appHandler {
	h := &appHandler{
		enabled:    s.SolutionAppsEnabled(),
		activate:   s.ActivateAppTeams,
		edge:       s.RequireModuleEdge,
		issuer:     func() (appAuthority, error) { return s.AuthorityCore() },
		projection: s.SolutionAppProjection,
		ordinary:   s.OrdinarySolutionPage,
		refuse:     s.RecordAppRefusal,
		person: func(r *http.Request) (context.Context, authority.Person, error) {
			ctx, err := authenticateHTTPSession(s, r)
			if err != nil {
				if errors.Is(err, auth.ErrRevocationUnavailable) {
					return nil, authority.Person{}, status.Error(codes.Unavailable, "session verification unavailable")
				}
				return nil, authority.Person{}, status.Error(codes.Unauthenticated, "invalid session")
			}
			who, err := signedInPerson(ctx, "use solution apps")
			if err == nil {
				err = requireOrgMember(ctx, who.ID, who.Organization)
			}
			return ctx, who, err
		},
	}
	return h
}

func (h *appHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	if r.Method != http.MethodPost || r.URL.Path != solutionAppsPath || r.URL.RawQuery != "" {
		writeJSONError(w, 400, "invalid app request")
		return
	}
	actor := r.Header.Values("X-Codefly-App-Actor")
	if len(actor) != 1 || actor[0] == "" || h.edge(r.Context(), actor[0]) != nil {
		writeJSONError(w, 403, "gateway required")
		return
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || len(r.Header.Values("Content-Type")) != 1 ||
		len(r.Header.Values("Authorization")) > 1 {
		writeJSONError(w, 400, "invalid app request")
		return
	}
	// signedInPerson rejects delegation and impersonation using the verified
	// bearer. Forwarded assertions cannot establish or modify that identity.
	for _, name := range forwardedIdentityHeaders {
		r.Header.Del(name)
	}
	q, err := readAppCommand(r.Body)
	if err != nil {
		writeJSONError(w, 400, "invalid app request")
		return
	}
	out, err := h.execute(r, q)
	if err != nil {
		code := map[codes.Code]int{codes.InvalidArgument: 400, codes.Unauthenticated: 401, codes.PermissionDenied: 403,
			codes.NotFound: 404, codes.FailedPrecondition: 409, codes.Aborted: 409}[status.Code(coreStatus(err))]
		if errors.Is(err, errOrdinaryPage) {
			code = http.StatusNotFound
			w.Header().Set("X-Codefly-App-Access", "ordinary/v1")
		} else if q.Kind == "inspect" && code == http.StatusNotFound {
			code = http.StatusForbidden
		}
		if code == 0 {
			code = 503
		}
		writeJSONError(w, code, http.StatusText(code))
		return
	}
	_ = json.NewEncoder(w).Encode(out)
}

// A local feature flag cannot attest to the absence of a persisted policy.
func (h *appHandler) inspectOrdinary(ctx context.Context, q appCommand, denial error) error {
	ordinary, err := h.ordinary(ctx, q.Organization, q.InstallationID)
	if err != nil {
		return err
	}
	if ordinary {
		return errOrdinaryPage
	}
	return denial
}

type journalledAppIssue struct{ error }

func (e journalledAppIssue) Unwrap() error { return e.error }

func (h *appHandler) execute(r *http.Request, q appCommand) (result any, resultErr error) {
	issuer, err := h.issuer()
	if err != nil {
		return nil, err
	}
	if q.Kind == "check-legacy" {
		// A credential which cannot prove a tenant cannot narrow the veto.
		org := ""
		if r.Header.Get("Authorization") != "" {
			if _, who, err := h.person(r); err == nil {
				org = who.Organization
			}
		}
		protected, err := issuer.AppTargetProtected(r.Context(), org, q.Target)
		return map[string]bool{"protected": protected}, err
	}
	ctx, who, err := h.person(r)
	if err != nil {
		return nil, err
	}
	q.Organization = who.Organization
	committed := false
	defer func() {
		var recorded journalledAppIssue
		if resultErr != nil && !committed && !errors.Is(resultErr, errOrdinaryPage) && !errors.As(resultErr, &recorded) && h.refuse != nil {
			h.refuse(ctx, who, q.AppRequest, q.Kind, resultErr)
		}
	}()
	if who.ID == "" || who.Organization == "" || who.SessionID == "" {
		return nil, domain.Refuse("no scoped session")
	}
	if !h.enabled {
		if q.Kind == "inspect" {
			return nil, h.inspectOrdinary(ctx, q, domain.Refuse("protected installation"))
		}
		return nil, domain.Refuse("solution apps disabled")
	}
	if q.Kind == "run" && !h.tickets.take(who, q) {
		return nil, domain.Refuse("invalid app ticket")
	}
	access, err := issuer.AppAccess(ctx, who, q.AppRequest)
	if err != nil {
		if code, ok := domain.CodeOf(err); ok && code == domain.Denied && q.Kind == "inspect" && h.ordinary != nil {
			return nil, h.inspectOrdinary(ctx, q, err)
		}
		return nil, err
	}
	p := access.Policy
	if p.Revision == 0 && !access.Manager && q.Kind == "inspect" {
		return nil, errOrdinaryPage
	}
	candidate, err := h.projection(ctx, p.Target)
	if err != nil {
		code, ok := domain.CodeOf(err)
		missing := ok && code == domain.NotFound
		if p.Revision == 0 && q.Kind == "inspect" && missing {
			return nil, errOrdinaryPage
		}
		if p.Revision != 0 && missing {
			return nil, domain.NotNow("protected delivery no longer available")
		}
		return nil, err
	}
	if candidate.Target == "" || candidate.Target != p.Target || candidate.Digest == "" || len(candidate.Apps) == 0 {
		return nil, domain.NotNow("incomplete signed projection")
	}
	if q.Kind == "activate" {
		if !access.Manager {
			return nil, domain.Refuse("installation manager required")
		}
		if q.Digest != candidate.Digest || q.Digest == p.Digest {
			return nil, domain.NotNow("review the current delivery")
		}
	} else if p.Revision == 0 {
		if !access.Manager || q.Kind != "inspect" {
			return nil, domain.Refuse("no active app policy")
		}
		access.Policy.Apps = candidate.Apps
		return h.view(q, who, access, candidate.Digest)
	} else if !access.MatchesProjection(candidate) {
		if access.Manager && q.Kind == "inspect" && candidate.Generation > p.Generation && candidate.Digest != p.Digest {
			// The old grants cannot authorize the new release. Show the
			// candidate only for explicit approval, keeping protection on.
			access.Policy.Apps = candidate.Apps
			access.Policy.Grants, access.Policy.Suspended, access.Held = nil, nil, nil
			return h.view(q, who, access, candidate.Digest)
		}
		return nil, domain.NotNow("delivery changed")
	}
	switch q.Kind {
	case "run":
		return h.run(ctx, issuer, q, who, access)
	case "inspect", "open":
	default:
		change := authority.AppChange{AppRequest: q.AppRequest, Kind: q.Kind, Team: q.Team, Role: q.Role}
		if q.Kind == "activate" {
			change.InstallationRevision = q.InstallationRevision
			err = h.activate(ctx, who, change)
		} else {
			_, err = issuer.ChangeAppAccess(ctx, who, change)
		}
		if err != nil {
			return nil, err
		}
		committed = true
		access, err = issuer.AppAccess(ctx, who, authority.AppRequest{Organization: who.Organization, InstallationID: q.InstallationID})
		if err != nil {
			return nil, err
		}
		if !access.MatchesProjection(candidate) {
			return nil, domain.NotNow("delivery changed")
		}
	}
	return h.view(q, who, access, "")
}

type appView struct {
	InstallationRevision uint64            `json:"installationRevision"`
	InstallationID       string            `json:"installationId"`
	Target               string            `json:"target"`
	Protected            bool              `json:"protected"`
	Manager              bool              `json:"manager"`
	Revision             uint64            `json:"revision"`
	Digest               string            `json:"digest"`
	AvailableDigest      string            `json:"availableDigest,omitempty"`
	Apps                 []appSummary      `json:"apps"`
	Grants               []domain.AppGrant `json:"grants"`
}
type appSummary struct {
	Name      string          `json:"name"`
	Title     string          `json:"title"`
	User      bool            `json:"user"`
	Admin     bool            `json:"admin"`
	Suspended bool            `json:"suspended"`
	Actions   []actionSummary `json:"actions"`
}
type actionSummary struct {
	Label     string `json:"label"`
	Operation string `json:"operation"`
	Ticket    string `json:"ticket,omitempty"`
}

func (h *appHandler) view(q appCommand, who authority.Person, a authority.AppAccess, available string) (appView, error) {
	p := a.Policy
	out := appView{InstallationRevision: a.InstallationRevision, InstallationID: q.InstallationID, Target: p.Target, Protected: p.Revision != 0, Manager: a.Manager,
		Revision: p.Revision, Digest: p.Digest, AvailableDigest: available, Apps: []appSummary{}, Grants: []domain.AppGrant{}}
	for _, app := range p.Apps {
		held := a.Held[app.Name]
		if q.Kind == "open" && app.Name != q.App {
			continue
		}
		if !held.User && !held.Admin && (!a.Manager || q.Kind == "open") {
			continue
		}
		row := appSummary{Name: app.Name, Title: app.Title, User: held.User, Admin: held.Admin,
			Suspended: slices.Contains(p.Suspended, app.Name), Actions: []actionSummary{}}
		var requests []authority.AppRequest
		var indices []int
		for i, action := range app.Actions {
			row.Actions = append(row.Actions, actionSummary{Label: action.Label, Operation: action.Operation})
			if q.Kind == "open" && held.User && !row.Suspended && action.Call != nil {
				req := q.AppRequest
				req.Operation, req.Revision, req.Digest = action.Operation, p.Revision, p.Digest
				requests = append(requests, req)
				indices = append(indices, i)
			}
		}
		if len(requests) > 0 {
			tokens, err := h.tickets.give(who, requests...)
			if err != nil {
				return appView{}, err
			}
			for i, index := range indices {
				row.Actions[index].Ticket = tokens[i]
			}
		}
		out.Apps = append(out.Apps, row)
	}
	if len(out.Apps) == 0 {
		return appView{}, domain.Refuse("no visible apps")
	}
	for _, g := range p.Grants {
		if (a.Manager || a.Held[g.App].Admin) && (q.Kind != "open" || g.App == q.App) {
			out.Grants = append(out.Grants, g)
		}
	}
	return out, nil
}

func (h *appHandler) run(ctx context.Context, issuer appAuthority, q appCommand, who authority.Person, a authority.AppAccess) (any, error) {
	p := a.Policy
	call, err := a.Call(q.AppRequest)
	if err != nil {
		return nil, err
	}
	out, err := issuer.IssueForApp(ctx, who, q.AppRequest)
	if err != nil {
		return nil, journalledAppIssue{err}
	}
	wc := out.Context
	if out.Token == "" || wc.GetAudience() != call.Audience || wc.GetOrganizationId() != who.Organization ||
		wc.GetParentSessionId() != who.SessionID || wc.GetOwnerPrincipalId() != who.ID || wc.GetReplayPolicy() != workcontext.ReplaySingleUse ||
		wc.GetSeal().GetInstallationId() != q.InstallationID || wc.GetSeal().GetInstallationRevision() < q.Revision ||
		wc.GetOperationBinding().GetBindingId() != who.Organization+"/"+p.Target+"/"+call.Binding {
		return nil, domain.Refuse("mismatched app issuance")
	}
	latest, err := h.projection(ctx, p.Target)
	if err != nil {
		return nil, err
	}
	if !a.MatchesProjection(latest) {
		return nil, domain.NotNow("delivery changed during issue")
	}
	return map[string]any{"appAccess": "team-grants/v1", "installationId": q.InstallationID, "target": p.Target,
		"app": q.App, "revision": p.Revision, "digest": p.Digest, "operation": q.Operation, "token": out.Token,
		"organization": who.Organization, "call": call}, nil
}

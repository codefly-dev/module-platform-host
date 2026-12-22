package main

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"regexp"
	"strings"
)

// Keep the browser contract separate from the private issuance result. In
// particular check-legacy, target, call and token are never request fields.
type solutionAppRequest struct {
	Kind                 string  `json:"kind"`
	InstallationID       string  `json:"installationId"`
	App                  string  `json:"app,omitzero"`
	Team                 string  `json:"team,omitzero"`
	Role                 string  `json:"role,omitzero"`
	Revision             *uint64 `json:"revision,omitzero"`
	InstallationRevision uint64  `json:"installationRevision,omitzero"`
	Digest               string  `json:"digest,omitzero"`
	Operation            string  `json:"operation,omitzero"`
	Ticket               string  `json:"ticket,omitzero"`
}

const maxAppRevision = 1<<53 - 1

var (
	appSlugPattern = regexp.MustCompile("^[a-z][a-z0-9]*(-[a-z0-9]+)*$")
	appScope       = regexp.MustCompile("^[a-z][a-z0-9]*([._-][a-z0-9]+)*:(read|list)$")
	appReadMethod  = regexp.MustCompile("/(List|Get)[A-Z][A-Za-z0-9_]*$")
)

func appSlug(s string) bool {
	return len(s) <= 63 && appSlugPattern.MatchString(s)
}

func appID(s string) bool {
	return s != "" && strings.TrimSpace(s) == s && !strings.ContainsAny(s, "\r\n\t\x00")
}

func (q solutionAppRequest) valid() bool {
	if !appID(q.InstallationID) {
		return false
	}
	// Activation reviews the installation and the app policy independently.
	// Only the initial policy revision can be zero.
	if (q.Kind == "activate") != (q.InstallationRevision != 0) || q.InstallationRevision > maxAppRevision {
		return false
	}
	versioned := q.Revision != nil && *q.Revision <= maxAppRevision && appID(q.Digest)
	unversioned := q.Revision == nil && q.Digest == ""
	noGrant := q.Team == "" && q.Role == ""
	noAction := q.Operation == "" && q.Ticket == ""
	switch q.Kind {
	case "inspect":
		return unversioned && q.App == "" && noGrant && noAction
	case "activate":
		// Zero explicitly names the initial conversion. Accounts checks
		// the current revision and the reviewed digest atomically.
		return versioned && q.App == "" && noGrant && noAction
	case "open":
		return unversioned && appSlug(q.App) && noGrant && noAction
	}
	if !versioned || *q.Revision == 0 || !appSlug(q.App) {
		return false
	}
	switch q.Kind {
	case "grant", "revoke":
		return noAction && appID(q.Team) && (q.Role == "user" || q.Role == "admin")
	case "suspend", "resume":
		return noGrant && noAction
	case "run":
		return noGrant && appID(q.Operation) && appID(q.Ticket)
	}
	return false
}

type solutionAppView struct {
	InstallationRevision uint64 `json:"installationRevision"`
	InstallationID       string `json:"installationId"`
	Target               string `json:"target"`
	Protected            bool   `json:"protected"`
	Manager              bool   `json:"manager"`
	Revision             uint64 `json:"revision"`
	Digest               string `json:"digest"`
	AvailableDigest      string `json:"availableDigest,omitzero"`
	Apps                 []struct {
		Name      string `json:"name"`
		Title     string `json:"title"`
		User      bool   `json:"user"`
		Admin     bool   `json:"admin"`
		Suspended bool   `json:"suspended"`
		Actions   []struct {
			Label     string `json:"label"`
			Operation string `json:"operation"`
			Ticket    string `json:"ticket,omitzero"`
		} `json:"actions"`
	} `json:"apps"`
	Grants []struct {
		App  string `json:"app"`
		Team string `json:"team"`
		Role string `json:"role"`
	} `json:"grants"`
}

func (v solutionAppView) valid(q solutionAppRequest) bool {
	if v.InstallationRevision == 0 || v.InstallationRevision > maxAppRevision {
		return false
	}
	if v.InstallationID != q.InstallationID || !appSlug(v.Target) || v.Revision > maxAppRevision {
		return false
	}
	if v.Protected {
		if v.Revision == 0 || !appID(v.Digest) {
			return false
		}
	} else if q.Kind != "inspect" || v.Revision != 0 || v.Digest != "" || !appID(v.AvailableDigest) || len(v.Grants) != 0 {
		return false
	}
	if v.AvailableDigest != "" && (q.Kind != "inspect" || !v.Manager || !appID(v.AvailableDigest) ||
		v.AvailableDigest == v.Digest || len(v.Grants) != 0 || len(v.Apps) == 0) {
		return false
	}
	visible := make(map[string]bool)
	for _, app := range v.Apps {
		if _, duplicate := visible[app.Name]; duplicate || !appSlug(app.Name) || strings.TrimSpace(app.Title) == "" ||
			(v.AvailableDigest != "" && (app.User || app.Admin)) || (q.Kind == "open" && app.Name != q.App) {
			return false
		}
		visible[app.Name] = v.Manager || app.Admin
		seen := make(map[string]bool)
		for _, action := range app.Actions {
			if seen[action.Operation] || !appID(action.Operation) || strings.TrimSpace(action.Label) == "" {
				return false
			}
			seen[action.Operation] = true
			if action.Ticket != "" && (q.Kind != "open" || !app.User || app.Suspended || !appID(action.Ticket)) {
				return false
			}
		}
	}
	for _, grant := range v.Grants {
		if !visible[grant.App] || !appID(grant.Team) || (grant.Role != "user" && grant.Role != "admin") {
			return false
		}
	}
	return q.Kind != "open" || len(v.Apps) == 1
}

type solutionAppIssue struct {
	AppAccess      string `json:"appAccess"`
	InstallationID string `json:"installationId"`
	Target         string `json:"target"`
	App            string `json:"app"`
	Revision       uint64 `json:"revision"`
	Digest         string `json:"digest"`
	Operation      string `json:"operation"`
	Token          string `json:"token"`
	Organization   string `json:"organization"`
	Call           struct {
		Procedure string   `json:"procedure"`
		Input     string   `json:"input"`
		Audience  string   `json:"audience"`
		Binding   string   `json:"binding"`
		Scopes    []string `json:"scopes"`
	} `json:"call"`
}

// v2 rejects duplicate names, case aliases, invalid UTF-8 and trailing
// values. Compare the typed encoding as well: null, absent required fields
// (including false and zero) and explicit empty optionals are not equivalent.
func exactAppJSON(data []byte, dst any) bool {
	if json.Unmarshal(data, dst, json.RejectUnknownMembers(true)) != nil {
		return false
	}
	encoded, err := json.Marshal(dst)
	if err != nil {
		return false
	}
	got, want := jsontext.Value(data).Clone(), jsontext.Value(encoded)
	order := jsontext.ReorderRawObjects(true)
	return got.Format(order) == nil && want.Format(order) == nil && bytes.Equal(got, want)
}

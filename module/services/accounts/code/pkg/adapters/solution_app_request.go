package adapters

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
)

type appCommand struct {
	authority.AppRequest
	Kind, Target, Team, Role, Ticket string
	InstallationRevision             uint64
}

var appFields = map[string]string{
	"check-legacy": "target",
	"inspect":      "installationId",
	"open":         "installationId app",
	"activate":     "installationId digest revision installationRevision",
	"grant":        "installationId digest revision app team role",
	"revoke":       "installationId digest revision app team role",
	"suspend":      "installationId digest revision app",
	"resume":       "installationId digest revision app",
	"run":          "installationId digest revision app operation ticket",
}

var errAppCommand = errors.New("invalid app request")

// Require exact field names and shapes, including at the private boundary.
// encoding/json struct decoding alone accepts duplicate and case-folded keys.
func readAppCommand(body io.Reader) (appCommand, error) {
	data, err := io.ReadAll(io.LimitReader(body, 16385))
	if err != nil || len(data) > 16384 || !utf8.Valid(data) {
		return appCommand{}, errAppCommand
	}
	d := json.NewDecoder(bytes.NewReader(data))
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return appCommand{}, errAppCommand
	}
	var q appCommand
	fields := map[string]*string{
		"kind": &q.Kind, "target": &q.Target, "installationId": &q.InstallationID,
		"app": &q.App, "operation": &q.Operation, "digest": &q.Digest, "ticket": &q.Ticket,
		"role": &q.Role, "team": &q.Team,
	}
	seen := map[string]bool{}
	for d.More() {
		key, err := d.Token()
		name, ok := key.(string)
		if err != nil || !ok || seen[name] {
			return appCommand{}, errAppCommand
		}
		seen[name] = true
		if name == "revision" || name == "installationRevision" {
			var rev *uint64
			if d.Decode(&rev) != nil || rev == nil || *rev > 1<<53-1 {
				return appCommand{}, errAppCommand
			}
			if name == "installationRevision" {
				if *rev == 0 {
					return appCommand{}, errAppCommand
				}
				q.InstallationRevision = *rev
			} else {
				q.Revision = *rev
			}
			continue
		}
		v := fields[name]
		if v == nil || d.Decode(v) != nil || *v == "" || strings.TrimSpace(*v) != *v || strings.ContainsAny(*v, "\r\n\x00") {
			return appCommand{}, errAppCommand
		}
	}
	if t, err := d.Token(); err != nil || t != json.Delim('}') {
		return appCommand{}, errAppCommand
	}
	if _, err := d.Token(); err != io.EOF {
		return appCommand{}, errAppCommand
	}
	required, ok := appFields[q.Kind]
	if !ok || seen["revision"] && q.Revision == 0 && q.Kind != "activate" {
		return appCommand{}, errAppCommand
	}
	delete(seen, "kind")
	for _, k := range strings.Fields(required) {
		if !seen[k] {
			return appCommand{}, errAppCommand
		}
		delete(seen, k)
	}
	if len(seen) > 0 || (q.Role != "" && q.Role != "admin" && q.Role != "user") {
		return appCommand{}, errAppCommand
	}
	return q, nil
}

// Tickets are only single-use references. Losing the in-process set (restart
// or another replica) fails closed. Issuance always rechecks the live grants.
type appTicket struct {
	subject, session string
	request          authority.AppRequest
	expires          time.Time
}
type appTickets struct {
	mu      sync.Mutex
	entries map[string]appTicket
}

// Reserve a whole view at once. A failed open must not consume tickets
// that never reach the caller. Two full 256-action views fit per session.
const (
	appSessionTicketLimit = 512
	appTicketLimit        = 4096
)

func (t *appTickets) give(who authority.Person, requests ...authority.AppRequest) ([]string, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.entries == nil {
		t.entries = make(map[string]appTicket)
	}
	now := time.Now()
	held := 0
	for key, entry := range t.entries {
		if !entry.expires.After(now) {
			delete(t.entries, key)
		} else if entry.session == who.SessionID {
			held++
		}
	}
	if len(requests) > appSessionTicketLimit-held || len(requests) > appTicketLimit-len(t.entries) {
		return nil, errors.New("too many open app actions")
	}
	tokens := make([]string, len(requests))
	for i, r := range requests {
		tokens[i] = rand.Text()
		t.entries[tokens[i]] = appTicket{who.ID, who.SessionID, r, now.Add(2 * time.Minute)}
	}
	return tokens, nil
}

func (t *appTickets) take(who authority.Person, q appCommand) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	entry, ok := t.entries[q.Ticket]
	delete(t.entries, q.Ticket)
	return ok && entry.subject == who.ID && entry.session == who.SessionID &&
		entry.request == q.AppRequest && time.Now().Before(entry.expires)
}

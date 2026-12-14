package fixtures

import (
	"accounts/pkg/business"
	gen "accounts/pkg/gen/saas/accounts/v1"
	"bytes"
	"context"
	"embed"
	"fmt"
	"io"
	"log"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/codefly-dev/core/wool"
	codefly "github.com/codefly-dev/sdk-go"
	"github.com/codefly-dev/sdk-go/fixture"
	"github.com/google/uuid"
	"gopkg.in/yaml.v3"
)

// embeddedFixtures carries the module's own fixtures inside the binary so a
// deployed image — which ships only the compiled binary, not the module
// fixtures directory — can still resolve fixture identity. Consumer-added
// fixtures continue to resolve from disk when present.
//
//go:embed embedded/*.yaml
var embeddedFixtures embed.FS

// fixtureFile mirrors module/fixtures/*.yaml.
type fixtureFile struct {
	SignInChoices []string                `yaml:"sign_in_choices"` // Presentation order for the development sign-in page.
	Users         []fixtureUser           `yaml:"users"`
	Organizations []fixtureOrg            `yaml:"organizations"`
	Teams         []fixtureTeam           `yaml:"teams"`
	Agents        []fixtureAgent          `yaml:"agents"`
	Roles         []fixtureRole           `yaml:"roles"`
	Collections   []fixtureCollection     `yaml:"collections"`
	Assignments   []fixtureRoleAssignment `yaml:"assignments"`
	Installations []fixtureInstallation   `yaml:"installations"`
}

type fixtureCollection struct {
	Org     string   `yaml:"org"`
	Label   string   `yaml:"label"`
	Role    string   `yaml:"role"`
	Readers []string `yaml:"readers"`
}

type fixtureUser struct {
	ID           string `yaml:"id"`
	Email        string `yaml:"email"`
	Name         string `yaml:"name"`
	Role         string `yaml:"role"`
	Provider     string `yaml:"provider"`
	ProviderID   string `yaml:"provider_id"`
	FixtureToken string `yaml:"fixture_token"`
	MFAVerified  bool   `yaml:"mfa_verified"`
}

type fixtureOrg struct {
	// ID pins the organization's uuid across reseeds, as fixtureUser.ID does
	// for users: a module principal grant (the module envelope) must name its
	// tenant by organization id, and committed configuration can only quote
	// an id that survives a fresh seed.
	ID      string             `yaml:"id"`
	Name    string             `yaml:"name"`
	Owner   string             `yaml:"owner"`
	Members []fixtureOrgMember `yaml:"members"`
}

type fixtureOrgMember struct {
	Email string `yaml:"email"`
	Role  string `yaml:"role"`
}

type fixtureTeam struct {
	Name    string   `yaml:"name"`
	Org     string   `yaml:"org"`
	Members []string `yaml:"members"`
}

type fixtureAgent struct {
	Org             string `yaml:"org"`
	AgentIdentifier string `yaml:"agent_identifier"`
	DisplayName     string `yaml:"display_name"`
	CreatedBy       string `yaml:"created_by"`
}

type fixturePermission struct {
	Resource string `yaml:"resource"`
	Action   string `yaml:"action"`
}

type fixtureRole struct {
	Org         string              `yaml:"org"`
	Name        string              `yaml:"name"`
	Description string              `yaml:"description"`
	Permissions []fixturePermission `yaml:"permissions"`
}

// fixtureRoleAssignment assigns an organisation role to exactly one subject:
// a registered agent (agent_identifier) or a person (email).
type fixtureRoleAssignment struct {
	Org             string `yaml:"org"`
	Role            string `yaml:"role"`
	AgentIdentifier string `yaml:"agent_identifier"`
	Email           string `yaml:"email"`
	Scope           string `yaml:"scope"`
}

// subject names the assignee for messages.
func (a fixtureRoleAssignment) subject() string {
	if a.Email != "" {
		return a.Email
	}
	return a.AgentIdentifier
}

var fixtureNamePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]*$`)

var (
	embeddedFixtureOnce sync.Once
	embeddedFixtureDir  string
	embeddedFixtureErr  error
)

func fixtureDirectory() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", fmt.Errorf("resolve fixture working directory: %w", err)
	}
	for {
		candidate := filepath.Join(dir, "fixtures")
		if info, statErr := os.Stat(candidate); statErr == nil && info.IsDir() {
			matches, globErr := filepath.Glob(filepath.Join(candidate, "*.yaml"))
			if globErr == nil && len(matches) > 0 {
				return candidate, nil
			}
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return embeddedFixtureDirectory()
}

// embeddedFixtureDirectory materializes embeddedFixtures to a temporary
// directory once per process and returns its path, so the path-based fixture
// loaders resolve identically whether the fixtures live on disk or only in the
// binary.
func embeddedFixtureDirectory() (string, error) {
	embeddedFixtureOnce.Do(func() {
		embeddedFixtureDir, embeddedFixtureErr = writeEmbeddedFixtures()
	})
	return embeddedFixtureDir, embeddedFixtureErr
}

func writeEmbeddedFixtures() (string, error) {
	entries, err := embeddedFixtures.ReadDir("embedded")
	if err != nil {
		return "", fmt.Errorf("read embedded fixtures: %w", err)
	}
	dir, err := os.MkdirTemp("", "accounts-fixtures-")
	if err != nil {
		return "", fmt.Errorf("stage embedded fixtures: %w", err)
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		data, err := embeddedFixtures.ReadFile(path.Join("embedded", entry.Name()))
		if err != nil {
			return "", fmt.Errorf("read embedded fixture %q: %w", entry.Name(), err)
		}
		if err := os.WriteFile(filepath.Join(dir, entry.Name()), data, 0o600); err != nil {
			return "", fmt.Errorf("stage embedded fixture %q: %w", entry.Name(), err)
		}
		names = append(names, strings.TrimSuffix(entry.Name(), ".yaml"))
	}
	// No fixtures directory was found on disk, so any product-customized
	// fixtures are not present in this image and the binary's own copy is
	// serving instead. Announce it: silently substituting the embedded copy
	// for a customized-but-unmounted fixture would seed the wrong data.
	sort.Strings(names)
	log.Printf("fixtures: no fixtures directory found on disk; using fixtures embedded in the binary (%s). Product-customized fixtures must be present on disk (mounted or composed) to take effect.", strings.Join(names, ", "))
	return dir, nil
}

// SelectedName discovers product-added fixture files and asks the Codefly SDK
// which one the runtime selected. Consumers add YAML only; Starter never reads
// Codefly runtime environment variables or hard-codes product fixture names.
func SelectedName() (string, error) {
	selected := strings.TrimSpace(string(fixture.Selected()))
	if selected == "" {
		return "", nil
	}
	if !fixtureNamePattern.MatchString(selected) {
		return "", fmt.Errorf("invalid fixture name %q selected by Codefly", selected)
	}
	directory, err := fixtureDirectory()
	if err != nil {
		return "", err
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		return "", fmt.Errorf("cannot read fixture directory %q: %w", directory, err)
	}
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".yaml" {
			continue
		}
		if strings.TrimSuffix(entry.Name(), ".yaml") == selected {
			return selected, nil
		}
	}
	return "", fmt.Errorf("fixture %q selected by Codefly, but %s does not contain %s.yaml", selected, directory, selected)
}

// FixturePath resolves a validated fixture name to its module-owned YAML file.
func FixturePath(name string) (string, error) {
	if !fixtureNamePattern.MatchString(name) {
		return "", fmt.Errorf("invalid fixture name %q", name)
	}
	if override := os.Getenv("DEV_FIXTURE_PATH"); override != "" {
		return override, nil
	}
	directory, err := fixtureDirectory()
	if err != nil {
		return "", err
	}
	return filepath.Join(directory, name+".yaml"), nil
}

// Seed loads and converges any explicitly selected module fixture. Product
// consumers can add fixtures/<name>.yaml without modifying Starter-owned Go
// code; the same name is also consumed by the development auth validator.
//
// Seed does not perform the fixture's declared installations, which wait on
// delivery: SeedWithInstallations returns them to be converged after each
// delivery pass.
func Seed(ctx context.Context, service *business.Service, name string) error {
	_, err := SeedWithInstallations(ctx, service, name)
	return err
}

// SeedWithInstallations is Seed, returning the fixture's declared
// installations (nil when it declares none) for the caller to converge once
// their targets are delivered (Installations.Converge).
func SeedWithInstallations(ctx context.Context, service *business.Service, name string) (*Installations, error) {
	path, err := FixturePath(name)
	if err != nil {
		return nil, err
	}

	w := wool.Get(ctx).In("fixtures.Seed")
	f, err := loadFixtureFile(path)
	if err != nil {
		return nil, w.Wrapf(err, "cannot load %s fixture", name)
	}
	grants, err := readWorkspaceGrants(codefly.For(ctx).WorkspaceConfigurationDocument)
	if err != nil {
		return nil, err
	}
	if err := withWorkspaceGrants(f, grants); err != nil {
		return nil, err
	}

	w.Info("Applying fixtures",
		wool.Field("fixture", name),
		wool.Field("users", len(f.Users)),
		wool.Field("orgs", len(f.Organizations)),
		wool.Field("teams", len(f.Teams)),
		wool.Field("agents", len(f.Agents)),
		wool.Field("roles", len(f.Roles)),
		wool.Field("assignments", len(f.Assignments)),
		wool.Field("installations", len(f.Installations)))

	// Fixture shape and duplicate identities have been checked on the combined
	// document. Check organization preconditions before seedUsers commits its
	// per-user transactions without personal organizations. Later reference,
	// storage and installation failures can still leave partial seed effects.
	if err := validateOrganizationPreconditions(ctx, service, f.Organizations); err != nil {
		return nil, err
	}

	// A fixture an earlier start already applied to this store is not applied
	// again (applications.go): its people, organisations and teams are read
	// from that start's record and nothing is written.
	applied, err := readApplications(ctx, service, name)
	if err != nil {
		return nil, err
	}
	digest, err := identityDigest(f)
	if err != nil {
		return nil, err
	}
	seeded, before, err := applied.seededBefore(ctx, digest)
	if err != nil {
		return nil, err
	}
	if before {
		w.Info("fixture already applied to this store: its people, organisations, teams, roles and collections are left as they stand", wool.Field("fixture", name))
		installations, err := newInstallations(service, applied, f.Installations, seeded.Organizations, seeded.Users, seeded.teamIDs())
		if err != nil {
			return nil, err
		}
		return installations, nil
	}

	userIDs, err := seedUsers(ctx, w, service, f.Users)
	if err != nil {
		return nil, err
	}
	orgIDs, err := seedOrganizations(ctx, w, service, f.Organizations, userIDs)
	if err != nil {
		return nil, err
	}
	orgOwnerIDs := make(map[string]string, len(f.Organizations))
	for _, organization := range f.Organizations {
		if ownerID, ok := userIDs[organization.Owner]; ok {
			orgOwnerIDs[organization.Name] = ownerID
		}
	}
	teamIDs := seedTeams(ctx, w, service, f.Teams, orgIDs, userIDs)
	agentIDs, err := seedAgents(ctx, w, service, f.Agents, orgIDs, userIDs)
	if err != nil {
		return nil, err
	}
	roleIDs, err := seedRoles(ctx, w, service, f.Roles, orgIDs, orgOwnerIDs)
	if err != nil {
		return nil, err
	}
	if err := seedRoleAssignments(ctx, w, service, f.Assignments, orgIDs, agentIDs, userIDs, roleIDs); err != nil {
		return nil, err
	}

	if err := seedCollections(ctx, service, f.Collections, orgIDs, orgOwnerIDs, userIDs, roleIDs); err != nil {
		return nil, err
	}
	if err := applied.record(ctx, identityPart, digest, seededIdentity{Users: userIDs, Organizations: orgIDs, Teams: seededTeams(f, teamIDs)}); err != nil {
		return nil, err
	}

	installations, err := newInstallations(service, applied, f.Installations, orgIDs, userIDs, teamIDs)
	if err != nil {
		return nil, err
	}

	w.Info("fixtures applied", wool.Field("fixture", name))
	return installations, nil
}

func loadFixtureFile(path string) (*fixtureFile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("cannot read fixture %q: %w", path, err)
	}
	var f fixtureFile
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(&f); err != nil {
		return nil, fmt.Errorf("cannot parse fixture %q: %w", path, err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		if err == nil {
			return nil, fmt.Errorf("cannot parse fixture %q: multiple YAML documents are not allowed", path)
		}
		return nil, fmt.Errorf("cannot parse fixture %q: %w", path, err)
	}
	if err := validateFixture(&f); err != nil {
		return nil, fmt.Errorf("invalid fixture %q: %w", path, err)
	}
	return &f, nil
}

func validateFixture(f *fixtureFile) error {
	userIDIndexes := make(map[string]int, len(f.Users))
	for i, u := range f.Users {
		if u.Email == "" {
			return fmt.Errorf("user[%d]: email is required", i)
		}
		if u.Provider == "" {
			return fmt.Errorf("user[%d] (%s): provider is required", i, u.Email)
		}
		if u.ProviderID == "" {
			return fmt.Errorf("user[%d] (%s): provider_id is required", i, u.Email)
		}
		if u.ID == "" {
			continue
		}
		id, err := business.ParseID(u.ID)
		if err != nil {
			return fmt.Errorf("user[%d] (%s): %w", i, u.Email, err)
		}
		// The all-zero uuid is the absent-principal sentinel: a user seeded
		// with it can never hold a session, and the failure would surface at
		// login rather than here.
		if id == uuid.Nil {
			return fmt.Errorf("user[%d] (%s): id must not be the nil uuid", i, u.Email)
		}
		// uuid.Parse also accepts the 32-hex, braced and urn: spellings. The
		// frontend parses the raw yaml against a schema that takes only the
		// dashed form, so any other spelling seeds here and 500s the fixture
		// route that the dev login page reads.
		if len(u.ID) != len(uuid.Nil.String()) {
			return fmt.Errorf("user[%d] (%s): id must be the dashed uuid form, not %q", i, u.Email, u.ID)
		}
		if previous, exists := userIDIndexes[id.String()]; exists {
			return fmt.Errorf("user[%d] (%s): id %s collides with user[%d]", i, u.Email, id, previous)
		}
		userIDIndexes[id.String()] = i
		// Store the canonical form so the drift check in seedUsers compares
		// against the store's rendering of the same uuid.
		f.Users[i].ID = id.String()
	}
	organizationSlugIndexes := make(map[string]int, len(f.Organizations))
	organizationIDIndexes := make(map[string]int, len(f.Organizations))
	for i, org := range f.Organizations {
		if org.Name == "" {
			return fmt.Errorf("organization[%d]: name is required", i)
		}
		if org.Owner == "" {
			return fmt.Errorf("organization[%d] (%s): owner is required", i, org.Name)
		}
		slug := business.Slugify(org.Name)
		if slug == "" {
			return fmt.Errorf("organization[%d] (%s): name yields an empty slug", i, org.Name)
		}
		if previous, exists := organizationSlugIndexes[slug]; exists {
			return fmt.Errorf(
				"organization[%d] (%s): slug %q collides with organization[%d]",
				i,
				org.Name,
				slug,
				previous,
			)
		}
		organizationSlugIndexes[slug] = i
		if org.ID == "" {
			continue
		}
		// Same rules as a user id: a real, dashed, non-nil uuid, unique in the
		// file. A tenant sealed into a module principal's capability is compared
		// against this id downstream, where a malformed one would silently
		// match nothing.
		id, err := business.ParseID(org.ID)
		if err != nil {
			return fmt.Errorf("organization[%d] (%s): %w", i, org.Name, err)
		}
		if id == uuid.Nil {
			return fmt.Errorf("organization[%d] (%s): id must not be the nil uuid", i, org.Name)
		}
		if len(org.ID) != len(uuid.Nil.String()) {
			return fmt.Errorf("organization[%d] (%s): id must be the dashed uuid form, not %q", i, org.Name, org.ID)
		}
		if previous, exists := organizationIDIndexes[id.String()]; exists {
			return fmt.Errorf("organization[%d] (%s): id %s collides with organization[%d]", i, org.Name, id, previous)
		}
		organizationIDIndexes[id.String()] = i
		f.Organizations[i].ID = id.String()
	}
	for i, agent := range f.Agents {
		if strings.TrimSpace(agent.Org) == "" {
			return fmt.Errorf("agent[%d]: org is required", i)
		}
		if strings.TrimSpace(agent.AgentIdentifier) == "" {
			return fmt.Errorf("agent[%d]: agent_identifier is required", i)
		}
		if strings.TrimSpace(agent.CreatedBy) == "" {
			return fmt.Errorf("agent[%d] (%s): created_by is required", i, agent.AgentIdentifier)
		}
	}
	roleIndexes := make(map[[2]string]int, len(f.Roles))
	for i, role := range f.Roles {
		if strings.TrimSpace(role.Org) == "" {
			return fmt.Errorf("role[%d]: org is required", i)
		}
		if strings.TrimSpace(role.Name) == "" {
			return fmt.Errorf("role[%d]: name is required", i)
		}
		if len(role.Permissions) == 0 {
			return fmt.Errorf("role[%d] (%s): at least one permission is required", i, role.Name)
		}
		for j, permission := range role.Permissions {
			if strings.TrimSpace(permission.Resource) == "" || strings.TrimSpace(permission.Action) == "" {
				return fmt.Errorf("role[%d] (%s) permission[%d]: resource and action are required", i, role.Name, j)
			}
		}
		key := [2]string{role.Org, role.Name}
		if previous, exists := roleIndexes[key]; exists {
			return fmt.Errorf("role[%d]: duplicate identity (org, name) of role[%d]", i, previous)
		}
		roleIndexes[key] = i
	}
	assignmentIndexes := make(map[[5]string]int, len(f.Assignments))
	for i, assignment := range f.Assignments {
		if strings.TrimSpace(assignment.Org) == "" || strings.TrimSpace(assignment.Role) == "" {
			return fmt.Errorf("assignment[%d]: org and role are required", i)
		}
		if (strings.TrimSpace(assignment.AgentIdentifier) == "") == (strings.TrimSpace(assignment.Email) == "") {
			return fmt.Errorf("assignment[%d]: exactly one of agent_identifier and email is required", i)
		}
		// Keep the seed lookup's exact spelling and distinguish its person and
		// agent lookup namespaces; scope is part of assignment identity.
		kind := "agent_identifier"
		if assignment.Email != "" {
			kind = "email"
		}
		key := [5]string{assignment.Org, assignment.Role, kind, assignment.subject(), assignment.Scope}
		if previous, exists := assignmentIndexes[key]; exists {
			return fmt.Errorf("assignment[%d]: duplicate identity (org, role, subject, scope) of assignment[%d]", i, previous)
		}
		assignmentIndexes[key] = i
	}
	return validateInstallations(f)
}

func orgRoleFromString(s string, w *wool.Wool) gen.OrgRole {
	switch s {
	case "admin":
		return gen.OrgRole_ORG_ROLE_ADMIN
	case "member":
		return gen.OrgRole_ORG_ROLE_MEMBER
	case "owner":
		return gen.OrgRole_ORG_ROLE_OWNER
	default:
		w.Warn("unknown org role, defaulting to member", wool.Field("role", s))
		return gen.OrgRole_ORG_ROLE_MEMBER
	}
}

// seedUsers creates users from the fixture, idempotently. Returns a map of
// email -> user UUID. Uses the store directly for both RegisterUser and
// GrantPlatformRole:
//   - GrantPlatformRole bypasses the auth check that requires an existing
//     admin to authorize the grant — bootstrap chicken-and-egg.
//   - RegisterUser bypasses business.Service.RegisterUser's side effect
//     of auto-creating a "Personal" organization with the user as owner.
//     Without this, every fixture user ends up in TWO orgs (Personal,
//     plus the shared Acme Corp), and ensureOrg picks the OLDEST by
//     joined_at — so Bob (a "member" in the fixture intent) logs in as
//     OWNER of his Personal org and the role-gate UI grants him admin
//     surface he should not see.
//
// grantFixturePlatformRole grants a fixture user its platform role as a
// self-grant (granted_by references users(uuid), so it carries the user's own
// id). platform_admins is written only on the control plane — the tenant role
// may read it but not write it — which is also where PlatformAdminService and
// the first-login bootstrap claim write it.
func grantFixturePlatformRole(ctx context.Context, service *business.Service, userID, role string) error {
	return service.Store().WithControlPlane(ctx, func(ctx context.Context) error {
		return service.Store().GrantPlatformRole(ctx, userID, role, userID)
	})
}

func seedUsers(ctx context.Context, w *wool.Wool, service *business.Service, users []fixtureUser) (map[string]string, error) {
	userIDs := make(map[string]string, len(users))
	for _, u := range users {
		// Fixture bootstrap has no caller identity. The identity tables are
		// RLS-protected, so an unscoped lookup appears empty and a second run
		// then collides on the unique provider identity. Use the explicit
		// system bypass for this convergence check.
		var existing *gen.User
		err := service.Store().WithControlPlane(ctx, func(ctx context.Context) error {
			var lookupErr error
			existing, lookupErr = service.Store().GetUserByIdentity(ctx, &gen.UserIdentity{
				Provider:   u.Provider,
				ProviderId: u.ProviderID,
			})
			return lookupErr
		})
		if err != nil {
			return nil, w.Wrapf(err, "cannot look up fixture user %s", u.Email)
		}
		if existing != nil {
			// A database seeded before this user declared an id keeps the uuid
			// it was given, and a seed cannot rewrite a primary key that other
			// rows reference. Report the drift rather than refusing to run:
			// configuration naming the declared id silently matches nothing
			// here, but aborting would strand every such database instead.
			if u.ID != "" && existing.Uuid != u.ID {
				w.Error("fixture user id drift: this database keeps its own uuid, so configuration naming the declared id matches no principal here; reseed against an empty store to adopt the declared id",
					wool.Field("email", u.Email),
					wool.Field("declared_id", u.ID),
					wool.Field("stored_id", existing.Uuid))
			}
			userIDs[u.Email] = existing.Uuid
			// Fixtures are desired state, not create-only samples. Converge the
			// platform role on every activation so authentication and admin
			// authorization cannot disagree for the same fixture identity.
			if u.Role == "super_admin" {
				if err := grantFixturePlatformRole(ctx, service, existing.Uuid, u.Role); err != nil {
					return nil, w.Wrapf(
						err,
						"cannot converge platform role for fixture user %s",
						u.Email,
					)
				}
			}
			w.Info("fixture user converged", wool.Field("email", u.Email))
			continue
		}

		// A declared id makes the principal quotable in committed
		// configuration; without one every reseed mints a fresh uuid.
		userID := u.ID
		if userID != "" {
			var taken bool
			if err := service.Store().WithControlPlane(ctx, func(ctx context.Context) error {
				var checkErr error
				taken, checkErr = service.Store().UserIDExists(ctx, userID)
				return checkErr
			}); err != nil {
				return nil, w.Wrapf(err, "cannot check the declared id of fixture user %s", u.Email)
			}
			if taken {
				// Another row holds this uuid — a deleted user keeps its row, so
				// erasing an identity leaves its id claimed. The declared id
				// cannot be honoured either way, and the same reasoning as a
				// drifting id applies: report it, but let the service start.
				w.Error("fixture user declares an id another user already holds; seeding with a fresh uuid, so configuration naming the declared id matches no principal here",
					wool.Field("email", u.Email),
					wool.Field("declared_id", userID))
				userID = ""
			}
		}
		if userID == "" {
			userID = business.NewIDString()
		}
		identityID := business.NewIDString()
		user := &gen.User{
			Uuid:         userID,
			PrimaryEmail: u.Email,
			Status:       gen.UserStatus_USER_STATUS_ACTIVE,
			Profile:      map[string]string{"name": u.Name},
		}
		identity := &gen.UserIdentity{
			Uuid:          identityID,
			UserUuid:      userID,
			Provider:      u.Provider,
			ProviderId:    u.ProviderID,
			ProviderEmail: u.Email,
			EmailVerified: true,
		}
		if err := service.Store().RegisterUser(ctx, user, identity); err != nil {
			return nil, w.Wrapf(err, "cannot seed user %s", u.Email)
		}
		userIDs[u.Email] = userID
		w.Info("seeded user", wool.Field("email", u.Email))

		// Grant platform role via store directly (bypasses auth check for
		// bootstrap — no admin exists yet to authorize the first grant).
		// granted_by is a nullable uuid column referencing users(uuid);
		// pass the user's own uuid so the row represents a self-grant at
		// fixture time. "fixture-seed" as a string fails the uuid cast.
		if u.Role == "super_admin" {
			if err := grantFixturePlatformRole(ctx, service, userID, u.Role); err != nil {
				return nil, w.Wrapf(err, "cannot grant platform role for fixture user %s", u.Email)
			}
		}
	}
	return userIDs, nil
}

// validateOrganizationPreconditions decides, before any row is written,
// whether every declared organization id can actually be honoured.
//
// It keys off the slug rather than the owner's membership list, which is what
// lets it run this early: idx_organizations_slug is UNIQUE on LOWER(slug), so
// the slug alone says whether creating this organization would collide and
// with which id — no owner, and therefore no seeded users, required.
//
// Two ways a declared id cannot be delivered, and both are fatal because the
// id's whole purpose is to be quotable by committed configuration:
//
//   - the organization already exists under a different uuid (a database
//     seeded before the id was declared). A seed cannot rewrite a primary key
//     that memberships, teams and tenant rows reference.
//   - the id is held by some other organization, so this one cannot take it.
//
// seedOrganizations re-checks the second case at the point of writing. That is
// not redundant: this pass and the write are separate transactions, so a
// concurrent seeder can still claim the id in between.
func validateOrganizationPreconditions(ctx context.Context, service *business.Service, orgs []fixtureOrg) error {
	for _, org := range orgs {
		if org.ID == "" {
			continue
		}
		slug := business.Slugify(org.Name)
		var holder *gen.Organization
		var taken bool
		if err := service.Store().WithControlPlane(ctx, func(ctx context.Context) error {
			var lookupErr error
			if holder, lookupErr = service.Store().GetOrganizationBySlug(ctx, slug); lookupErr != nil {
				return lookupErr
			}
			if holder != nil {
				return nil
			}
			taken, lookupErr = service.Store().OrganizationIDExists(ctx, org.ID)
			return lookupErr
		}); err != nil {
			return fmt.Errorf("cannot check the declared id of fixture organization %q: %w", org.Name, err)
		}
		if holder != nil && holder.Id != org.ID {
			return fmt.Errorf(
				"fixture organization %q declares id %s but this database already holds it as %s: "+
					"a seed cannot rewrite a primary key that memberships, teams and tenant rows reference, "+
					"and continuing would leave configuration naming the declared id (a module principal's tenant, say) "+
					"matching no organization here. Reseed against an empty store to adopt the declared id",
				org.Name, org.ID, holder.Id)
		}
		if taken {
			return fmt.Errorf(
				"fixture organization %q declares id %s, which another organization in this database already holds: "+
					"the declared id cannot be honoured, and seeding a second organization of the same name would "+
					"collide on the unique organization slug. Reseed against an empty store, or give this "+
					"organization an id no other organization holds",
				org.Name, org.ID)
		}
	}
	return nil
}

// seedOrganizations creates orgs from the fixture, idempotently. On re-run,
// looks up existing orgs by querying the owner's org list.
func seedOrganizations(ctx context.Context, w *wool.Wool, service *business.Service, orgs []fixtureOrg, userIDs map[string]string) (map[string]string, error) {
	orgIDs := make(map[string]string, len(orgs))
	for _, org := range orgs {
		ownerID, ok := userIDs[org.Owner]
		if !ok {
			return nil, fmt.Errorf("organization %q owner %q was not seeded", org.Name, org.Owner)
		}

		// Declaring an id is optional, so a fixture written before this
		// existed still loads — but silence is how #610 reached a consumer in
		// the first place. A module fixture is gated by a test; a consumer's
		// own fixture (DEV_FIXTURE_PATH) is gated by nothing, and a consumer
		// is exactly who needs a tenant id that survives a reseed. Say so
		// once per seed rather than letting the omission stay invisible.
		if org.ID == "" {
			w.Warn("fixture organization declares no id, so every seed mints a fresh uuid: a module principal grant (the module envelope) naming this organization as its tenant has no stable id to quote. Add `id:` to the fixture organization",
				wool.Field("name", org.Name))
		}

		var existingOrgs []*gen.Organization
		listErr := service.Store().WithControlPlane(ctx, func(ctx context.Context) error {
			var err error
			existingOrgs, err = service.Store().ListOrganizationsForUser(ctx, ownerID)
			return err
		})
		if listErr != nil {
			return nil, w.Wrapf(listErr, "cannot list fixture organization %s", org.Name)
		}
		for _, existing := range existingOrgs {
			if existing.Name == org.Name {
				// A database seeded before this organization declared an id
				// keeps the uuid it was given, and a seed cannot rewrite a
				// primary key that memberships, teams and tenant rows
				// reference. So the declared id cannot be honoured here, and
				// continuing is not a safe degradation: an organization id is
				// the tenant a module envelope grant names, and nothing
				// downstream ever checks that tenant exists —
				// ParseModulePrincipalRegistry validates the uuid's *form*
				// only, ModuleAuthorizeWorkContext copies it verbatim, and
				// authorizeTenant compares the sealed value against itself. A
				// boot that continued past this would therefore succeed, mint
				// capabilities, and bind every call to an organization nobody
				// can see, with no error anywhere. Refuse instead: the whole
				// point of a declared id is that committed configuration can
				// quote it, so a seed that cannot deliver it has failed.
				if org.ID != "" && existing.Id != org.ID {
					return nil, fmt.Errorf(
						"fixture organization %q declares id %s but this database already holds it as %s: "+
							"a seed cannot rewrite a primary key that memberships, teams and tenant rows reference, "+
							"and continuing would leave configuration naming the declared id (a module principal's tenant, say) "+
							"matching no organization here. Reseed against an empty store to adopt the declared id",
						org.Name, org.ID, existing.Id)
				}
				orgIDs[org.Name] = existing.Id
				w.Info("org already exists, reusing", wool.Field("name", org.Name))
				break
			}
		}

		if _, found := orgIDs[org.Name]; !found {
			// A declared id makes the tenant quotable in committed
			// configuration; without one every reseed mints a fresh uuid.
			orgID := org.ID
			if orgID != "" {
				var taken bool
				if err := service.Store().WithControlPlane(ctx, func(ctx context.Context) error {
					var checkErr error
					taken, checkErr = service.Store().OrganizationIDExists(ctx, orgID)
					return checkErr
				}); err != nil {
					return nil, w.Wrapf(err, "cannot check the declared id of fixture organization %s", org.Name)
				}
				if taken {
					// Falling back to a fresh uuid cannot work here. The
					// organization holding the declared id is almost always
					// this same fixture organization, seen from an owner who
					// is no longer one of its members (the lookup above is
					// membership-scoped) — so a "fallback" would insert a
					// second organization with the same name, and
					// idx_organizations_slug is UNIQUE on LOWER(slug) across
					// the whole table. The insert would fail anyway, and the
					// operator would get an opaque duplicate-key error instead
					// of this one. Where the insert *would* succeed — the
					// holder was renamed, so its slug differs — the outcome is
					// worse than an error: a grant naming the declared id
					// silently resolves to the renamed organization rather
					// than to this fixture's. Refuse in both cases.
					return nil, fmt.Errorf(
						"fixture organization %q declares id %s, which another organization in this database already holds: "+
							"the declared id cannot be honoured, and seeding a second organization of the same name would "+
							"collide on the unique organization slug. Reseed against an empty store, or give this "+
							"organization an id no other organization holds",
						org.Name, orgID)
				}
			}
			orgResp, err := service.CreateFixtureOrganization(ctx, ownerID, &gen.CreateOrganizationRequest{Name: org.Name}, orgID)
			if err != nil {
				// The primary key, not the check above, is what actually
				// guarantees the declared id is unique: the two run in
				// separate transactions, so a concurrent seeder can claim the
				// id in between and this insert is where that surfaces — as an
				// organizations_pkey violation from the driver. Name the
				// declared id so that error is readable without a stack trace.
				if orgID != "" {
					return nil, w.Wrapf(err, "cannot create fixture organization %s with declared id %s (another writer may have claimed it)", org.Name, orgID)
				}
				return nil, w.Wrapf(err, "cannot create fixture organization %s", org.Name)
			}
			orgIDs[org.Name] = orgResp.GetOrganization().GetId()
			w.Info("seeded org", wool.Field("name", org.Name), wool.Field("id", orgIDs[org.Name]))
		}

		orgID := orgIDs[org.Name]
		for _, m := range org.Members {
			memberID, ok := userIDs[m.Email]
			if !ok {
				return nil, fmt.Errorf("organization %q member %q was not seeded", org.Name, m.Email)
			}
			if err := service.ConvergeFixtureOrgMember(ctx, &gen.AddOrgMemberRequest{
				OrgId:  orgID,
				UserId: memberID,
				Role:   orgRoleFromString(m.Role, w),
			}); err != nil {
				return nil, w.Wrapf(err, "cannot add fixture organization member %s", m.Email)
			}
		}
	}
	return orgIDs, nil
}

// seedTeams creates teams from the fixture, idempotently, and answers each
// seeded team's id by fixtureScopedKey(org, name).
func seedTeams(ctx context.Context, w *wool.Wool, service *business.Service, teams []fixtureTeam, orgIDs, userIDs map[string]string) map[string]string {
	ids := map[string]string{}
	for _, team := range teams {
		orgID, ok := orgIDs[team.Org]
		if !ok {
			w.Warn("team org not found, skipping", wool.Field("org", team.Org))
			continue
		}
		teamID := ""
		var existingTeams []*gen.Team
		if err := service.Store().WithControlPlane(ctx, func(ctx context.Context) error {
			var listErr error
			existingTeams, listErr = service.Store().ListTeams(ctx, orgID, "")
			return listErr
		}); err != nil {
			w.Warn("cannot list fixture teams", wool.Field("name", team.Name), wool.Field("error", err.Error()))
			continue
		}
		for _, existing := range existingTeams {
			if existing.Name == team.Name {
				teamID = existing.Id
				w.Info("team already exists, reusing", wool.Field("name", team.Name))
				break
			}
		}
		if teamID == "" {
			teamResp, err := service.CreateTeam(ctx, "seed", &gen.CreateTeamRequest{OrgId: orgID, Name: team.Name})
			if err != nil {
				w.Warn("cannot create team, skipping", wool.Field("name", team.Name), wool.Field("error", err.Error()))
				continue
			}
			teamID = teamResp.GetTeam().GetId()
			w.Info("seeded team", wool.Field("name", team.Name))
		}
		ids[fixtureScopedKey(team.Org, team.Name)] = teamID

		for _, email := range team.Members {
			memberID, ok := userIDs[email]
			if !ok {
				w.Warn("team member not found", wool.Field("email", email))
				continue
			}
			// Bootstrap seeding carries no tenant context, so the org-scoped
			// team_members RLS policy rejects a bare insert (SQLSTATE 42501).
			// Seed under the audited System bypass — same bootstrap rationale
			// as RegisterUser / GrantPlatformRole above.
			if err := service.Store().WithControlPlane(ctx, func(ctx context.Context) error {
				return service.Store().AddTeamMember(ctx, teamID, memberID, "member")
			}); err != nil {
				w.Warn("cannot add team member", wool.Field("email", email), wool.Field("error", err.Error()))
			}
		}
	}
	return ids
}

func fixtureScopedKey(org, value string) string {
	return org + "\x00" + value
}

func seedAgents(
	ctx context.Context,
	w *wool.Wool,
	service *business.Service,
	agents []fixtureAgent,
	orgIDs, userIDs map[string]string,
) (map[string]string, error) {
	agentIDs := make(map[string]string, len(agents))
	for _, agent := range agents {
		orgID, ok := orgIDs[agent.Org]
		if !ok {
			return nil, fmt.Errorf("agent %q references unknown organization %q", agent.AgentIdentifier, agent.Org)
		}
		creatorID, ok := userIDs[agent.CreatedBy]
		if !ok {
			return nil, fmt.Errorf("agent %q references unknown creator %q", agent.AgentIdentifier, agent.CreatedBy)
		}
		principal, err := service.CreateAgentPrincipal(ctx, business.CreateAgentRequest{
			OrgID:           orgID,
			AgentIdentifier: agent.AgentIdentifier,
			DisplayName:     agent.DisplayName,
			CreatedBy:       creatorID,
		})
		if err != nil {
			return nil, w.Wrapf(err, "cannot seed agent %s", agent.AgentIdentifier)
		}
		agentIDs[fixtureScopedKey(agent.Org, agent.AgentIdentifier)] = principal.ID
		w.Info("seeded or reused agent principal",
			wool.Field("org", agent.Org),
			wool.Field("agent_identifier", agent.AgentIdentifier))
	}
	return agentIDs, nil
}

func seedRoles(
	ctx context.Context,
	w *wool.Wool,
	service *business.Service,
	roles []fixtureRole,
	orgIDs, orgOwnerIDs map[string]string,
) (map[string]string, error) {
	roleIDs := make(map[string]string, len(roles))
	for _, fixtureRole := range roles {
		orgID, ok := orgIDs[fixtureRole.Org]
		if !ok {
			return nil, fmt.Errorf("role %q references unknown organization %q", fixtureRole.Name, fixtureRole.Org)
		}
		ownerID, ok := orgOwnerIDs[fixtureRole.Org]
		if !ok {
			return nil, fmt.Errorf("role %q cannot resolve an organization owner", fixtureRole.Name)
		}

		var existingRoles []*gen.Role
		if err := service.Store().WithOrgTx(ctx, orgID, func(ctx context.Context) error {
			var listErr error
			existingRoles, listErr = service.Store().ListRoles(ctx, orgID)
			return listErr
		}); err != nil {
			return nil, w.Wrapf(err, "cannot list fixture roles for %s", fixtureRole.Org)
		}
		var existing *gen.Role
		for _, role := range existingRoles {
			if role.OrgId == orgID && role.Name == fixtureRole.Name {
				existing = role
				break
			}
		}
		permissions := make([]*gen.Permission, 0, len(fixtureRole.Permissions))
		for _, permission := range fixtureRole.Permissions {
			permissions = append(permissions, &gen.Permission{
				Resource: permission.Resource,
				Action:   permission.Action,
			})
		}
		if existing != nil {
			if !sameFixturePermissions(existing.Permissions, permissions) {
				return nil, fmt.Errorf(
					"fixture role %q in %q exists with different permissions",
					fixtureRole.Name,
					fixtureRole.Org,
				)
			}
			roleIDs[fixtureScopedKey(fixtureRole.Org, fixtureRole.Name)] = existing.Id
			w.Info("role already exists, reusing",
				wool.Field("org", fixtureRole.Org),
				wool.Field("name", fixtureRole.Name))
			continue
		}
		response, err := service.CreateRole(ctx, ownerID, &gen.CreateRoleRequest{
			OrgId:       orgID,
			Name:        fixtureRole.Name,
			Description: fixtureRole.Description,
			Permissions: permissions,
		})
		if err != nil {
			return nil, w.Wrapf(err, "cannot seed role %s", fixtureRole.Name)
		}
		roleIDs[fixtureScopedKey(fixtureRole.Org, fixtureRole.Name)] = response.Role.Id
		w.Info("seeded role", wool.Field("org", fixtureRole.Org), wool.Field("name", fixtureRole.Name))
	}
	return roleIDs, nil
}

func sameFixturePermissions(left, right []*gen.Permission) bool {
	canonical := func(permissions []*gen.Permission) []string {
		values := make([]string, 0, len(permissions))
		for _, permission := range permissions {
			values = append(values, permission.GetResource()+"\x00"+permission.GetAction())
		}
		sort.Strings(values)
		return values
	}
	leftValues := canonical(left)
	rightValues := canonical(right)
	if len(leftValues) != len(rightValues) {
		return false
	}
	for index := range leftValues {
		if leftValues[index] != rightValues[index] {
			return false
		}
	}
	return true
}

func seedRoleAssignments(
	ctx context.Context,
	w *wool.Wool,
	service *business.Service,
	assignments []fixtureRoleAssignment,
	orgIDs, agentIDs, userIDs, roleIDs map[string]string,
) error {
	for _, assignment := range assignments {
		orgID, ok := orgIDs[assignment.Org]
		if !ok {
			return fmt.Errorf("assignment references unknown organization %q", assignment.Org)
		}
		subjectID, ok := agentIDs[fixtureScopedKey(assignment.Org, assignment.AgentIdentifier)]
		if assignment.Email != "" {
			subjectID, ok = userIDs[assignment.Email]
		}
		if !ok {
			return fmt.Errorf("assignment references unknown subject %q in %q", assignment.subject(), assignment.Org)
		}
		roleID, ok := roleIDs[fixtureScopedKey(assignment.Org, assignment.Role)]
		if !ok {
			return fmt.Errorf("assignment references unknown role %q in %q", assignment.Role, assignment.Org)
		}

		var existing []*gen.RoleAssignment
		if err := service.Store().WithOrgTx(ctx, orgID, func(ctx context.Context) error {
			var listErr error
			existing, listErr = service.Store().ListRoleAssignments(
				ctx,
				orgID,
				subjectID,
				gen.SubjectKind_SUBJECT_KIND_PRINCIPAL,
			)
			return listErr
		}); err != nil {
			return w.Wrapf(err, "cannot list fixture role assignments")
		}
		found := false
		for _, current := range existing {
			if current.RoleId == roleID && current.Scope == assignment.Scope {
				found = true
				break
			}
		}
		if found {
			w.Info("role assignment already exists, reusing",
				wool.Field("org", assignment.Org),
				wool.Field("subject", assignment.subject()),
				wool.Field("role", assignment.Role))
			continue
		}
		if _, err := service.AssignRole(ctx, &gen.AssignRoleRequest{
			SubjectId:   subjectID,
			SubjectKind: gen.SubjectKind_SUBJECT_KIND_PRINCIPAL,
			RoleId:      roleID,
			OrgId:       orgID,
			Scope:       assignment.Scope,
		}); err != nil {
			return w.Wrapf(err, "cannot assign fixture role %s", assignment.Role)
		}
		w.Info("seeded role assignment",
			wool.Field("org", assignment.Org),
			wool.Field("subject", assignment.subject()),
			wool.Field("role", assignment.Role))
	}
	return nil
}

func seedCollections(ctx context.Context, service *business.Service, collections []fixtureCollection, orgIDs, owners, users, roles map[string]string) error {
	for _, collection := range collections {
		orgID, actorID, roleID := orgIDs[collection.Org], owners[collection.Org], roles[fixtureScopedKey(collection.Org, collection.Role)]
		if orgID == "" || actorID == "" || roleID == "" || strings.TrimSpace(collection.Label) == "" {
			return fmt.Errorf("collection %q requires a known organization, owner, role, and label", collection.Label)
		}
		for _, reader := range collection.Readers {
			if users[reader] == "" {
				return fmt.Errorf("collection %q references unknown reader %q", collection.Label, reader)
			}
		}
		var scopePath, pageToken string
		for {
			page, err := service.ListCollectionAccess(ctx, &gen.ListCollectionAccessRequest{OrgId: orgID, PageToken: pageToken})
			if err != nil {
				return err
			}
			for _, existing := range page.Collections {
				if existing.Node.Label == collection.Label {
					scopePath = existing.Node.ScopePath
					break
				}
			}
			if scopePath != "" || page.NextPageToken == "" {
				break
			}
			pageToken = page.NextPageToken
		}
		if scopePath == "" {
			scopePath = strings.ReplaceAll(business.NewIDString(), "-", "_")
			if _, err := service.RegisterScopeNode(ctx, actorID, &gen.RegisterScopeNodeRequest{OrgId: orgID, ScopePath: scopePath, Kind: business.ScopeNodeKindCollection, Label: collection.Label}); err != nil {
				return err
			}
		}
		for _, reader := range collection.Readers {
			if _, err := service.GrantScope(ctx, actorID, &gen.GrantScopeRequest{OrgId: orgID, ScopePath: scopePath, RoleId: roleID, SubjectId: users[reader], SubjectKind: gen.SubjectKind_SUBJECT_KIND_PRINCIPAL}); err != nil {
				return err
			}
		}
	}
	return nil
}

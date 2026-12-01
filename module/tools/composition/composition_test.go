package composition

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/codefly-dev/agents/modules/saas-starter/module/tools/modulepackage"
	corecomposition "github.com/codefly-dev/core/composition"
)

func TestGenerateConsumesCoreInputAndPublishesCompleteCatalog(t *testing.T) {
	fixture := newCoreCompositionFixture(t)
	if err := Generate(Options{ModuleRoot: findModuleRoot(t), InputPath: fixture.inputPath}); err != nil {
		t.Fatal(err)
	}

	if err := corecomposition.WriteCanonicalArchive(fixture.projection, io.Discard); err != nil {
		t.Fatalf("Core cannot promote the generated SaaS projection: %v", err)
	}

	expected, err := corecomposition.LoadContributionInputs(fixture.consumerRoot, fixture.descriptor)
	if err != nil {
		t.Fatal(err)
	}
	catalog, err := corecomposition.LoadCatalog(fixture.projection)
	if err != nil {
		t.Fatalf("Core could not load generated catalog: %v", err)
	}
	if err := corecomposition.ValidateCatalog(catalog, expected); err != nil {
		t.Fatalf("Core rejected generated catalog: %v", err)
	}
	for _, claim := range []corecomposition.Claim{
		{Kind: corecomposition.CollisionPackage, Key: "@example/reference-frontend"},
		{Kind: corecomposition.CollisionRoute, Key: "plugin/reference-product"},
		{Kind: corecomposition.CollisionSettingsField, Key: "reference_settings"},
		{Kind: corecomposition.CollisionPermission, Key: "reference.console:read"},
		{Kind: corecomposition.CollisionTopology, Key: "fixture/reference-local"},
	} {
		if !catalogHasClaim(catalog, claim.Kind, claim.Key) {
			t.Errorf("catalog does not claim %s %q", claim.Kind, claim.Key)
		}
	}

	packageJSON := string(readOutput(t, fixture.projection, "services/frontend/code/package.json"))
	if !strings.Contains(packageJSON, `"@example/reference-frontend": "1.0.0"`) {
		t.Fatalf("frontend dependency was not installed in the real package graph:\n%s", packageJSON)
	}
	lock := string(readOutput(t, fixture.projection, "services/frontend/code/package-lock.json"))
	if !strings.Contains(lock, `"node_modules/@example/reference-frontend"`) {
		t.Fatalf("frontend package lock does not install contribution:\n%s", lock)
	}
	frontend := string(readOutput(t, fixture.projection, FrontendOutput))
	if !strings.Contains(frontend, `from "@example/reference-frontend"`) || !strings.Contains(frontend, `plugin: "reference-product"`) {
		t.Fatalf("frontend contribution was not wired into runtime source:\n%s", frontend)
	}
	settings := string(readOutput(t, fixture.projection, SettingsProtoOutput))
	if !strings.Contains(settings, `import "contributed/contributions/settings/reference.proto";`) || !strings.Contains(settings, "example.settings.v1.ReferenceSettings reference_settings = ") {
		t.Fatalf("settings contribution was not wired into composed protobuf:\n%s", settings)
	}
	if _, err := os.Stat(filepath.Join(fixture.projection, "services/accounts/proto/contributed/contributions/settings/reference.proto")); err != nil {
		t.Fatalf("settings source was not staged for protobuf compilation: %v", err)
	}
	settingsPython := string(readOutput(t, fixture.projection, SettingsPythonOutput))
	if !strings.Contains(settingsPython, "SETTINGS_FIELDS = (") || !strings.Contains(settingsPython, `"name": "reference_settings", "number": `) || !strings.Contains(settingsPython, `"message": "example.settings.v1.ReferenceSettings"`) {
		t.Fatalf("settings contribution was not wired into the Python field catalog:\n%s", settingsPython)
	}
	command := exec.Command("buf", "build")
	command.Dir = filepath.Join(fixture.projection, "services/accounts/proto")
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("staged composed settings do not compile: %v: %s", err, output)
	}
	permissionGo := string(readOutput(t, fixture.projection, PermissionGoOutput))
	if !strings.Contains(permissionGo, `Name: "reference.console:read"`) {
		t.Fatalf("permission contribution was not emitted for Accounts runtime:\n%s", permissionGo)
	}
	roles := readOutput(t, fixture.projection, RolesOutput)
	if !bytes.Contains(roles, []byte(`"name": "reference:catalog"`)) || !bytes.Contains(roles, []byte(`"scope": "reference"`)) || !bytes.Contains(roles, []byte(`"resource": "reference.console"`)) {
		t.Fatalf("permission contribution was not bridged into the deploy-time role catalog:\n%s", roles)
	}
	if err := assertImporterConsumable(roles); err != nil {
		t.Fatalf("generated role catalog is not importer-consumable: %v\n%s", err, roles)
	}
	fixtureBody := readOutput(t, fixture.projection, "fixtures/reference-local.yaml")
	if !bytes.Contains(fixtureBody, []byte("users:")) {
		t.Fatalf("fixture contribution was not staged as selectable runtime YAML:\n%s", fixtureBody)
	}
}

// An actual branch-aware CLI may be supplied by the coordinated local build.
// The regular generator test covers the immutable archive independently.
func TestLocalSourceCLIProducesAnInstallableCanonicalProjection(t *testing.T) {
	binary := os.Getenv("CODEFLY_TEST_COMPOSITION_LOCAL_SOURCE_CLI")
	if binary == "" {
		t.Skip("set CODEFLY_TEST_COMPOSITION_LOCAL_SOURCE_CLI to the branch-aware CLI")
	}
	fixture := newCoreCompositionFixture(t)
	root := filepath.Dir(fixture.consumerRoot)
	candidate := filepath.Join(root, ".candidate-source")
	if err := os.Rename(fixture.projection, candidate); err != nil {
		t.Fatal(err)
	}
	fixture.projection = candidate
	fixture.inputPath = filepath.Join(candidate, filepath.FromSlash(corecomposition.CompositionInputName))
	writeCoreInput(t, fixture)
	var input corecomposition.CompositionInput
	if err := json.Unmarshal(readOutput(t, candidate, corecomposition.CompositionInputName), &input); err != nil {
		t.Fatal(err)
	}
	input.Namespace = &corecomposition.Namespace{ProjectionDir: filepath.Join(root, "promoted")}
	data, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, fixture.inputPath, string(data))

	// The generator sees the base kit and the contributed kit in different
	// branch checkouts, exactly as it does in a local development collection.
	base := filepath.Join(root, "base")
	writeFile(t, filepath.Join(base, "package.json"), `{"name":"@example/base-workspace","version":"1.0.0","files":["index.js"]}`)
	writeFile(t, filepath.Join(base, "index.js"), "module.exports = 'base';")
	for _, dir := range []string{fixture.consumerRoot, base} {
		for _, args := range [][]string{
			{"init", "-q", "-b", "topic"},
			{"remote", "add", "origin", "https://github.com/example/" + filepath.Base(dir) + ".git"},
			{"add", "."},
			{"-c", "user.name=Fixture", "-c", "user.email=fixture@example.org", "-c", "commit.gpgsign=false", "commit", "-qm", "source"},
		} {
			cmd := exec.CommandContext(t.Context(), "git", args...)
			cmd.Dir = dir
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("git: %v: %s", err, out)
			}
		}
	}
	writeFile(t, filepath.Join(fixture.consumerRoot, "contributions/frontend/index.js"), "export const referenceFrontendPlugin = 'edited locally';")
	t.Setenv("CODEFLY_LOCAL_SOURCE_ROOT", root)
	t.Setenv("CODEFLY_LOCAL_SOURCE_BRANCH", "topic")
	t.Setenv("CODEFLY_BINARY", binary)
	t.Setenv("CODEFLY_COMPOSITION_INPUT", fixture.inputPath)
	t.Setenv("CODEFLY_COMPOSITION_PROJECTION", candidate)
	t.Setenv("npm_config_offline", "true")
	if err := Generate(Options{ModuleRoot: findModuleRoot(t), InputPath: fixture.inputPath}); err != nil {
		t.Fatal(err)
	}
	archive, _, err := corecomposition.CanonicalArchive(candidate)
	if err != nil {
		t.Fatal(err)
	}
	runtimeCopy := t.TempDir()
	if err := corecomposition.ExtractArchive(t.Context(), archive, runtimeCopy); err != nil {
		t.Fatal(err)
	}
	project := filepath.Join(runtimeCopy, "services/frontend/code")
	cmd := exec.CommandContext(t.Context(), "npm", "ci", "--offline", "--ignore-scripts", "--no-fund", "--no-audit")
	cmd.Dir = project
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("install generated graph: %v: %s", err, out)
	}
	if actual := string(readOutput(t, project, "node_modules/@example/reference-frontend/index.js")); !strings.Contains(actual, "edited locally") {
		t.Fatalf("generated graph lost the local edit: %s", actual)
	}
}

func TestGenerateIsDeterministicAcrossCleanInstallUninstallAndReinstall(t *testing.T) {
	first := newCoreCompositionFixture(t)
	if err := Generate(Options{ModuleRoot: findModuleRoot(t), InputPath: first.inputPath}); err != nil {
		t.Fatal(err)
	}
	second := newCoreCompositionFixture(t)
	if err := Generate(Options{ModuleRoot: findModuleRoot(t), InputPath: second.inputPath}); err != nil {
		t.Fatal(err)
	}
	assertSameOutputs(t, first.projection, second.projection)

	installedContributions := first.descriptor.Contributions
	installedBindings := first.descriptor.Bindings
	first.descriptor.Contributions = corecomposition.Contributions{}
	first.descriptor.Bindings = nil
	writeCoreInput(t, first)
	if err := Generate(Options{ModuleRoot: findModuleRoot(t), InputPath: first.inputPath}); err != nil {
		t.Fatal(err)
	}
	catalog, err := corecomposition.LoadCatalog(first.projection)
	if err != nil {
		t.Fatal(err)
	}
	if len(catalog.Inputs) != 0 || len(catalog.Claims) != 0 || len(catalog.Dependencies) != 0 {
		t.Fatalf("uninstall catalog still contains contributions: %+v", catalog)
	}
	if body := string(readOutput(t, first.projection, FrontendInstallOutput)); !strings.Contains(body, `"dependencies": {}`) {
		t.Fatalf("uninstall left generated frontend dependencies:\n%s", body)
	}
	if body := string(readOutput(t, first.projection, "services/frontend/code/package.json")); strings.Contains(body, "@example/reference-frontend") {
		t.Fatalf("uninstall left contribution in frontend package graph:\n%s", body)
	}
	if body := string(readOutput(t, first.projection, "services/frontend/code/package-lock.json")); strings.Contains(body, "node_modules/@example/reference-frontend") {
		t.Fatalf("uninstall left contribution in frontend package lock:\n%s", body)
	}
	for _, stale := range []string{
		"fixtures/reference-local.yaml",
		"services/accounts/proto/contributed/contributions/settings/reference.proto",
		"services/frontend/code/packages/" + frontendWorkspaceName("@example/reference-frontend"),
	} {
		if _, err := os.Lstat(filepath.Join(first.projection, filepath.FromSlash(stale))); !os.IsNotExist(err) {
			t.Errorf("uninstall left staged contribution %q: %v", stale, err)
		}
	}
	if _, err := os.Stat(filepath.Join(first.projection, "services/frontend/code/packages/codefly-contributed-base/package.json")); err != nil {
		t.Fatalf("uninstall removed a base-owned workspace with a generated-looking name: %v", err)
	}

	first.descriptor.Contributions = installedContributions
	first.descriptor.Bindings = installedBindings
	writeCoreInput(t, first)
	if err := Generate(Options{ModuleRoot: findModuleRoot(t), InputPath: first.inputPath}); err != nil {
		t.Fatal(err)
	}
	assertSameOutputs(t, first.projection, second.projection)
}

func TestGenerateRejectsBaseClaimsBeforeChangingProjection(t *testing.T) {
	tests := map[string]func(*coreCompositionFixture){
		"frontend package": func(f *coreCompositionFixture) {
			writeFile(t, filepath.Join(f.consumerRoot, "contributions/frontend/package.json"), `{"name":"next","version":"1.0.0","codefly":{"frontendPlugin":"external"}}`+"\n")
		},
		"frontend plugin": func(f *coreCompositionFixture) {
			writeFile(t, filepath.Join(f.consumerRoot, "contributions/frontend/package.json"), `{"name":"@example/external","version":"1.0.0","codefly":{"frontendPlugin":"audit"}}`+"\n")
		},
		"fixture": func(f *coreCompositionFixture) {
			oldPath := filepath.Join(f.consumerRoot, "contributions/fixtures/reference-local.yml")
			newPath := filepath.Join(f.consumerRoot, "contributions/fixtures/dev-admin.yml")
			if err := os.Rename(oldPath, newPath); err != nil {
				t.Fatal(err)
			}
			f.descriptor.Contributions.Fixtures[0].Path = "contributions/fixtures/dev-admin.yml"
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			fixture := newCoreCompositionFixture(t)
			mutate(fixture)
			writeCoreInput(t, fixture)
			marker := filepath.Join(fixture.projection, "unchanged")
			writeFile(t, marker, "sentinel\n")
			err := Generate(Options{ModuleRoot: findModuleRoot(t), InputPath: fixture.inputPath})
			if err == nil || (!strings.Contains(err.Error(), "duplicated") && !strings.Contains(err.Error(), "reserved")) {
				t.Fatalf("Generate() error = %v, want base-claim collision", err)
			}
			if body, readErr := os.ReadFile(marker); readErr != nil || string(body) != "sentinel\n" {
				t.Fatalf("failed validation changed projection before returning: %q, %v", body, readErr)
			}
		})
	}
}

func TestGenerateRejectsUnknownCoreInputFields(t *testing.T) {
	fixture := newCoreCompositionFixture(t)
	body := readOutput(t, filepath.Dir(filepath.Dir(fixture.inputPath)), corecomposition.CompositionInputName)
	body = bytes.Replace(body, []byte("\n}"), []byte(",\n  \"unrecognized\": true\n}"), 1)
	if err := os.WriteFile(fixture.inputPath, body, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := Generate(Options{ModuleRoot: findModuleRoot(t), InputPath: fixture.inputPath}); err == nil || !strings.Contains(err.Error(), "unrecognized") {
		t.Fatalf("Generate() error = %v, want strict Core input rejection", err)
	}
}

func TestRoleCatalogFromContributionsBridgesPermissionsDeterministically(t *testing.T) {
	catalog := roleCatalogFromContributions([]PermissionsContribution{
		{Namespace: "beta", Permissions: []Permission{
			{Name: "beta.reports:write", Resource: "beta.reports", Action: "write"},
			{Name: "beta.reports:read", Resource: "beta.reports", Action: "read"},
		}},
		{Namespace: "alpha", Permissions: []Permission{
			{Name: "alpha.console:read", Resource: "alpha.console", Action: "read"},
		}},
	})
	if catalog.Version != 1 {
		t.Fatalf("version = %d, want 1", catalog.Version)
	}
	names := []string{catalog.Roles[0].Name, catalog.Roles[1].Name}
	if !reflect.DeepEqual(names, []string{"alpha:catalog", "beta:catalog"}) {
		t.Fatalf("roles must be one per namespace, sorted by name: %v", names)
	}
	if catalog.Roles[0].Scope != "alpha" || catalog.Roles[1].Scope != "beta" {
		t.Fatalf("each role's scope must be its namespace: %q, %q", catalog.Roles[0].Scope, catalog.Roles[1].Scope)
	}
	wantBeta := []roleGrant{{Resource: "beta.reports", Action: "read"}, {Resource: "beta.reports", Action: "write"}}
	if !reflect.DeepEqual(catalog.Roles[1].Permissions, wantBeta) {
		t.Fatalf("grants must be canonically sorted regardless of source order: %+v", catalog.Roles[1].Permissions)
	}
}

func TestRoleCatalogFromContributionsEmitsEmptyRoleArray(t *testing.T) {
	body, err := marshalJSON(roleCatalogFromContributions(nil))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(body, []byte(`"roles": []`)) {
		t.Fatalf("a module with no contributions must emit an empty role array, not null:\n%s", body)
	}
	if err := assertImporterConsumable(body); err != nil {
		t.Fatalf("empty role catalog is not importer-consumable: %v", err)
	}
}

// importerCatalog mirrors the exact JSON shape accounts' rolecatalog.Catalog
// accepts. Decoding a generated document into it with DisallowUnknownFields
// proves the composed catalog is consumable by role-catalog-import without a
// cross-module import of the accounts code.
type importerCatalog struct {
	Version uint32 `json:"version"`
	Roles   []struct {
		Name        string `json:"name"`
		Description string `json:"description"`
		Scope       string `json:"scope"`
		Permissions []struct {
			Resource string `json:"resource"`
			Action   string `json:"action"`
		} `json:"permissions"`
	} `json:"roles"`
}

func assertImporterConsumable(document []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(document))
	decoder.DisallowUnknownFields()
	var catalog importerCatalog
	if err := decoder.Decode(&catalog); err != nil {
		return err
	}
	if catalog.Version != 1 {
		return fmt.Errorf("unsupported catalog version %d", catalog.Version)
	}
	return nil
}

type coreCompositionFixture struct {
	consumerRoot string
	projection   string
	inputPath    string
	descriptor   *corecomposition.Descriptor
}

func newCoreCompositionFixture(t *testing.T) *coreCompositionFixture {
	t.Helper()
	root := t.TempDir()
	consumer := filepath.Join(root, "consumer")
	projection := filepath.Join(root, "projection")
	if err := os.MkdirAll(filepath.Join(projection, "services/frontend/code/packages"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(projection, "services/frontend/code/packages/codefly-contributed-base/package.json"), `{"name":"@example/base-workspace","version":"1.0.0"}`+"\n")
	writeFile(t, filepath.Join(projection, "services/frontend/code/package.json"), `{
  "name": "projection",
  "version": "1.0.0",
  "private": true,
	"workspaces": ["packages/*"],
  "dependencies": {}
}`+"\n")
	writeFile(t, filepath.Join(projection, "services/accounts/proto/buf.yaml"), "version: v2\nmodules:\n  - path: .\n")
	writeFile(t, filepath.Join(consumer, "contributions/frontend/package.json"), `{
  "name": "@example/reference-frontend",
  "version": "1.0.0",
  "codefly": {"frontendPlugin": "reference-product"}
}`+"\n")
	writeFile(t, filepath.Join(consumer, "contributions/frontend/index.js"), "export const referenceFrontendPlugin = {};\n")
	writeFile(t, filepath.Join(consumer, "contributions/settings/reference.proto"), `syntax = "proto3";
package example.settings.v1;
message ReferenceSettings { string theme = 1; }
`)
	writeFile(t, filepath.Join(consumer, "contributions/permissions/reference.yaml"), `schema: codefly/saas/permissions-contribution/v1
namespace: reference
permissions:
  - {name: "reference.console:read", resource: reference.console, action: read}
`)
	writeFile(t, filepath.Join(consumer, "contributions/fixtures/reference-local.yml"), "users: []\n")
	descriptor := &corecomposition.Descriptor{
		Kind: corecomposition.DescriptorKind,
		Name: "reference-product",
		Base: corecomposition.Base{ID: "codefly/saas-starter", Version: ">=0.1.0 <1.0.0"},
		Contributions: corecomposition.Contributions{
			Frontend:    []corecomposition.FrontendContribution{{Path: "contributions/frontend", Export: "referenceFrontendPlugin"}},
			Settings:    []corecomposition.SettingsContribution{{Path: "contributions/settings/reference.proto", Message: "example.settings.v1.ReferenceSettings"}},
			Permissions: []corecomposition.PathContribution{{Path: "contributions/permissions/reference.yaml"}},
			Fixtures:    []corecomposition.PathContribution{{Path: "contributions/fixtures/reference-local.yml"}},
		},
		Bindings: []corecomposition.Binding{{
			Plugin: "reference-product", Alias: "api",
			Target: corecomposition.BindingTarget{Module: "reference", Service: "api"},
		}},
	}
	fixture := &coreCompositionFixture{
		consumerRoot: consumer,
		projection:   projection,
		inputPath:    filepath.Join(projection, filepath.FromSlash(corecomposition.CompositionInputName)),
		descriptor:   descriptor,
	}
	writeCoreInput(t, fixture)
	return fixture
}

func writeCoreInput(t *testing.T, fixture *coreCompositionFixture) {
	t.Helper()
	// The input names the package release it was made for, which the generator
	// holds to the package it runs inside: the version is the manifest's, not a
	// literal that every release would have to chase.
	manifest, err := corecomposition.LoadPackageManifest(findModuleRoot(t))
	if err != nil {
		t.Fatalf("load package manifest: %v", err)
	}
	input := corecomposition.CompositionInput{
		Schema:       "codefly/composition-input/v1",
		Module:       fixture.descriptor.Name,
		Package:      "codefly/saas-starter",
		Version:      manifest.Version,
		ConsumerRoot: fixture.consumerRoot,
		Projection:   fixture.projection,
		Contracts: map[string]string{
			corecomposition.ContractComposition:    "2.0.0",
			corecomposition.ContractFrontendPlugin: "1.0.0",
			corecomposition.ContractSettings:       "1.0.0",
			corecomposition.ContractPermissions:    "1.0.0",
			corecomposition.ContractFixtures:       "1.0.0",
		},
		Descriptor: fixture.descriptor,
	}
	body, err := json.MarshalIndent(input, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, fixture.inputPath, string(append(body, '\n')))
}

func catalogHasClaim(catalog *corecomposition.Catalog, kind corecomposition.CollisionKind, key string) bool {
	for _, claim := range catalog.Claims {
		if claim.Kind == kind && claim.Key == key {
			return true
		}
	}
	return false
}

func writeFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func readOutput(t *testing.T, root, relative string) []byte {
	t.Helper()
	body, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(relative)))
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func assertSameOutputs(t *testing.T, left, right string) {
	t.Helper()
	for _, output := range []string{
		FrontendOutput,
		FrontendInstallOutput,
		SettingsProtoOutput,
		SettingsGoOutput,
		SettingsTypeScriptOut,
		SettingsPythonOutput,
		PermissionsOutput,
		PermissionGoOutput,
		FixturesOutput,
		TopologyBindingsOutput,
		CompositionCatalogOut,
	} {
		leftBody := readOutput(t, left, output)
		rightBody := readOutput(t, right, output)
		if output == CompositionCatalogOut {
			var leftCatalog, rightCatalog corecomposition.Catalog
			if err := json.Unmarshal(leftBody, &leftCatalog); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(rightBody, &rightCatalog); err != nil {
				t.Fatal(err)
			}
			for index := range leftCatalog.Inputs {
				leftCatalog.Inputs[index].Path = filepath.Base(leftCatalog.Inputs[index].Path)
				rightCatalog.Inputs[index].Path = filepath.Base(rightCatalog.Inputs[index].Path)
			}
			leftBody, _ = json.Marshal(leftCatalog)
			rightBody, _ = json.Marshal(rightCatalog)
		}
		if !bytes.Equal(leftBody, rightBody) {
			t.Errorf("composition output %s is not deterministic", output)
		}
	}
}

func findModuleRoot(t *testing.T) string {
	t.Helper()
	directory, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		candidate := filepath.Clean(filepath.Join(directory, "..", ".."))
		if _, err := os.Stat(filepath.Join(candidate, modulepackage.ManifestName)); err == nil {
			return candidate
		}
		parent := filepath.Dir(directory)
		if parent == directory {
			t.Fatal("module root not found")
		}
		directory = parent
	}
}

// --- Settings scope (user | org) ---

func scopedSettingsContribution(namespace, message, field string, number int, scope string) SettingsContribution {
	return SettingsContribution{
		Schema:      "codefly/saas/settings-contribution/v1",
		Namespace:   namespace,
		ProtoImport: "contributed/" + namespace + "/v1/settings.proto",
		Message:     message,
		Field:       SettingsField{Name: field, Number: number},
		FieldRange:  NumericRange{Start: number, End: number},
		Scope:       scope,
		Owner:       namespace,
	}
}

func TestRenderPartitionsSettingsByScope(t *testing.T) {
	settings := []SettingsContribution{
		scopedSettingsContribution("acme", "acme.v1.Widget", "acme_widget", 20000, "user"),
		scopedSettingsContribution("acmeorg", "acmeorg.v1.Retention", "acmeorg_retention", 30000, "org"),
		// An unset scope falls back to the user container.
		scopedSettingsContribution("acme2", "acme2.v1.Toggle", "acme2_toggle", 21000, ""),
	}

	files, err := render(nil, settings, nil, nil, nil)
	if err != nil {
		t.Fatalf("render: %v", err)
	}

	userProto := string(files[SettingsProtoOutput])
	orgProto := string(files[OrgSettingsProtoOutput])
	if !strings.Contains(userProto, "package saas.composed.settings.v1;") {
		t.Fatalf("user proto has wrong package:\n%s", userProto)
	}
	if !strings.Contains(orgProto, "package saas.composed.org_settings.v1;") {
		t.Fatalf("org proto has wrong package:\n%s", orgProto)
	}
	assertScopeContains(t, "user proto", userProto, "acme.v1.Widget acme_widget = 20000;")
	assertScopeContains(t, "user proto", userProto, "acme2.v1.Toggle acme2_toggle = 21000;")
	assertScopeAbsent(t, "user proto", userProto, "acmeorg_retention")
	assertScopeContains(t, "org proto", orgProto, "acmeorg.v1.Retention acmeorg_retention = 30000;")
	assertScopeAbsent(t, "org proto", orgProto, "acme_widget")

	goCatalog := string(files[SettingsGoOutput])
	assertScopeContains(t, "go catalog", goCatalog, "var fields = [...]Field{")
	assertScopeContains(t, "go catalog", goCatalog, "var orgFields = [...]Field{")
	assertScopeContains(t, "go catalog", goCatalog, "func Fields() []Field")
	assertScopeContains(t, "go catalog", goCatalog, "func OrgFields() []Field")
	userSlice, orgSlice, _ := strings.Cut(goCatalog, "var orgFields")
	assertScopeAbsent(t, "go user slice", userSlice, "acmeorg_retention")
	assertScopeContains(t, "go org slice", orgSlice, "acmeorg_retention")

	userTS := string(files[SettingsTypeScriptOut])
	orgTS := string(files[OrgSettingsTypeScriptOut])
	assertScopeContains(t, "user TS", userTS, "export const SETTINGS_FIELDS")
	assertScopeContains(t, "user TS", userTS, "acme_widget")
	assertScopeAbsent(t, "user TS", userTS, "acmeorg_retention")
	assertScopeContains(t, "org TS", orgTS, "export const ORG_SETTINGS_FIELDS")
	assertScopeContains(t, "org TS", orgTS, "acmeorg_retention")
}

func TestValidateRejectsUnknownSettingsScope(t *testing.T) {
	settings := []SettingsContribution{
		scopedSettingsContribution("acme", "acme.v1.Widget", "acme_widget", 20000, "team"),
	}
	err := validate(nil, settings, nil, nil, nil, modulepackage.Manifest{})
	if err == nil || !strings.Contains(err.Error(), "invalid scope") {
		t.Fatalf("expected invalid-scope error, got %v", err)
	}
}

func TestValidateAcceptsOrgScope(t *testing.T) {
	settings := []SettingsContribution{
		scopedSettingsContribution("acme", "acme.v1.Widget", "acme_widget", 20000, "user"),
		scopedSettingsContribution("acmeorg", "acmeorg.v1.Retention", "acmeorg_retention", 30000, "org"),
	}
	if err := validate(nil, settings, nil, nil, nil, modulepackage.Manifest{}); err != nil {
		t.Fatalf("validate: %v", err)
	}
}

func TestValidateDetectsCrossScopeFieldNameCollision(t *testing.T) {
	settings := []SettingsContribution{
		scopedSettingsContribution("acme", "acme.v1.Widget", "shared_name", 20000, "user"),
		scopedSettingsContribution("acmeorg", "acmeorg.v1.Retention", "shared_name", 30000, "org"),
	}
	err := validate(nil, settings, nil, nil, nil, modulepackage.Manifest{})
	if err == nil || !strings.Contains(err.Error(), "duplicated") {
		t.Fatalf("expected cross-scope field-name collision, got %v", err)
	}
}

func assertScopeContains(t *testing.T, label, haystack, needle string) {
	t.Helper()
	if !strings.Contains(haystack, needle) {
		t.Fatalf("%s missing %q in:\n%s", label, needle, haystack)
	}
}

func assertScopeAbsent(t *testing.T, label, haystack, needle string) {
	t.Helper()
	if strings.Contains(haystack, needle) {
		t.Fatalf("%s unexpectedly contains %q in:\n%s", label, needle, haystack)
	}
}

func TestPermissionContributionCarriesTheMemberGrantIntoTheGeneratedCatalog(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "permissions.codefly.yaml")
	body := "schema: codefly/saas/permissions-contribution/v1\nnamespace: example\npermissions:\n" +
		"  - {name: example.jobs:list, resource: example.jobs, action: list, members: true}\n" +
		"  - {name: example.jobs:inspect, resource: example.jobs, action: inspect}\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	contributions, err := readDocuments[PermissionsContribution]([]string{path})
	if err != nil {
		t.Fatal(err)
	}
	rendered := renderPermissionsGo(contributions)
	for _, want := range []string{
		`{Name: "example.jobs:inspect", Resource: "example.jobs", Action: "inspect", Members: false}`,
		`{Name: "example.jobs:list", Resource: "example.jobs", Action: "list", Members: true}`,
	} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("generated catalog must carry %s:\n%s", want, rendered)
		}
	}
	// The role catalog is unchanged by the grant: the namespace role still
	// carries the full set, and nothing implies a role for members.
	catalog := roleCatalogFromContributions(contributions)
	if len(catalog.Roles) != 1 || len(catalog.Roles[0].Permissions) != 2 {
		t.Fatalf("role catalog = %+v, want one namespace role with both grants", catalog)
	}
}

func TestPermissionContributionRefusesAMisspelledMemberGrant(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "permissions.codefly.yaml")
	body := "schema: codefly/saas/permissions-contribution/v1\nnamespace: example\npermissions:\n" +
		"  - {name: example.jobs:list, resource: example.jobs, action: list, member: true}\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readDocuments[PermissionsContribution]([]string{path}); err == nil {
		t.Fatal("an unknown key must fail at compose time, not silently grant nothing")
	}
}

func TestLocalSourceFrontendInstallUsesSelectedCLIAndPropagatesFailure(t *testing.T) {
	fixture := newCoreCompositionFixture(t)
	binary := filepath.Join(t.TempDir(), "codefly-test")
	// A failure in local source selection must stop composition before npm can
	// attempt a published install. The selected CLI takes its inputs from Core.
	if err := os.WriteFile(binary, []byte("#!/bin/sh\n[ \"$1\" = local-npm-install ] && [ \"$#\" = 1 ] || exit 2\necho 'missing checkout for frontend-kit' >&2\nexit 1\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CODEFLY_LOCAL_SOURCE_ROOT", fixture.consumerRoot)
	t.Setenv("CODEFLY_LOCAL_SOURCE_BRANCH", "topic")
	t.Setenv("CODEFLY_BINARY", binary)
	err := Generate(Options{ModuleRoot: findModuleRoot(t), InputPath: fixture.inputPath})
	if err == nil || !strings.Contains(err.Error(), "missing checkout for frontend-kit") {
		t.Fatalf("expected local source selection error, got %v", err)
	}
}

package business

import (
	"testing"

	gen "accounts/pkg/gen/saas/accounts/v1"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	solutionhost "github.com/codefly-dev/authority/libraries/solutionhost/go"
	modulecontract "github.com/codefly-dev/core/contracts/module"
	"github.com/codefly-dev/core/sourcestats"
	"github.com/stretchr/testify/require"
)

func TestSourceTotals(t *testing.T) {
	require.Nil(t, sourceTotals(nil))
	require.Nil(t, sourceTotals(&sourcestats.Stats{Schema: sourcestats.SchemaV1}))
	require.NotNil(t, sourceTotals(&sourcestats.Stats{Schema: sourcestats.SchemaV1, Languages: []sourcestats.Language{}}))
	stats := &sourcestats.Stats{Schema: sourcestats.SchemaV1, Languages: []sourcestats.Language{{Language: "go", Handwritten: 11, Generated: 14, Tests: 6}, {Language: "typescript", Handwritten: 10, Tests: 17}}}
	got := sourceTotals(stats)
	require.Equal(t, uint64(21), got.Handwritten)
	require.Equal(t, uint64(14), got.Generated)
	require.Equal(t, uint64(23), got.Tests)
	stats.Languages[0].Tests = -1
	require.Nil(t, sourceTotals(stats))
}

func TestCatalogueSourcesMatchOnlyAppliedRelease(t *testing.T) {
	m := fixtureManifest(t, "files", 3)
	m.Authority = &solutionhost.Authority{Principal: "files", EdgeDependencies: []modulecontract.EdgeDependency{{Module: "model", Presence: "required"}}}
	m.SetSourceStatistics(&sourcestats.Stats{
		Schema:    sourcestats.SchemaV1,
		Languages: []sourcestats.Language{{Language: "go", Handwritten: 123, Tests: 15, Generated: 9}},
	})
	binding := appliedRecordOf(t, m)
	lookup := func(generation uint64) *gen.CatalogueEntry {
		e := &gen.CatalogueEntry{Name: "files", Kind: gen.CatalogueEntryKind_CATALOGUE_ENTRY_KIND_MODULE}
		addCatalogueSources([]*PlatformCatalogueEntry{{Entry: e}}, ModulePrincipalRegistry{"files": {Prefix: "files", PresenceGeneration: generation, PresenceBinding: m.Binding}}, []*SolutionHostBindingRecord{binding})
		return e
	}
	entry := lookup(3)
	a := binding.Applied
	projection := AppliedSources(m.Binding, 3, a.Release, a.Digest, a.Document)
	require.Equal(t, "files", projection.Principal)
	require.Equal(t, entry.Dependencies, projection.Dependencies)
	require.Equal(t, entry.GetBuildSize(), projection.Lines)
	require.Empty(t, AppliedSources(m.Binding, 4, a.Release, a.Digest, a.Document))
	require.Empty(t, AppliedSources(m.Binding, 3, "other", a.Digest, a.Document))
	require.Empty(t, AppliedSources(m.Binding, 3, a.Release, "wrong", a.Document))
	require.Equal(t, []string{"model"}, entry.Dependencies)
	require.Equal(t, m.Release.Identity(), entry.SourceRelease)
	require.NotNil(t, entry.GetBuildSize())
	require.Equal(t, uint64(123), entry.GetBuildSize().GetHandwritten())
	require.Equal(t, uint64(15), entry.GetBuildSize().GetTests())
	require.Equal(t, uint64(9), entry.GetBuildSize().GetGenerated())
	require.Empty(t, lookup(2).Principal)
	binding.Applied.Digest = "wrong"
	require.Empty(t, lookup(3).Principal)
}

func TestDependencyReviewPreservesSharedEdges(t *testing.T) {
	bind := func(to string) domain.Binding { return domain.Binding{Audience: to} }
	deps, err := SolutionInstallationDependencies(authority.ReviewedOffer{
		Module: domain.Module{Principal: "desk", Bindings: map[string]domain.Binding{"a": bind("files"), "b": bind("chat"), "c": bind("files")}},
		Modules: []domain.Module{
			{Principal: "files", Kind: domain.KindModule, Bindings: map[string]domain.Binding{"m": bind("model")}},
			{Principal: "chat", Kind: domain.KindModule, Bindings: map[string]domain.Binding{"m": bind("model")}},
			{Principal: "model", Kind: domain.KindModule, Bindings: map[string]domain.Binding{"c": bind("chat")}},
		}})
	require.NoError(t, err)
	require.Len(t, deps, 3)
	require.Equal(t, []string{"chat", "files"}, deps[2].ReachedFrom)
	require.Equal(t, []string{"desk"}, deps[1].ReachedFrom)
	require.Equal(t, []string{"desk", "model"}, deps[0].ReachedFrom)
}

func TestLegacyManifestHasNoMeasurement(t *testing.T) {
	m := fixtureManifest(t, "files", 3)
	m.Authority = &solutionhost.Authority{Principal: "files"}
	a := appliedRecordOf(t, m).Applied
	projection := AppliedSources(m.Binding, m.Generation, a.Release, a.Digest, a.Document)
	require.Equal(t, "files", projection.Principal)
	require.Nil(t, projection.Lines)
}

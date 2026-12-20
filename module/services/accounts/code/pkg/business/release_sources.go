package business

import (
	"maps"
	"slices"

	gen "accounts/pkg/gen/saas/accounts/v1"

	solutionhost "github.com/codefly-dev/authority/libraries/solutionhost/go"
	"github.com/codefly-dev/core/sourcestats"
)

// Never join a measurement by a friendly name. Its digest, generation and
// release must be those of the applied binding used for this review.
func measurementManifest(row *SolutionHostBindingRecord) *solutionhost.ModuleManifest {
	if row == nil || row.Applied == nil || row.Applied.Removed || row.Applied.Document == "" {
		return nil
	}
	m, err := row.AppliedManifest()
	if err != nil || m == nil || m.Release.Identity() != row.Applied.Release {
		return nil
	}
	digest, err := m.Digest()
	if err != nil || digest != row.Applied.Digest {
		return nil
	}
	return m
}

// Earlier manifest readers have no size information. In particular, never
// infer a measured zero from an absent block.
type measuredRelease interface{ SourceStatistics() *sourcestats.Stats }

func releaseLines(m *solutionhost.ModuleManifest) *gen.SourceLines {
	if m == nil {
		return nil
	}
	reader, ok := any(m).(measuredRelease)
	if !ok {
		return nil
	}
	return sourceTotals(reader.SourceStatistics())
}

func sourceTotals(stats *sourcestats.Stats) *gen.SourceLines {
	if stats == nil || stats.Languages == nil || stats.Validate() != nil {
		return nil
	}
	var out gen.SourceLines
	// Keep totals exact in browser clients as well as in the wire message.
	const max = (1 << 53) - 1
	for _, l := range stats.Languages {
		if uint64(l.Handwritten) > max-out.Handwritten || uint64(l.Tests) > max-out.Tests || uint64(l.Generated) > max-out.Generated {
			return nil
		}
		out.Handwritten += uint64(l.Handwritten)
		out.Tests += uint64(l.Tests)
		out.Generated += uint64(l.Generated)
	}
	return &out
}

// Catalogue viewers may inspect declared components. Project only their
// identities and public size totals, never service endpoints or credentials.
func addCatalogueSources(rows []*PlatformCatalogueEntry, modules ModulePrincipalRegistry, records []*SolutionHostBindingRecord) {
	byID := map[string]*SolutionHostBindingRecord{}
	for _, r := range records {
		if r != nil {
			byID[r.BindingID] = r
		}
	}
	byName := map[string]ModulePrincipalGrant{}
	for _, g := range modules {
		byName[g.Prefix] = g
	}
	for _, row := range rows {
		e := row.Entry
		var binding string
		var generation uint64
		if reg := row.Registration; reg != nil {
			if reg.Declared == nil || reg.TombstonedAt != nil {
				continue
			}
			binding, generation = reg.Declared.BindingID, reg.Declared.Generation
		} else if e.Kind == gen.CatalogueEntryKind_CATALOGUE_ENTRY_KIND_MODULE {
			g := byName[e.Name]
			binding, generation = g.PresenceBinding, g.PresenceGeneration
		}
		if binding == "" || generation == 0 {
			continue
		}
		m := measurementManifest(byID[binding])
		if m == nil || m.Generation != generation {
			continue
		}
		e.SourceRelease = m.Release.Identity()
		sources := projectSources(m)
		if sources.Lines != nil {
			e.BuildSizeValue = &gen.CatalogueEntry_BuildSize{BuildSize: sources.Lines}
		}
		e.Principal, e.Dependencies = sources.Principal, sources.Dependencies
	}
}

// ReleaseSources contains display data only. Never expose the applied document.
type ReleaseSources struct {
	Principal    string
	Dependencies []string
	Lines        *gen.SourceLines
}

// AppliedSources uses the same statement snapshot as the visible catalogue row.
func AppliedSources(binding string, generation uint64, release, digest, document string) ReleaseSources {
	return projectSources(measurementManifest(&SolutionHostBindingRecord{
		BindingID: binding, Applied: &SolutionHostBindingApplied{Release: release, SolutionHostBindingGeneration: SolutionHostBindingGeneration{
			Generation: generation, Document: document, Digest: digest,
		}},
	}))
}

func projectSources(m *solutionhost.ModuleManifest) ReleaseSources {
	out := ReleaseSources{Lines: releaseLines(m)}
	if m == nil || m.Authority == nil {
		return out
	}
	out.Principal = m.Authority.Principal
	deps := map[string]bool{}
	for _, b := range m.Authority.Bindings {
		deps[b.Audience] = true
	}
	for _, edge := range m.Authority.EdgeDependencies {
		deps[edge.Module] = true
	}
	delete(deps, out.Principal)
	delete(deps, "")
	out.Dependencies = slices.Sorted(maps.Keys(deps))
	return out
}

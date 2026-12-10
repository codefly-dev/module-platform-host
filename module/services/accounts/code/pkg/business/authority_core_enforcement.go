package business

// Enforcement profiles and declared freshness. A delivery names what stands
// between a caller and its module's handlers (the hop, or the check in the
// module's own SDK) and how long an enforcer may reuse an admitted Check
// answer per method. The core decides both; this file holds the three things
// that are this host's to state (AuthorityEnforcement) and what it does about
// a module the store holds in-process that it no longer lists.

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/core/wool"
)

// AuthorityEnforcement is what this host states of enforcement, as its
// operator configured it. The zero value is the safe one: no module is
// permitted the in-process profile, a declared freshness is held to the
// core's default ceiling, and a delivery need not name a profile.
type AuthorityEnforcement struct {
	// InProcessModules are the modules, by name, this host permits to declare
	// the in-process enforcement profile. The profile trusts the module's own
	// process to ask Check, so the name on a delivery is never enough: a
	// delivery naming it from any other module is refused.
	InProcessModules []string
	// MaxFreshness is the longest an enforcer may reuse an admitted Check
	// answer on this host, whatever a method declares: the longest a
	// revocation may take to be seen. Zero is the core's default
	// (authority.DefaultMaxFreshness); negative is none, every call asked.
	MaxFreshness time.Duration
	// RequireProfile refuses a new generation of a module that serves methods
	// and names neither profile. false, the default, because the deliveries a
	// host holds from before the profile existed name none, and so do the
	// next generations of producers not rebuilt since: required by default,
	// an upgraded host would refuse every one of them. An operator turns it
	// on once the deliveries this host is handed carry the profile.
	RequireProfile bool
}

// MaxAuthorityFreshness bounds the ceiling an operator may configure: a
// revocation that takes longer than this to be seen is not a setting.
const MaxAuthorityFreshness = time.Hour

// ParseAuthorityEnforcement reads the three settings as an operator writes
// them: modules as comma-separated names; maxFreshness as a duration, empty
// for the default and 0 for none; requireProfile as true, false or empty. A
// value that does not read is an error naming it, so a typo fails the boot
// instead of leaving a host on a setting nobody chose.
func ParseAuthorityEnforcement(modules, maxFreshness, requireProfile string) (AuthorityEnforcement, error) {
	var out AuthorityEnforcement
	for _, module := range strings.Split(modules, ",") {
		if module = strings.TrimSpace(module); module != "" && !slices.Contains(out.InProcessModules, module) {
			out.InProcessModules = append(out.InProcessModules, module)
		}
	}
	slices.Sort(out.InProcessModules)
	if raw := strings.TrimSpace(maxFreshness); raw != "" {
		ceiling, err := time.ParseDuration(raw)
		switch {
		case err != nil || ceiling < 0 || ceiling > MaxAuthorityFreshness:
			return AuthorityEnforcement{}, fmt.Errorf("AUTHORITY_MAX_FRESHNESS %q is not a duration between 0 and %s", raw, MaxAuthorityFreshness)
		case ceiling == 0:
			// The operator wrote none; the core spells that negative, and
			// reads zero as its default.
			out.MaxFreshness = -1
		case ceiling%time.Second != 0:
			return AuthorityEnforcement{}, fmt.Errorf("AUTHORITY_MAX_FRESHNESS %q is not a whole number of seconds, which is what a check is answered in", raw)
		default:
			out.MaxFreshness = ceiling
		}
	}
	if raw := strings.TrimSpace(requireProfile); raw != "" {
		required, err := strconv.ParseBool(raw)
		if err != nil {
			return AuthorityEnforcement{}, fmt.Errorf("AUTHORITY_REQUIRE_ENFORCEMENT %q is neither true nor false", raw)
		}
		out.RequireProfile = required
	}
	return out, nil
}

// MaxFreshnessSeconds is the ceiling as a check is answered it, in seconds:
// what the core holds every declared freshness to under this configuration.
func (e AuthorityEnforcement) MaxFreshnessSeconds() uint32 {
	switch {
	case e.MaxFreshness < 0:
		return 0
	case e.MaxFreshness == 0:
		return uint32(authority.DefaultMaxFreshness / time.Second)
	default:
		return uint32(e.MaxFreshness / time.Second)
	}
}

func (e AuthorityEnforcement) permitsInProcess(module string) bool {
	return slices.Contains(e.InProcessModules, module)
}

// SetAuthorityEnforcement states this host's enforcement configuration. It is
// read when the core is built (ConfigureAuthorityCore), so it is set before:
// a host that never sets it runs on the zero value.
func (s *Service) SetAuthorityEnforcement(e AuthorityEnforcement) {
	e.InProcessModules = slices.Clone(e.InProcessModules)
	state := s.authorityCoreState()
	state.mu.Lock()
	state.enforcement = e
	state.mu.Unlock()
}

// AuthorityEnforcement is this host's enforcement configuration as set.
func (s *Service) AuthorityEnforcement() AuthorityEnforcement {
	state := s.authorityCoreState()
	state.mu.RLock()
	defer state.mu.RUnlock()
	out := state.enforcement
	out.InProcessModules = slices.Clone(out.InProcessModules)
	return out
}

// refuseUnpermittedInProcess finds the composed modules the store holds under
// the in-process profile that this host's configuration does not list
// (authority.Service.UnpermittedInProcess): a permission withdrawn since the
// module was composed, which the store outlived. Each is refused from now on,
// by name and by principal (RefusedModule), and named as an error when the
// set changes. The core refuses its next delivery under that profile. The
// host goes on serving everything else: refusing to start would take every
// organization, and the kill switches, down with one module.
//
// It runs when the core is built and after every delivery pass, so a module
// redelivered behind the hop, the one way back that needs no restart, is
// served again by the pass that composed it.
func (s *Service) refuseUnpermittedInProcess(ctx context.Context, core *authority.Service) error {
	names, err := core.UnpermittedInProcess(ctx)
	if err != nil {
		return fmt.Errorf("authority core: read the modules held in-process that this host does not list: %w", err)
	}
	refused := map[string]string{}
	if len(names) > 0 {
		store, ok := s.store.(AuthorityCoreStore)
		if !ok {
			return fmt.Errorf("%w: the store keeps no authority core records", ErrAuthorityCoreUnconfigured)
		}
		err := store.AuthorityCoreWithConsent(s.moduleConsent).Read(ctx, func(tx authority.Tx) error {
			clear(refused)
			for _, name := range names {
				refused[name] = name
				if m, err := tx.ModuleNamed(name); err == nil && m.Principal != "" {
					refused[m.Principal] = name
				}
			}
			return nil
		})
		if err != nil {
			return fmt.Errorf("authority core: read the principals of the modules this host refuses: %w", err)
		}
	}
	state := s.authorityCoreState()
	state.mu.Lock()
	before := unpermittedNames(state.unpermitted)
	state.unpermitted = refused
	state.mu.Unlock()
	if !slices.Equal(before, names) && len(names) > 0 {
		wool.Get(ctx).In("refuseUnpermittedInProcess").Error(
			"modules are held under the in-process enforcement profile, which this host's configuration does not list for them: nothing is issued or checked at them and their workloads are not verified, until AUTHORITY_IN_PROCESS_MODULES lists them or they are delivered behind the hop",
			wool.Field("modules", strings.Join(names, ",")))
	}
	return nil
}

func unpermittedNames(refused map[string]string) []string {
	var out []string
	for _, name := range refused {
		out = append(out, name)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// RefusedModules names the composed modules this host refuses to serve
// because the store holds them under the in-process enforcement profile and
// its configuration does not list them: what an operator reads to know why a
// module answers nothing. Empty on a host that refuses none.
func (s *Service) RefusedModules() []string {
	state := s.authorityCoreState()
	state.mu.RLock()
	defer state.mu.RUnlock()
	return unpermittedNames(state.unpermitted)
}

// ErrModuleNotServed reports a module this host refuses to serve
// (RefusedModules).
var ErrModuleNotServed = fmt.Errorf("the module is not served")

// RefusedModule is the refusal of a module this host does not serve
// (RefusedModules), named by its name or its principal; nil for any other.
func (s *Service) RefusedModule(module string) error {
	state := s.authorityCoreState()
	state.mu.RLock()
	name, refused := state.unpermitted[module]
	state.mu.RUnlock()
	if !refused {
		return nil
	}
	return fmt.Errorf("%w: %s is held under the in-process enforcement profile, which this host's configuration does not list for it: it is not served until the host lists it, or it is delivered behind the hop", ErrModuleNotServed, name)
}

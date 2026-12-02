package business

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/codefly-dev/core/wool"

	solutionhost "github.com/codefly-dev/authority/libraries/solutionhost/go"
	modulecontract "github.com/codefly-dev/core/contracts/module"
)

// The module registry, DERIVED (the solution lifecycle design, §3 and §4.2).
//
// Every capability decision reads one registry — declaredModules() — and each
// reconcile pass builds the WHOLE of it from the module manifests this host has
// APPLIED, each re-verified against the current pins: which workloads run as
// the module, and the authority it asks for — and swaps it in.
//
// THE CEILING IS THE MANIFEST. A principal is in the registry while an applied,
// live, signed manifest asks for it, and it holds what that manifest asks for:
// the composition delivers the ceiling, and no administrator hand-writes one
// before a module may run. What keeps that ceiling from moving unseen is the
// manifest's own generations — a delivery only moves forward, a different
// document at an applied generation is refused (solutionhost admission and the
// immutable inbox row with its authority document), and what a later
// generation widens reaches an organization only through what its installation
// consents to (intersectInstallationScope).
//
// WHERE A PLATFORM ADMINISTRATOR HAS WRITTEN A MODULE ENVELOPE, it narrows: a
// principal is then in the registry only while the envelope also allows it,
// and its entry is the envelope's grant intersected with what the manifest asks
// for — never wider than either (deriveModulePrincipalGrant). Writing the first
// envelope over granted manifests is therefore a narrowing, applied like any
// other.
//
// A PRINCIPAL THE ENVELOPE DOES NOT NAME IS WITHHELD, NOT A FAILING PASS. The
// envelope is the administrator's statement, so a composed module it leaves out
// is a deployment defect to report on that module's binding row (its
// pending_reason, through WithheldAuthorityReasons), where an operator already
// reads a delivery this host could not take — and not an error of the pass,
// which applied every binding it was given. Reporting it as a pass failure
// logged "reconcile pass failed" every interval over a registry that was
// derived exactly as asked. The host's own principal — the module this host
// was composed as — needs no envelope grant at all: nothing mints as the host
// through this registry, so its manifest's principal is simply not entered
// and leaves no row behind.
//
// Either way an entry's workloads are the manifest's, spelled by the cell's
// rule (namespace from the module, ServiceAccount from the service).
//
// A READ FAILURE NEVER ADDS AUTHORITY. A pass that cannot read the applied
// manifests publishes an empty registry. A pass that can read them but not the
// envelope keeps only the entries whose manifest is still the applied, live
// generation it was derived from, at the revision it was derived under, so the
// envelope fence still refuses them once a newer ceiling is committed. Only an
// envelope store answering that none was written — or a host wired with none —
// lets the manifests stand alone.
//
// A principal the inputs describe incoherently — two manifests asking for it,
// a manifest that no longer verifies, a workload two principals claim, an
// entry that fails validation — is OMITTED by name and never widened. One
// module's bad delivery must not take every other module off the host.

var (
	// ErrModulePrincipalInputsUnreadable reports that an input could not be
	// read, and that the published registry is degraded (see above).
	ErrModulePrincipalInputsUnreadable = errors.New("an input of the module registry could not be read")

	// ErrModulePrincipalOmitted reports a principal left out of the registry
	// this pass, with the reason beside it.
	ErrModulePrincipalOmitted = errors.New("module principal omitted from the registry")

	// ErrModulePrincipalBindingOmitted reports an operation binding a manifest
	// asks for that the envelope does not allow, or allows nothing of.
	ErrModulePrincipalBindingOmitted = errors.New("module operation audience omitted from the registry")
)

// ModulePrincipalOmission is one principal a pass left out of the registry
// whole, the manifest that asked for it, and why. It is a value for the same
// reason ModuleBindingOmission is: every binding that manifest asked for is
// withheld with it, and the row an operator reads must carry this reason, not
// only the pass's log line.
type ModulePrincipalOmission struct {
	Prefix     string
	Manifest   string
	Generation uint64
	Reason     error
}

func (o ModulePrincipalOmission) Error() string {
	return fmt.Sprintf("%s: %q (binding %q generation %d): %s",
		ErrModulePrincipalOmitted, o.Prefix, o.Manifest, o.Generation, o.Reason)
}

// Unwrap keeps errors.Is finding the sentinel and the particular reason.
func (o ModulePrincipalOmission) Unwrap() []error {
	return []error{ErrModulePrincipalOmitted, o.Reason}
}

// ModuleBindingOmission is one operation binding an applied, live manifest asks
// for that a pass could not put in the registry: the envelope allows no such
// binding, allows it on another audience, leaves it with no valid audience, or
// omitted the whole principal.
//
// It is the pass's own refusal AND the record two readers act on, which is why
// it is a value and not only a message. A connect that records no source
// delegation must be able to tell "no composed module accepts one" from "the
// one that would have is missing", and the enclosing pass hangs the reason on
// the binding's own row — neither can parse it back out of a log line.
type ModuleBindingOmission struct {
	// Prefix is the module principal the manifest asks under, and BindingID the
	// operation binding it asked for.
	Prefix    string
	BindingID string
	// Manifest is the solution host binding the asking manifest arrived on and
	// Generation the generation that asked: where an operator fixes it.
	Manifest   string
	Generation uint64
	// Reason is why this pass could not grant it.
	Reason error
}

func (o ModuleBindingOmission) Error() string {
	return fmt.Sprintf("%s: %q binding %q (manifest %q generation %d): %s",
		ErrModulePrincipalBindingOmitted, o.Prefix, o.BindingID, o.Manifest, o.Generation, o.Reason)
}

// Unwrap keeps errors.Is finding both the sentinel every omission of this kind
// carries and the particular reason, exactly as the fmt.Errorf("%w: …: %w")
// this value replaced did.
func (o ModuleBindingOmission) Unwrap() []error {
	return []error{ErrModulePrincipalBindingOmitted, o.Reason}
}

// ModulePrincipalReconciler derives the module registry each pass.
type ModulePrincipalReconciler struct {
	reconciler *SolutionHostBindingReconciler
	envelopes  ModuleEnvelopeSource

	mutex sync.Mutex
	last  *publishedModuleRegistry
}

// publishedModuleRegistry is what a pass installed, and what each entry was
// derived from, so a degraded pass can tell which entries still stand.
type publishedModuleRegistry struct {
	registry ModulePrincipalRegistry
	revision uint64
	sources  map[string]modulePrincipalSource
	// delivered is the inbox's size when the inputs were read: the marker a
	// mint compares to learn a delivery has not been read yet.
	delivered *uint64
	// withheld is every operation binding an applied manifest asked for that
	// this registry does not hold, and authorityReasons the same fact grouped
	// by asking manifest — a manifest granted its whole request is absent from
	// it. Both are derived beside the registry and published with it: a reader
	// that paired one pass's registry with another pass's omissions would
	// answer about neither.
	withheld         []ModuleBindingOmission
	authorityReasons map[string]string
}

// modulePrincipalSource is the applied generation an entry was derived from.
type modulePrincipalSource struct {
	binding    string
	generation uint64
}

func (r *ModulePrincipalReconciler) publish(published *publishedModuleRegistry) {
	r.last = published
	r.reconciler.service.installModuleRegistry(
		published.registry, published.revision, published.delivered, true, published.withheld...)
}

// modulePrincipalInputs is one snapshot of the applied state and the inbox.
type modulePrincipalInputs struct {
	applied   []*SolutionHostBindingRecord
	delivered *uint64
}

func (r *ModulePrincipalReconciler) readInputs(ctx context.Context) (*modulePrincipalInputs, error) {
	service := r.reconciler.service
	inputs := &modulePrincipalInputs{}
	err := service.store.WithControlPlaneReadSnapshot(ctx, func(ctx context.Context) error {
		var err error
		if inputs.applied, err = service.store.ListSolutionHostBindings(ctx); err != nil {
			return fmt.Errorf("the applied manifests: %w", err)
		}
		if counter, counts := service.deliveryStore.(SolutionDeliveryCounter); counts {
			delivered, err := counter.CountDeliveredDocuments(ctx)
			if err != nil {
				return fmt.Errorf("the inbox's size: %w", err)
			}
			inputs.delivered = &delivered
		}
		return nil
	})
	return inputs, err
}

// currentEnvelope is the administrator's narrowing this pass derives inside.
// Nil with ErrModuleEnvelopeUnavailable is a host with no envelope store; nil
// with no error is a store no envelope has been written to. Neither narrows:
// the manifests are the ceiling.
func (r *ModulePrincipalReconciler) currentEnvelope(ctx context.Context) (*ModuleEnvelope, error) {
	return r.envelopes.CurrentModuleEnvelope(ctx)
}

// ModuleAuthorityRequest is the authority one applied, live module manifest
// asks for: the principal it asks under and the binding whose manifest asks.
type ModuleAuthorityRequest struct {
	Principal  string
	Binding    string
	Alias      string
	Generation uint64
	Authority  *solutionhost.Authority
}

// AppliedAuthorityRequests is every applied, live manifest that asks for
// authority, ordered by principal then binding. It reads only what was applied
// — the reconcile pass alone re-verifies a carrier before granting — so it
// answers what is asked for, never what is held. A manifest that cannot be
// read asks for nothing here; the pass names it.
func AppliedAuthorityRequests(applied []*SolutionHostBindingRecord) []ModuleAuthorityRequest {
	var requests []ModuleAuthorityRequest
	for _, record := range applied {
		if record.Applied == nil || record.Applied.Removed {
			continue
		}
		manifest, err := record.AppliedManifest()
		if err != nil || manifest == nil || manifest.Authority == nil {
			continue
		}
		requests = append(requests, ModuleAuthorityRequest{
			Principal: manifest.Authority.Principal, Binding: manifest.Binding,
			Alias: manifest.Alias, Generation: manifest.Generation, Authority: manifest.Authority,
		})
	}
	slices.SortFunc(requests, func(a, b ModuleAuthorityRequest) int {
		if c := strings.Compare(a.Principal, b.Principal); c != 0 {
			return c
		}
		return strings.Compare(a.Binding, b.Binding)
	})
	return requests
}

// degraded keeps the entries of the last registry whose manifest is still the
// applied, live generation they were derived from.
func (r *ModulePrincipalReconciler) degraded(applied []*SolutionHostBindingRecord) *publishedModuleRegistry {
	kept := &publishedModuleRegistry{registry: ModulePrincipalRegistry{}, sources: map[string]modulePrincipalSource{}}
	if r.last == nil {
		return kept
	}
	kept.revision = r.last.revision
	live := map[string]uint64{}
	for _, record := range applied {
		if record.Applied != nil && !record.Applied.Removed {
			live[record.BindingID] = record.Applied.Generation
		}
	}
	for id, grant := range r.last.registry {
		source := r.last.sources[id]
		if generation, ok := live[source.binding]; ok && generation == source.generation {
			kept.registry[id] = grant
			kept.sources[id] = source
		}
	}
	return kept
}

// RunOnce derives the registry from the applied manifests, narrowed by the
// envelope where one has been written, and installs it. Its error names every
// principal and binding it omitted for a defect in the inputs; a principal the
// envelope leaves out is withheld and reported on its own row, never returned.
func (r *ModulePrincipalReconciler) RunOnce(ctx context.Context) error {
	r.mutex.Lock()
	defer r.mutex.Unlock()

	inputs, inputsErr := r.readInputs(ctx)
	if inputsErr != nil {
		r.publish(&publishedModuleRegistry{registry: ModulePrincipalRegistry{}, revision: r.lastRevision()})
		return fmt.Errorf("%w: %w", ErrModulePrincipalInputsUnreadable, inputsErr)
	}
	var envelope *ModuleEnvelope
	if r.envelopes != nil {
		var err error
		envelope, err = r.currentEnvelope(ctx)
		if err != nil && !errors.Is(err, ErrModuleEnvelopeUnavailable) {
			r.publish(r.degraded(inputs.applied))
			return fmt.Errorf("%w: the envelope: %w", ErrModulePrincipalInputsUnreadable, err)
		}
	}

	manifests, refusals := r.appliedManifestsVerified(ctx, inputs.applied)
	askedBy := map[string][]string{}
	for _, manifest := range manifests {
		if manifest.Authority != nil {
			askedBy[manifest.Authority.Principal] = append(askedBy[manifest.Authority.Principal], manifest.Binding)
		}
	}

	next := &publishedModuleRegistry{
		registry: ModulePrincipalRegistry{}, sources: map[string]modulePrincipalSource{}, delivered: inputs.delivered,
	}
	if envelope != nil {
		next.revision = envelope.Revision
	}
	rule := r.reconciler.service.moduleNamespaces
	host := r.reconciler.service.hostModule
	// withheld is every omission that is a row and not a pass failure (see the
	// package comment): it reaches withheldModuleAuthority with the refusals,
	// and never the returned error.
	var withheld []error
	for _, manifest := range manifests {
		if manifest.Authority == nil {
			// A manifest with no authority asks for nothing: a module that is
			// present and holds no principal.
			continue
		}
		prefix := manifest.Authority.Principal
		omit := func(reason error) {
			refusals = append(refusals, ModulePrincipalOmission{
				Prefix: prefix, Manifest: manifest.Binding, Generation: manifest.Generation, Reason: reason,
			})
		}
		if bindings := askedBy[prefix]; len(bindings) > 1 {
			named := slices.Clone(bindings)
			sort.Strings(named)
			omit(fmt.Errorf("asked for by the manifests of bindings %v, so which one it runs as has no single answer", named))
			continue
		}
		workloads := make([]ModuleWorkload, 0, len(manifest.Workloads))
		for _, workload := range manifest.Workloads {
			workloads = append(workloads, ModuleWorkload{
				Namespace: rule.Namespace(manifest.Alias), ServiceAccount: workload.Service, Container: workload.Container,
			})
		}
		var (
			grant   ModulePrincipalGrant
			omitted []error
			err     error
		)
		if envelope == nil {
			// No envelope: the ceiling is the manifest.
			grant, omitted, err = deriveModulePrincipalGrant(prefix, manifestCeiling(manifest.Authority), manifest, workloads)
		} else {
			entry, allowed := envelope.Principals[prefix]
			switch {
			case allowed:
				grant, omitted, err = deriveModulePrincipalGrant(prefix, entry, manifest, workloads)
			case prefix == host:
				// The host's own principal, with an envelope that does not name
				// it: exempt from the envelope requirement, so entered nowhere
				// and reported nowhere (an envelope that names it, or no
				// envelope at all, still registers it above). A manifest that
				// merely claims the host's prefix is a signed misdelivery and
				// is dropped the same way.
				continue
			default:
				withheld = append(withheld, ModulePrincipalOmission{
					Prefix: prefix, Manifest: manifest.Binding, Generation: manifest.Generation,
					Reason: errors.New("the administrative policy declares no grant for it"),
				})
				continue
			}
		}
		refusals = append(refusals, omitted...)
		if err != nil {
			omit(err)
			continue
		}
		id := ModulePrincipalID(prefix)
		next.registry[id] = grant
		next.sources[id] = modulePrincipalSource{binding: manifest.Binding, generation: manifest.Generation}
	}
	refusals = append(refusals, next.oneWorkloadOnePrincipal()...)
	// The host's own manifest is exempt from the envelope and from the
	// withheld report alike: with no entry of its own, every binding it asked
	// would otherwise read as withheld on its own row.
	asking := make([]*solutionhost.ModuleManifest, 0, len(manifests))
	for _, manifest := range manifests {
		if manifest.Authority != nil && manifest.Authority.Principal == host && envelope != nil {
			if _, named := envelope.Principals[host]; !named {
				continue
			}
		}
		asking = append(asking, manifest)
	}
	// The ceiling each manifest was derived under, so the report skips exactly
	// the person-self bindings the derivation skipped (skippedPersonSelf).
	ceilingOf := func(manifest *solutionhost.ModuleManifest) map[string]ModuleOperationAudience {
		if envelope == nil {
			return manifestCeiling(manifest.Authority).Grant.OperationAudiences
		}
		return envelope.Principals[manifest.Authority.Principal].Grant.OperationAudiences
	}
	next.withheld, next.authorityReasons = withheldModuleAuthority(asking, next.registry, slices.Concat(refusals, withheld), ceilingOf)

	r.publish(next)
	return errors.Join(refusals...)
}

// withheldModuleAuthority is what the manifests asked for and this registry
// does not hold, from the two sides it is asked about: every omitted binding,
// and the reason per asking manifest.
//
// It is derived from the published registry rather than accumulated as the
// loop goes, because the loop is not the only thing that takes an entry out —
// oneWorkloadOnePrincipal deletes whole principals after it, and an omission
// list that missed those would report authority as granted that the registry
// does not carry. The refusals supply the precise reason where there is one;
// a principal that never reached the registry has none of its own.
func withheldModuleAuthority(
	manifests []*solutionhost.ModuleManifest, registry ModulePrincipalRegistry, refusals []error,
	ceilingOf func(*solutionhost.ModuleManifest) map[string]ModuleOperationAudience,
) ([]ModuleBindingOmission, map[string]string) {
	named := map[string]ModuleBindingOmission{}
	principals := map[string]ModulePrincipalOmission{}
	for _, refusal := range refusals {
		var omission ModuleBindingOmission
		if errors.As(refusal, &omission) {
			named[omission.Prefix+"\x00"+omission.BindingID] = omission
		}
		var principal ModulePrincipalOmission
		if errors.As(refusal, &principal) {
			principals[principal.Prefix+"\x00"+principal.Manifest] = principal
		}
	}
	var withheld []ModuleBindingOmission
	reasons := map[string]string{}
	for _, manifest := range manifests {
		if manifest.Authority == nil {
			continue
		}
		prefix := manifest.Authority.Principal
		held := registry[ModulePrincipalID(prefix)].OperationAudiences
		ceiling := ceilingOf(manifest)
		var missing []string
		for _, asked := range manifest.Authority.Bindings {
			if _, granted := held[asked.ID]; granted {
				continue
			}
			if skippedPersonSelf(prefix, asked, ceiling) {
				continue // the authority core issues it as the person; nothing is withheld
			}
			omission, reported := named[prefix+"\x00"+asked.ID]
			if !reported {
				// The principal never reached the registry. When this pass
				// omitted it by name, that name is the reason, so the row says
				// why rather than only that the entry is missing.
				reason := errors.New("the registry holds no entry for this module principal, so it granted none of its bindings")
				if principal, omitted := principals[prefix+"\x00"+manifest.Binding]; omitted {
					reason = fmt.Errorf("%w: %w", reason, principal.Reason)
				}
				omission = ModuleBindingOmission{
					Prefix: prefix, BindingID: asked.ID, Manifest: manifest.Binding, Generation: manifest.Generation,
					Reason: reason,
				}
			}
			withheld = append(withheld, omission)
			missing = append(missing, omission.Error())
		}
		switch principal, omitted := principals[prefix+"\x00"+manifest.Binding]; {
		case omitted && len(missing) > 0:
			// One reason withholds every binding: say it once, not per binding.
			reasons[manifest.Binding] = fmt.Sprintf("%s; so all %d bindings it asks for are withheld", principal.Error(), len(missing))
		case omitted:
			// A principal asking for no binding is still a principal this
			// registry does not hold, and its row says why.
			reasons[manifest.Binding] = principal.Error()
		case len(missing) > 0:
			reasons[manifest.Binding] = strings.Join(missing, "; ")
		}
	}
	slices.SortFunc(withheld, func(a, b ModuleBindingOmission) int {
		if c := strings.Compare(a.Prefix, b.Prefix); c != 0 {
			return c
		}
		return strings.Compare(a.BindingID, b.BindingID)
	})
	return withheld, reasons
}

// WithheldAuthorityReasons names, per asking manifest, every binding of its
// authority request the last pass could not grant. A manifest whose request was
// granted whole is absent, so an empty answer is a pass that withheld nothing.
//
// The enclosing reconcile pass reads it to record the reason on the binding's
// own row, which is where an operator already reads a delivery this host could
// not take.
func (r *ModulePrincipalReconciler) WithheldAuthorityReasons() map[string]string {
	if r == nil {
		return nil
	}
	r.mutex.Lock()
	defer r.mutex.Unlock()
	if r.last == nil {
		return nil
	}
	return maps.Clone(r.last.authorityReasons)
}

func (r *ModulePrincipalReconciler) lastRevision() uint64 {
	if r.last == nil {
		return 0
	}
	return r.last.revision
}

// appliedManifestsVerified is every applied, live manifest asking for authority
// whose stored carrier still verifies under the current pins and is exactly the
// applied generation.
// Re-verifying is what makes an unpinned key stop granting: its manifests stay
// applied (a removal is a withdrawal generation, never a lost pin) but they
// confer no authority.
//
// Every carrier is verified on every pass, and all of them are read from the
// inbox in one transaction: a transaction per applied manifest made every
// pass, and so every delivery, cost what the host already composes.
func (r *ModulePrincipalReconciler) appliedManifestsVerified(
	ctx context.Context, records []*SolutionHostBindingRecord,
) ([]*solutionhost.ModuleManifest, []error) {
	service := r.reconciler.service
	var (
		manifests []*solutionhost.ModuleManifest
		refusals  []error
		asking    []*SolutionHostBindingRecord
	)
	refuse := func(record *SolutionHostBindingRecord, err error) {
		refusals = append(refusals, fmt.Errorf("%w: binding %q generation %d grants nothing: %w",
			ErrModulePrincipalOmitted, record.BindingID, record.Applied.Generation, err))
	}
	for _, record := range records {
		if record.Applied == nil || record.Applied.Removed {
			continue
		}
		manifest, err := record.AppliedManifest()
		if err != nil {
			refuse(record, err)
			continue
		}
		if manifest.Authority == nil {
			// Asks for nothing, so there is nothing to re-verify it for.
			continue
		}
		if service.deliveryStore == nil {
			refuse(record, errors.New("this host has no delivery inbox to re-verify the applied manifest against"))
			continue
		}
		asking = append(asking, record)
	}
	if len(asking) == 0 {
		return manifests, refusals
	}
	stored := make([]*SolutionDeliveryRecord, len(asking))
	// read reads the carriers of asking[from:to] in one transaction.
	read := func(from, to int) error {
		return service.store.WithControlPlane(ctx, func(ctx context.Context) error {
			for i := from; i < to; i++ {
				var err error
				if stored[i], err = service.deliveryStore.ReadDeliveredDocument(ctx, asking[i].BindingID, asking[i].Applied.Generation); err != nil {
					return err
				}
			}
			return nil
		})
	}
	if err := read(0, len(asking)); err != nil {
		// One read failed and took the transaction with it. Each carrier is
		// then read on its own, so the one that does not read is the only
		// one refused: a single unreadable row withholds its own binding's
		// authority, never every module's.
		for i, record := range asking {
			stored[i] = nil
			if err := read(i, i+1); err != nil {
				refuse(record, err)
				asking[i] = nil
			}
		}
	}
	for i, record := range asking {
		if record == nil {
			continue
		}
		if stored[i] == nil {
			refuse(record, errors.New("the inbox holds no carrier for the applied generation"))
			continue
		}
		delivered, err := solutionhost.VerifyDelivered(ctx, carrierOf(stored[i]), r.reconciler.verifier)
		if err != nil {
			refuse(record, err)
			continue
		}
		verified, err := delivered.Manifest()
		if err != nil {
			refuse(record, err)
			continue
		}
		digest, err := verified.Digest()
		if err != nil || digest != record.Applied.Digest {
			refuse(record, errors.New("the stored carrier is not the applied manifest"))
			continue
		}
		// What grants is the manifest the signature covers, read from the
		// verified bytes, never the applied record that merely matches it.
		manifests = append(manifests, verified)
	}
	return manifests, refusals
}

// oneWorkloadOnePrincipal refuses every principal whose workload another
// principal also runs as. A pod's token names its namespace and ServiceAccount
// — never its container — so two principals sharing one would let one module's
// pod token authorize the other's prefix.
func (p *publishedModuleRegistry) oneWorkloadOnePrincipal() []error {
	holders := map[ModuleWorkload][]string{}
	for id, grant := range p.registry {
		for _, workload := range grant.Workloads {
			key := ModuleWorkload{Namespace: workload.Namespace, ServiceAccount: workload.ServiceAccount}
			if !slices.Contains(holders[key], id) {
				holders[key] = append(holders[key], id)
			}
		}
	}
	var refusals []error
	for key, ids := range holders {
		if len(ids) < 2 {
			continue
		}
		var prefixes []string
		for _, id := range ids {
			if grant, held := p.registry[id]; held {
				prefixes = append(prefixes, grant.Prefix)
			}
			delete(p.registry, id)
			delete(p.sources, id)
		}
		sort.Strings(prefixes)
		refusals = append(refusals, fmt.Errorf("%w: %v all run as workload %s/%s, and one workload maps to exactly one principal",
			ErrModulePrincipalOmitted, prefixes, key.Namespace, key.ServiceAccount))
	}
	return refusals
}

// deriveModulePrincipalGrant is the envelope's grant intersected with what the
// manifest asks for. Every list keeps only what both name; an operation binding
// is granted only when the manifest asks for it on the envelope's audience, and
// then only the scopes both name, per operation.
//
// A binding is granted through its invoke operation, its headless operation, or
// both. One left with headless scopes and no invoke is HEADLESS-ONLY (#1156):
// background work no person asks for, so it is granted no lookup and no source
// delegation — both act as a person and are bounded by the invoke it lacks —
// and every person-delegated exchange refuses it.
func deriveModulePrincipalGrant(
	prefix string, entry ModuleEnvelopePrincipal, manifest *solutionhost.ModuleManifest, workloads []ModuleWorkload,
) (ModulePrincipalGrant, []error, error) {
	ceiling := entry.Grant
	request := manifest.Authority
	if asksNothing(request) {
		// Administrative restrictions cannot supply authority absent from the
		// signed manifest. Preserve only the existing tenant restriction.
		ceiling = ModulePrincipalGrant{Tenant: ceiling.Tenant}
	}
	grant := ModulePrincipalGrant{
		PresenceBinding:    manifest.Binding,
		PresenceGeneration: manifest.Generation,
		ArtifactPolicies:   maps.Clone(ceiling.ArtifactPolicies),
		ReadAudiences:      maps.Clone(ceiling.ReadAudiences),
		Prefix:             prefix,
		Queues:             keepDeclared(ceiling.Queues, request.Queues),
		Namespaces:         keepDeclared(ceiling.Namespaces, request.Namespaces),
		Resources:          keepDeclared(ceiling.Resources, request.ResourceKinds),
		CrossTenant:        ceiling.CrossTenant,
		Tenant:             ceiling.Tenant,
		Workloads:          workloads,
	}
	grant.ExternalNamespaces = keepDeclared(ceiling.ExternalNamespaces, grant.Namespaces)

	var omitted []error
	omit := func(id string, err error) {
		omitted = append(omitted, ModuleBindingOmission{
			Prefix: prefix, BindingID: id, Manifest: manifest.Binding, Generation: manifest.Generation, Reason: err,
		})
	}
	// What the manifest declared and the envelope does not allow, SAID — for
	// the three dimensions above, which until now narrowed in silence.
	//
	// `keepDeclared` is an intersection, so an envelope that simply does not
	// mention a dimension removes it entirely. That is the right ceiling and
	// the wrong silence: a module whose content resource kinds the envelope
	// omits serves no content at all, to anybody, for ever, and the only
	// symptom is every read refused with a message about the CALLER's scopes.
	// A whole night of a staging diagnosis went into recovering that fact,
	// which this pass already held at the moment it dropped it.
	//
	// LOGGED, not joined into the pass's error. These are not refusals of a
	// binding: the pass's error is what a caller reads as "this derivation did
	// not complete", and a cell where several modules declare a content kind
	// the envelope never listed would fail every pass for ever — which is
	// exactly what the first version of this did, and it froze the registry at
	// whatever it had last derived. The ceiling is unchanged either way; only
	// the operator's log gains the reason.
	for _, dimension := range []struct {
		name     string
		declared []string
		kept     []string
	}{
		{"queue", request.Queues, grant.Queues},
		{"audit namespace", request.Namespaces, grant.Namespaces},
		{"content resource kind", request.ResourceKinds, grant.Resources},
	} {
		for _, asked := range dimension.declared {
			if slices.Contains(dimension.kept, asked) {
				continue
			}
			wool.Get(context.Background()).In("deriveModulePrincipalGrant").Warn(
				"the envelope allows none of a dimension this manifest declares, so this module holds none of it",
				wool.Field("module", prefix), wool.Field("dimension", dimension.name),
				wool.Field("declared", asked), wool.Field("manifest", manifest.Binding),
				wool.Field("generation", manifest.Generation))
		}
	}

	for _, asked := range request.Bindings {
		allowed, inside := ceiling.OperationAudiences[asked.ID]
		// A binding the module addresses to itself that acts only as the
		// person is issued by the authority core within that person's
		// capability, never from the module's standing authority: the
		// registry neither grants nor omits it, and nothing here gives it a
		// headless or standing scope. One the envelope grants source
		// delegation is a standing grant and keeps the path below.
		if skippedPersonSelf(prefix, asked, ceiling.OperationAudiences) {
			continue
		}
		switch {
		case !inside:
			omit(asked.ID, errors.New("the envelope allows no such operation binding"))
			continue
		case allowed.Audience != asked.Audience:
			omit(asked.ID, fmt.Errorf("the manifest asks for audience %q and the envelope allows %q", asked.Audience, allowed.Audience))
			continue
		}
		invoke := scopeSet(asked.Operations[modulecontract.OperationInvoke])
		headless := scopeSet(asked.Operations[modulecontract.OperationHeadless])
		if len(invoke) == 0 && len(headless) == 0 {
			omit(asked.ID, errors.New("the manifest asks for no invoke or headless scope, and a binding is granted through one of them"))
			continue
		}
		derived := ModuleOperationAudience{
			Audience:       allowed.Audience,
			DelegationMode: allowed.DelegationMode,
			InvokeScopes:   intersectUnitScopes(allowed.InvokeScopes, invoke),
		}
		if len(headless) > 0 && allowed.HeadlessScopes != nil {
			derived.HeadlessScopes = nilIfEmpty(intersectUnitScopes(allowed.HeadlessScopes, headless))
		}
		lookup := scopeSet(asked.Operations[modulecontract.OperationLookup])
		// Lookup and source delegation act as a person, so they exist only
		// beside a granted invoke: a headless-only binding carries neither.
		if derived.InvokeScopes != nil {
			if len(lookup) > 0 {
				derived.LookupScopes = intersectUnitScopes(allowed.LookupScopes, lookup)
			}
			if allowed.SourceDelegationScopes != nil {
				derived.SourceDelegationScopes = nilIfEmpty(intersectUnitScopes(allowed.SourceDelegationScopes, invoke))
			}
		}
		// What the envelope allows of a binding it DOES name, scope by scope,
		// SAID — the same reason the three dimensions above are said, applied one
		// level down.
		//
		// `intersectUnitScopes` is an intersection per (kind, action), so an
		// action the manifest asks for and the envelope omits is simply gone, and
		// until now it went in silence. That silence is the expensive one: a
		// binding that keeps most of what it asked for still LOOKS granted, so
		// the operator reads a working binding and a refusal whose message is
		// about the CALLER's scopes. On 2026-11-10 one such action
		// (robin.conversations:delete) emptied an invoke arm entirely and took a
		// whole binding with it, and the surface named an unrelated scope.
		//
		// Logged before the binding is validated, so it is said whether the
		// binding survives this attenuated or is omitted for having nothing left:
		// in the second case the omission reason records that no valid audience
		// remained, and these lines are the only place the scopes are named.
		//
		// LOGGED, not joined into the pass's error, for the reason the dimensions
		// above give: the ceiling is unchanged either way, and a pass that failed
		// on it would freeze the registry.
		for _, arm := range []struct {
			operation string
			asked     map[string]bool
			kept      []ModuleOperationScope
		}{
			{modulecontract.OperationInvoke, invoke, derived.InvokeScopes},
			{modulecontract.OperationHeadless, headless, derived.HeadlessScopes},
			{modulecontract.OperationLookup, lookup, derived.LookupScopes},
		} {
			for _, dropped := range attenuated(arm.asked, arm.kept) {
				wool.Get(context.Background()).In("deriveModulePrincipalGrant").Warn(
					"the envelope allows none of a scope this manifest declares on this operation, so this binding carries none of it",
					wool.Field("module", prefix), wool.Field("binding", asked.ID),
					wool.Field("audience", allowed.Audience), wool.Field("operation", arm.operation),
					wool.Field("declared", dropped), wool.Field("manifest", manifest.Binding),
					wool.Field("generation", manifest.Generation))
			}
		}
		if err := validateOperationAudiences(prefix, map[string]ModuleOperationAudience{asked.ID: derived}); err != nil {
			omit(asked.ID, fmt.Errorf("what the manifest asks for and what the envelope allows leave no valid audience: %w", err))
			continue
		}
		if grant.OperationAudiences == nil {
			grant.OperationAudiences = map[string]ModuleOperationAudience{}
		}
		grant.OperationAudiences[asked.ID] = derived
	}
	if err := ValidateModulePrincipalGrant(prefix, grant); err != nil {
		return ModulePrincipalGrant{}, omitted, err
	}
	return grant, omitted, nil
}

// asksNothing reports a manifest authority that requests nothing on any axis:
// no binding, queue, namespace or resource kind — the shape of a module that
// published no contract.
func asksNothing(request *solutionhost.Authority) bool {
	return request == nil || len(request.Bindings) == 0 && len(request.Queues) == 0 && len(request.Namespaces) == 0 && len(request.ResourceKinds) == 0
}

// keepDeclared intersects administrative permission with the manifest request.
func keepDeclared(allowed, declared []string) []string {
	var kept []string
	for _, value := range allowed {
		if slices.Contains(declared, value) {
			kept = append(kept, value)
		}
	}
	return kept
}

// scopeSet is a manifest operation's "<resource kind>:<action>" scopes as a set.
func scopeSet(scopes []string) map[string]bool {
	set := make(map[string]bool, len(scopes))
	for _, scope := range scopes {
		set[scope] = true
	}
	return set
}

// attenuated is, sorted, each "<resource kind>:<action>" the manifest asked for
// on one operation that the grant derived for it does not carry. It is the
// difference intersectUnitScopes throws away.
func attenuated(asked map[string]bool, kept []ModuleOperationScope) []string {
	if len(asked) == 0 {
		return nil
	}
	held := make(map[string]bool, len(kept))
	for _, scope := range kept {
		for _, action := range scope.Actions {
			held[scope.ResourceKind+":"+action] = true
		}
	}
	var out []string
	for scope := range asked {
		if !held[scope] {
			out = append(out, scope)
		}
	}
	slices.Sort(out)
	return out
}

// intersectUnitScopes keeps, per allowed resource kind, the actions the
// manifest also asks for; a kind left with none is dropped.
func intersectUnitScopes(allowed []ModuleOperationScope, granted map[string]bool) []ModuleOperationScope {
	var kept []ModuleOperationScope
	for _, scope := range allowed {
		var actions []string
		for _, action := range scope.Actions {
			if granted[scope.ResourceKind+":"+action] {
				actions = append(actions, action)
			}
		}
		if len(actions) == 0 {
			continue
		}
		kept = append(kept, ModuleOperationScope{
			ResourceKind: scope.ResourceKind,
			Actions:      actions,
			ResourceIDs:  slices.Clone(scope.ResourceIDs),
		})
	}
	return kept
}

func nilIfEmpty(scopes []ModuleOperationScope) []ModuleOperationScope {
	if len(scopes) == 0 {
		return nil
	}
	return scopes
}

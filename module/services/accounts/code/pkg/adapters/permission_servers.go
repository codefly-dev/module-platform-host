package adapters

import (
	"context"

	"github.com/codefly-dev/core/wool"

	"accounts/pkg/business"
	"accounts/pkg/permissionsplugin"
)

// PrincipalService and DelegationService share instances between the raw-gRPC
// and Connect listeners. DelegationServer's in-memory mint cache must survive a
// decision on one protocol followed by a wait on the other.
var (
	principalSingleton       = &PrincipalServer{}
	delegationSingleton      = &DelegationServer{}
	workContextSingleton     = &WorkContextAuthorityServer{}
	usageSingleton           = &UsageServer{}
	installationSingleton    = &InstallationServer{}
	accessibleScopeSingleton = &AccessibleScopeServer{}
	directorySingleton       = &DirectoryServer{}
	// The per-viewer solution projection's authority read (issue #949).
	solutionEntitlementSingleton = &SolutionEntitlementServer{}
)

func PrincipalSingleton() *PrincipalServer { return principalSingleton }

func DelegationSingleton() *DelegationServer { return delegationSingleton }

func WorkContextSingleton() *WorkContextAuthorityServer { return workContextSingleton }

func UsageSingleton() *UsageServer { return usageSingleton }

func InstallationSingleton() *InstallationServer { return installationSingleton }

func AccessibleScopeSingleton() *AccessibleScopeServer { return accessibleScopeSingleton }

func DirectorySingleton() *DirectoryServer { return directorySingleton }

func SolutionEntitlementSingleton() *SolutionEntitlementServer { return solutionEntitlementSingleton }

func configurePermissionServerKeys() error {
	plugin := permissionsplugin.Default()
	delegationSingleton.SigningSecret = plugin.HMACSecret()     // gitleaks:allow -- runtime key assignment
	delegationSingleton.SigningEd25519Key = plugin.Ed25519Key() // gitleaks:allow -- runtime key assignment
	var authority business.WorkContextAuthorityStore
	if service != nil {
		authority, _ = service.Store().(business.WorkContextAuthorityStore)
	}
	var seals workContextSealAnswers
	if service != nil {
		seals = service
	}
	workContextSingleton.Configure(WorkContextAuthorityConfiguration{
		Issuer:     plugin.WorkContextIssuer(),
		KeyID:      plugin.WorkContextKeyID(),
		PrivateKey: plugin.Ed25519Key(),
		Authority:  authority,
		Seals:      seals,
	})
	// The host interfaces are decided by the shared authority core, which signs
	// with the same Work Context key Keys publishes. A core that is built but
	// whose boot reconciliation did not complete serves. On a host whose
	// reconcile pass derives the module registry, the reconciliation waits
	// for that pass, which retries it until it completes, and is not run here
	// (ConfigureAuthorityCore); an error here is therefore from a host with
	// no such pass, which runs it again only at its next start.
	if service != nil {
		// The access interface verifies a context of the installed
		// content-read class through the service that minted it.
		service.SetInstalledContentReadVerifier(workContextSingleton)
		if err := service.ConfigureAuthorityCore(context.Background(), plugin.WorkContextIssuer(), plugin.WorkContextKeyID(), plugin.Ed25519Key()); err != nil {
			log := wool.Get(context.Background()).In("configurePermissionServerKeys")
			if _, coreErr := service.AuthorityCore(); coreErr != nil {
				log.Warn("the authority core is not configured; every host interface call answers Unavailable", wool.ErrField(err))
			} else {
				log.Error("the authority core is configured and serving, and its boot reconciliation did not complete; this host runs no reconcile pass, so its next start retries it", wool.ErrField(err))
			}
		}
	}
	return nil
}

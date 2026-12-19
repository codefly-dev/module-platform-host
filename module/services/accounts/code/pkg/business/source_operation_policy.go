package business

import (
	gen "accounts/pkg/gen/saas/accounts/v1"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
)

// Accounts serves these RPCs itself. The installed caller supplies the binding,
// owner and source IDs. Accounts still checks the selected source on each call.
func sourceOperationPolicy() domain.Module {
	scopes := func(actions ...string) authority.Scopes {
		return authority.Scopes{{ResourceKind: SourceOperationResourceKind, Actions: actions}}
	}
	return domain.Module{
		Name: SourceOperationAudience, Principal: SourceOperationAudience,
		Kind: domain.KindModule, Generation: 1, OwnerAware: true, Enforcement: domain.EnforcementHop,
		ResourceKinds: scopes("invoke", "read"),
		Methods: map[string]domain.MethodPolicy{
			gen.DatasourceService_ListSourceOperations_FullMethodName: {Requires: scopes("read")},
			SourceOperationMethod: {Requires: scopes("invoke")},
			gen.DatasourceService_LookupInvokeSourceOperation_FullMethodName: {Requires: scopes("read")},
		},
	}
}

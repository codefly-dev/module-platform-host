//go:build !hostedapps

package adapters

import "accounts/pkg/business"

// RegisterSolutionApps refuses a partial rollout with ordinary release pins.
func RegisterSolutionApps(*business.Service) {
	panic("CODEFLY_HOST_SOLUTION_APPS requires Accounts built with -tags hostedapps")
}

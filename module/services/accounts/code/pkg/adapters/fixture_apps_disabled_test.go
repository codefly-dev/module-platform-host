//go:build !hostedapps

package adapters

import (
	conformance "github.com/codefly-dev/authority/libraries/conformance/go"

	"accounts/pkg/business"
)

// The default build uses the released conformance library, which predates Apps.
func appProfiles() []conformance.Profile { return nil }

func enableFixtureApps(*business.Service) {}

func configureAppFixture(*conformance.Fixture, *business.Service, string) {}

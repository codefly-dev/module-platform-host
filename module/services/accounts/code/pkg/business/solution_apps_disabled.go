//go:build !hostedapps

package business

import "github.com/codefly-dev/authority/libraries/authority-core/go/authority"

// A build without hosted apps cannot originate app decisions.
func markAppDecision(map[string]any, authority.Decision) {}

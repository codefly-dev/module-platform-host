//go:build !hostedapps

package business

import "github.com/codefly-dev/authority/libraries/authority-core/go/authority"

// The published authority release has no app decisions.
func markAppDecision(map[string]any, authority.Decision) {}

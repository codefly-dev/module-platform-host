package infra

import "testing"

// A checkout can be renamed or gathered under a different parent directory.
func TestControlPlaneSiteUsesServiceRelativePath(t *testing.T) {
	for _, path := range []string{
		"/src/module-platform-host/module/services/accounts/code/pkg/infra/store.go",
		"/tmp/product/modules/host/services/accounts/code/pkg/infra/store.go",
	} {
		if got := trimToProjectPath(path); got != "pkg/infra/store.go" {
			t.Errorf("trimToProjectPath(%q) = %q", path, got)
		}
	}
}

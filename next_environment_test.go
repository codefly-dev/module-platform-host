package main

import (
	"os/exec"
	"testing"
)

// Next rewrites the type imports when switching between development and
// build output. Either mode must leave the qualified checkout unchanged.
func TestFrontendNextEnvironmentIsGitIgnored(t *testing.T) {
	const file = "module/services/frontend/code/next-env.d.ts"
	// check-ignore excludes tracked paths even when an ignore rule matches.
	if out, err := exec.Command("git", "check-ignore", "-q", "--", file).CombinedOutput(); err != nil {
		t.Fatalf("%s must be untracked and ignored: %v %s", file, err, out)
	}
}

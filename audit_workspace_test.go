package main

import (
	"os"
	"slices"
	"testing"

	"gopkg.in/yaml.v3"
)

// Codefly plans from the source modules, but compile and sync-drift resolve
// their service graphs in local. A plan alone cannot catch a withdrawn gateway.
func TestAuditGatewaysInSourceCI(t *testing.T) {
	raw, err := os.ReadFile("workspace.codefly.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var workspace struct {
		Environments []struct {
			Name     string
			Excluded []struct{ Service string } `yaml:"exclude-services"`
		}
	}
	if err := yaml.Unmarshal(raw, &workspace); err != nil {
		t.Fatal(err)
	}
	exclusions := map[string][]string{}
	for _, env := range workspace.Environments {
		exclusions[env.Name] = nil
		for _, entry := range env.Excluded {
			exclusions[env.Name] = append(exclusions[env.Name], entry.Service)
		}
	}
	for _, name := range []string{"local", "local-dogfood", "aws"} {
		excluded, ok := exclusions[name]
		if !ok {
			t.Fatalf("missing %s environment", name)
		}
		for _, service := range []string{"audit-warehouse/audit-read", "audit-warehouse/audit-write"} {
			if want := name != "local"; slices.Contains(excluded, service) != want {
				t.Errorf("%s must set exclusion of %s to %t", name, service, want)
			}
		}
	}
}

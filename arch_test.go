package engine_test

import (
	"os/exec"
	"strings"
	"testing"
)

// Check transitive dependencies as well as direct imports, including test packages.
func TestEngineDependencies(t *testing.T) {
	forbidden := []string{
		"github.com/looksmm/AxottleV2",
		"github.com/looksmm/AxottleV2-agent",
		"github.com/looksmm/AxottleV2-web",
	}
	out, err := exec.CommandContext(t.Context(), "go", "list", "-mod=readonly", "-deps", "-test", "./...").CombinedOutput()
	if err != nil {
		t.Fatalf("go list: %v\n%s", err, out)
	}
	for dep := range strings.Lines(string(out)) {
		name, _, _ := strings.Cut(strings.TrimSpace(dep), " ")
		for _, module := range forbidden {
			if name == module || strings.HasPrefix(name, module+"/") {
				t.Errorf("unexpected Engine dependency: %s", name)
			}
		}
	}
}

// The standalone compiler and transport must also work without the panel API.
func TestLowLevelPackages(t *testing.T) {
	out, err := exec.CommandContext(t.Context(), "go", "list", "-mod=readonly", "-deps",
		"./applyreceipt/...", "./bridgecompile/...", "./enginebridge/...", "./enginerun/...").CombinedOutput()
	if err != nil {
		t.Fatalf("go list: %v\n%s", err, out)
	}
	const api = "github.com/looksmm/AxottleV2-engine/runtime/coreapi"
	for _, dep := range strings.Fields(string(out)) {
		if dep == api || strings.HasPrefix(dep, api+"/") {
			t.Errorf("compiler or transport depends on %s", dep)
		}
	}
}

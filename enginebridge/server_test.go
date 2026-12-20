package enginebridge

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestServeChecksSocketBeforeOpeningApplication(t *testing.T) {
	// Use a short socket path on macOS.
	dir, err := os.MkdirTemp("/tmp", "engine-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	socket := filepath.Join(dir, "api.sock")
	calls := 0
	sentinel := errors.New("application could not start")
	open := func(context.Context) (Application, error) {
		calls++
		return nil, sentinel
	}
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := Serve(t.Context(), socket, "dev", open); err == nil || calls != 0 {
		t.Fatalf("shared directory accepted: %v, calls=%d", err, calls)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 2; i++ {
		if err := Serve(t.Context(), socket, "dev", open); !errors.Is(err, sentinel) || calls != i {
			t.Fatalf("socket not released after failed startup: %v, calls=%d", err, calls)
		}
	}
}

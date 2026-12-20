package enginebridge

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// Application is the private HTTP API supplied by the panel.
type Application interface {
	http.Handler
	Ready(context.Context) error
	Close() error
}

// Serve owns the private socket, starts the API only after taking the lock,
// and reports the engine identity only when the application is ready.
func Serve(ctx context.Context, socket, version string, open func(context.Context) (Application, error)) error {
	if !filepath.IsAbs(socket) {
		return errors.New("engine socket must be an absolute path")
	}
	// Only the service account may replace the listener, including after a crash.
	dir := filepath.Dir(socket)
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(owner.Uid) != os.Geteuid() || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return errors.New("engine socket directory must be private and owned by the service account")
	}
	listener, err := ListenUnix(socket)
	if err != nil {
		return err
	}
	defer listener.Close()
	app, err := open(ctx)
	if err != nil {
		return err
	}
	defer app.Close()
	mux := http.NewServeMux()
	identity := IdentityHandler(version)
	mux.HandleFunc(IdentityPath, func(w http.ResponseWriter, r *http.Request) {
		probe, cancel := context.WithTimeout(r.Context(), time.Second)
		defer cancel()
		if err := app.Ready(probe); err != nil {
			http.Error(w, "database unavailable", 503)
			return
		}
		identity.ServeHTTP(w, r)
	})
	mux.Handle("/", RestorePeer(app))
	srv := http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 20 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32768}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(listener) }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	return srv.Shutdown(shutdown)
}

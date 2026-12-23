package flowstore

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/looksmm/AxottleV2-engine/runtime/coredata"
	"github.com/looksmm/AxottleV2-engine/runtime/internal/testdb"
	"github.com/looksmm/AxottleV2-sdk/flowconfig"
	"github.com/looksmm/AxottleV2-sdk/tcprelay"
)

func TestConfiguratorRevisionAndRelaySelection(t *testing.T) {
	db := testdb.Open(t, coredata.MigrateNative)
	ctx := t.Context()
	if _, err := db.ExecContext(ctx, `INSERT INTO projects(id,name) VALUES ('p','One');
    INSERT INTO connection_bundles(id,project_id,name) VALUES ('f','p','Flow')`); err != nil {
		t.Fatal(err)
	}
	write := func(edit bool, body string, status int) map[string]any {
		t.Helper()
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPut, "/", strings.NewReader(body))
		Serve(w, r, db, "p", "f", edit)
		var data map[string]any
		if w.Code != status || json.Unmarshal(w.Body.Bytes(), &data) != nil {
			t.Fatalf("got %d %s, expected %d and JSON", w.Code, w.Body, status)
		}
		return data
	}
	write(false, `{"fingerprint":"chrome"}`, http.StatusForbidden)
	first := write(true, `{"fingerprint":"firefox"}`, http.StatusOK)
	rev, ok := first["flow_updated_at"].(string)
	if _, err := time.Parse(time.RFC3339Nano, rev); !ok || err != nil {
		t.Fatalf("missing revision: %v", first)
	}
	update := fmt.Sprintf(`{"fingerprint":"chrome","expected_flow_updated_at":%q}`, rev)
	write(true, update, http.StatusOK)
	stale := strings.Replace(update, "chrome", "edge", 1)
	if result := write(true, stale, http.StatusConflict); result["code"] != "flow.changed" {
		t.Fatalf("unexpected conflict: %v", result)
	}
	if cfg, _, err := Load(ctx, db, "f"); err != nil || cfg.Fingerprint != "chrome" {
		t.Fatalf("stale edit overwrote flow: %v %v", cfg, err)
	}
	legacy := flowconfig.Relays(`{"bridge":"unknown"}`)
	if _, err := ResolveRelayPaths(ctx, db, "p", nil, legacy); !errors.Is(err, tcprelay.ErrBinding) {
		t.Fatalf("unavailable legacy relay: %v", err)
	}
}

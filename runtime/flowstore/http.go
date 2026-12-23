package flowstore

import (
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"time"

	"github.com/looksmm/AxottleV2-sdk/flowconfig"
)

// Serve is called only after checking method, operator and Flow access.
func Serve(w http.ResponseWriter, r *http.Request, db *sql.DB, project, flow string, canEdit bool) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "private, no-store")
	var cfg flowconfig.Settings
	var at time.Time
	var err error
	var rev flowRevision
	if r.Method == http.MethodGet {
		cfg, at, err = Load(r.Context(), db, flow)
	} else {
		var body struct {
			Expected         *time.Time                `json:"expected_flow_updated_at"`
			Edit             json.RawMessage           `json:"relay_edit"`
			Relays           json.RawMessage           `json:"tcp_relays"`
			Mode             *string                   `json:"mode"`
			Fingerprint      *string                   `json:"fingerprint"`
			DisableXHTTPPing *bool                     `json:"disable_xhttp_ping"`
			XHTTP            *flowconfig.XHTTP         `json:"xhttp"`
			Preset           *flowconfig.PresetRequest `json:"preset"`
		}
		raw, readErr := io.ReadAll(http.MaxBytesReader(w, r.Body, 8<<10))
		bodyErr := json.Unmarshal(raw, &body)
		rev.expected = body.Expected
		if !canEdit {
			err = errPresetDenied
		} else if readErr != nil || bodyErr != nil {
			err = flowconfig.ErrInvalid
		} else if body.Edit != nil || body.Relays != nil {
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(map[string]string{"code": "flow.relay_graph_required", "error": "Настройте ретранслятор на схеме Flow. Обновите редактор."})
			return
		} else if body.Preset != nil {
			if body.Mode != nil || body.Fingerprint != nil || body.DisableXHTTPPing != nil || body.XHTTP != nil {
				err = errPresetInvalid
			} else if err = changePreset(r.Context(), db, project, flow, *body.Preset, &rev); err == nil {
				cfg, at, err = Load(r.Context(), db, flow)
			}
		} else {
			cfg, at, err = save(r.Context(), db, project, flow, body.Mode, body.Fingerprint, body.DisableXHTTPPing, body.XHTTP, &rev)
		}
	}
	var presets []flowconfig.Preset
	var bal json.RawMessage
	if err == nil && canEdit {
		presets, err = listPresets(r.Context(), db, project)
		if err == nil && !rev.updated.IsZero() {
			bal = rev.balancer
		} else if err == nil {
			err = db.QueryRowContext(r.Context(), `SELECT coalesce(balancer_settings_json,'{}'::jsonb) FROM connection_bundles WHERE project_id=$1 AND id=$2`, project, flow).Scan(&bal)
		}
	}
	if err != nil {
		status, msg := http.StatusServiceUnavailable, "Настройки конфигуратора недоступны."
		switch err {
		case flowconfig.ErrInvalid, errPresetInvalid:
			status, msg = http.StatusBadRequest, err.Error()
		case errPresetDenied:
			status, msg = http.StatusForbidden, err.Error()
		case errPresetMissing:
			status, msg = http.StatusNotFound, err.Error()
		case errFlowChanged:
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(map[string]string{"code": "flow.changed", "error": err.Error()})
			return
		case errPresetExists:
			status, msg = http.StatusConflict, err.Error()
		}
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
		return
	}
	result := map[string]any{"can_edit": canEdit, "flow_id": flow, "mode": cfg.Mode, "fingerprint": cfg.Fingerprint, "disable_xhttp_ping": cfg.DisableXHTTPPing, "xhttp": cfg.XHTTP, "fingerprints": flowconfig.Fingerprints(), "modes": flowconfig.ConfiguratorModeCatalog()}
	if canEdit {
		if !rev.updated.IsZero() {
			result["flow_updated_at"] = rev.updated
		}
		result["presets"] = presets
		result["recommended"] = flowconfig.RecommendedPreset()
		result["balancer_settings"] = bal
	}
	if service := systemStatus(r.Context(), db, project, flow); service != nil {
		result["transit_service"] = service
	}
	if !at.IsZero() {
		result["updated_at"] = at.UTC().Format(time.RFC3339Nano)
	}
	_ = json.NewEncoder(w).Encode(result)
}

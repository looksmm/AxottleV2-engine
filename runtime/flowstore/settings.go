package flowstore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/looksmm/AxottleV2-sdk/flowconfig"
)

var errFlowChanged = errors.New("Параметры Flow изменились в другом окне. Обновите схему перед сохранением.")

var (
	errPresetMissing = errors.New("Шаблон не найден в этом проекте.")
	errPresetExists  = errors.New("Шаблон с таким именем уже есть. Выберите его и нажмите «Обновить».")
	errPresetInvalid = errors.New("Проверьте действие и название шаблона. Допустимо от 1 до 64 символов.")
	errPresetDenied  = errors.New("Для работы с шаблонами нужно право редактирования Flow.")
)

var schema struct {
	sync.Mutex
	db *sql.DB
}

func Ensure(ctx context.Context, db *sql.DB) error {
	if db == nil {
		return errors.New("configurator unavailable")
	}
	schema.Lock()
	defer schema.Unlock()
	if schema.db == db {
		return nil
	}
	_, err := db.ExecContext(ctx, `
 CREATE TABLE IF NOT EXISTS axottle_flow_configurator (
 bundle_id text PRIMARY KEY, mode text NOT NULL DEFAULT 'inject_hosts',
 fingerprint text NOT NULL DEFAULT '', updated_at timestamptz NOT NULL DEFAULT now());
 ALTER TABLE axottle_flow_configurator ADD COLUMN IF NOT EXISTS fingerprint text NOT NULL DEFAULT '';
 ALTER TABLE axottle_flow_configurator ADD COLUMN IF NOT EXISTS disable_xhttp_ping boolean NOT NULL DEFAULT false;
 CREATE TABLE IF NOT EXISTS axottle_flow_presets (
 project_id text NOT NULL, name text NOT NULL, mode text NOT NULL, fingerprint text NOT NULL,
 balancer_settings jsonb NOT NULL, PRIMARY KEY(project_id,name));
 ALTER TABLE axottle_flow_presets ADD COLUMN IF NOT EXISTS disable_xhttp_ping boolean NOT NULL DEFAULT false;
 ALTER TABLE axottle_flow_configurator ADD COLUMN IF NOT EXISTS tcp_relays text NOT NULL DEFAULT '';
 ALTER TABLE axottle_flow_configurator ADD COLUMN IF NOT EXISTS xhttp jsonb NOT NULL DEFAULT '{}';
 ALTER TABLE axottle_flow_presets ADD COLUMN IF NOT EXISTS xhttp jsonb NOT NULL DEFAULT '{}'`)
	if err == nil {
		schema.db = db
	}
	return err
}

func Load(ctx context.Context, db *sql.DB, flow string) (flowconfig.Settings, time.Time, error) {
	var cfg flowconfig.Settings
	var at time.Time
	if err := Ensure(ctx, db); err != nil {
		return cfg, at, err
	}
	err := db.QueryRowContext(ctx, `SELECT mode,fingerprint,disable_xhttp_ping,xhttp,tcp_relays,updated_at FROM axottle_flow_configurator WHERE bundle_id=$1`, flow).Scan(&cfg.Mode, &cfg.Fingerprint, &cfg.DisableXHTTPPing, &cfg.XHTTP, &cfg.Relays, &at)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	if !flowconfig.ValidConfiguratorMode(cfg.Mode) {
		cfg.Mode = flowconfig.ConfiguratorModeInjectHosts
	}
	if cfg.Fingerprint != "" && !flowconfig.ValidFingerprint(cfg.Fingerprint) {
		return cfg, at, errors.New("invalid configured fingerprint")
	}
	return cfg, at, err
}

// Keep the version of this write, never a later editor's revision. Older API
// clients omit the precondition. All mutations share the same parent lock.
type flowRevision struct {
	expected *time.Time
	updated  time.Time
	balancer json.RawMessage
}

func (v *flowRevision) lock(ctx context.Context, tx *sql.Tx, project, flow string) error {
	if err := tx.QueryRowContext(ctx, `SELECT updated_at, coalesce(balancer_settings_json,'{}'::jsonb)
 FROM connection_bundles WHERE project_id=$1 AND id=$2 FOR UPDATE`, project, flow).Scan(&v.updated, &v.balancer); err != nil {
		return err
	}
	if v.expected != nil && !v.expected.Equal(v.updated) {
		return errFlowChanged
	}
	return nil
}

func (v *flowRevision) commit(ctx context.Context, tx *sql.Tx, flow string) error {
	if err := tx.QueryRowContext(ctx, `SELECT updated_at,coalesce(balancer_settings_json,'{}'::jsonb) FROM connection_bundles WHERE id=$1`, flow).Scan(&v.updated, &v.balancer); err != nil {
		return err
	}
	return tx.Commit()
}

// Omitted fields keep their current values, including for older mode-only clients.
// Setting fingerprint to the empty string explicitly restores per-block defaults.
func Save(ctx context.Context, db *sql.DB, project, flow string, mode, fp *string) (flowconfig.Settings, time.Time, error) {
	return save(ctx, db, project, flow, mode, fp, nil, nil, &flowRevision{})
}

func save(ctx context.Context, db *sql.DB, project, flow string, mode, fp *string, disabled *bool, transport *flowconfig.XHTTP, rev *flowRevision) (flowconfig.Settings, time.Time, error) {
	var cfg flowconfig.Settings
	var at time.Time
	if mode == nil && fp == nil && disabled == nil && transport == nil {
		return cfg, at, flowconfig.ErrInvalid
	}
	if mode != nil {
		m := strings.ToLower(strings.TrimSpace(*mode))
		if !flowconfig.ValidConfiguratorMode(m) {
			return cfg, at, flowconfig.ErrInvalid
		}
		mode = &m
	}
	if fp != nil {
		f := strings.ToLower(strings.TrimSpace(*fp))
		if f != "" && !flowconfig.ValidFingerprint(f) {
			return cfg, at, flowconfig.ErrInvalid
		}
		fp = &f
	}
	if err := Ensure(ctx, db); err != nil {
		return cfg, at, err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return cfg, at, err
	}
	defer tx.Rollback()
	if err = rev.lock(ctx, tx, project, flow); err != nil {
		return cfg, at, err
	}
	cfg, at, err = saveLocked(ctx, tx, flow, mode, fp, disabled, transport, nil)
	if err != nil {
		return cfg, at, err
	}
	return cfg, at, rev.commit(ctx, tx, flow)
}

// SaveXHTTPLocked shares the configurator write with a Flow settings PATCH.
// The caller has already checked the revision and locked the parent bundle.
func SaveXHTTPLocked(ctx context.Context, tx *sql.Tx, flow string, transport flowconfig.XHTTP) error {
	_, _, err := saveLocked(ctx, tx, flow, nil, nil, nil, &transport, nil)
	return err
}

// The caller holds the bundle row lock. Mark a previously applied Flow dirty
// only when delivery settings actually change. A preset and a field edit use
// the same write path, with no intermediate state visible to compilation.
func saveLocked(ctx context.Context, tx *sql.Tx, flow string, mode, fp *string, disabled *bool, transport *flowconfig.XHTTP, balancer json.RawMessage) (flowconfig.Settings, time.Time, error) {
	var before flowconfig.Settings
	err := tx.QueryRowContext(ctx, `SELECT mode,fingerprint,disable_xhttp_ping,xhttp,tcp_relays FROM axottle_flow_configurator WHERE bundle_id=$1`, flow).Scan(&before.Mode, &before.Fingerprint, &before.DisableXHTTPPing, &before.XHTTP, &before.Relays)
	if errors.Is(err, sql.ErrNoRows) {
		before.Mode = flowconfig.ConfiguratorModeInjectHosts
	} else if err != nil {
		return flowconfig.Settings{}, time.Time{}, err
	}
	cfg := before
	if transport != nil {
		if !transport.Valid() {
			return flowconfig.Settings{}, time.Time{}, flowconfig.ErrInvalid
		}
		cfg.XHTTP = *transport
	}
	if disabled != nil {
		cfg.DisableXHTTPPing = *disabled
	}
	if mode != nil {
		cfg.Mode = *mode
	}
	if fp != nil {
		cfg.Fingerprint = *fp
	}
	var at time.Time
	err = tx.QueryRowContext(ctx, `INSERT INTO axottle_flow_configurator(bundle_id,mode,fingerprint,disable_xhttp_ping,xhttp)
 VALUES($1,$2,$3,$4,$5::jsonb) ON CONFLICT(bundle_id) DO UPDATE SET mode=excluded.mode,
 fingerprint=excluded.fingerprint,disable_xhttp_ping=excluded.disable_xhttp_ping,xhttp=excluded.xhttp,updated_at=now() RETURNING updated_at`, flow, cfg.Mode, cfg.Fingerprint, cfg.DisableXHTTPPing, cfg.XHTTP.RawJSON()).Scan(&at)
	if err != nil {
		return cfg, at, err
	}
	_, err = tx.ExecContext(ctx, `UPDATE connection_bundles SET
 balancer_settings_json=coalesce($2::jsonb,balancer_settings_json),
 status=CASE WHEN status='applied' THEN 'ready_to_apply' ELSE status END,
 work_state=CASE WHEN work_state='applied' THEN 'dirty' ELSE work_state END, updated_at=greatest(clock_timestamp(),updated_at+interval '1 microsecond')
 WHERE id=$1 AND ($3 OR ($2::jsonb IS NOT NULL AND balancer_settings_json IS DISTINCT FROM $2::jsonb))`, flow, []byte(balancer), cfg != before)
	return cfg, at, err
}

func listPresets(ctx context.Context, db *sql.DB, project string) ([]flowconfig.Preset, error) {
	rows, err := db.QueryContext(ctx, `SELECT name,mode,fingerprint,disable_xhttp_ping,xhttp,balancer_settings FROM axottle_flow_presets
 WHERE project_id=$1 ORDER BY lower(name),name`, project)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := []flowconfig.Preset{}
	for rows.Next() {
		var p flowconfig.Preset
		if err := rows.Scan(&p.Name, &p.Mode, &p.Fingerprint, &p.DisableXHTTPPing, &p.XHTTP, &p.Balancer); err != nil {
			return nil, err
		}
		list = append(list, p)
	}
	return list, rows.Err()
}

func changePreset(ctx context.Context, db *sql.DB, project, flow string, req flowconfig.PresetRequest, rev *flowRevision) error {
	name := strings.TrimSpace(req.Name)
	if req.Action != "recommend" && req.Action != "least_ping" && (name == "" || utf8.RuneCountInString(name) > 64 || strings.IndexFunc(name, unicode.IsControl) >= 0) {
		return errPresetInvalid
	}
	if err := Ensure(ctx, db); err != nil {
		return err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Lock the Flow before reading its settings to take one consistent snapshot
	// and to make applying a preset atomic with respect to the native editor.
	if err := rev.lock(ctx, tx, project, flow); err != nil {
		return err
	}
	bal := rev.balancer
	switch req.Action {
	case "create", "update":
		var cfg flowconfig.Settings
		err = tx.QueryRowContext(ctx, `SELECT mode,fingerprint,disable_xhttp_ping,xhttp FROM axottle_flow_configurator WHERE bundle_id=$1 FOR UPDATE`, flow).Scan(&cfg.Mode, &cfg.Fingerprint, &cfg.DisableXHTTPPing, &cfg.XHTTP)
		if errors.Is(err, sql.ErrNoRows) {
			cfg.Mode = flowconfig.ConfiguratorModeInjectHosts
		} else if err != nil {
			return err
		}
		var result sql.Result
		if req.Action == "create" {
			result, err = tx.ExecContext(ctx, `INSERT INTO axottle_flow_presets (project_id,name,mode,fingerprint,balancer_settings,disable_xhttp_ping,xhttp)
   VALUES($1,$2,$3,$4,$5::jsonb,$6,$7::jsonb) ON CONFLICT DO NOTHING`, project, name, cfg.Mode, cfg.Fingerprint, string(bal), cfg.DisableXHTTPPing, cfg.XHTTP.RawJSON())
		} else {
			result, err = tx.ExecContext(ctx, `UPDATE axottle_flow_presets SET mode=$3,fingerprint=$4,balancer_settings=$5::jsonb,disable_xhttp_ping=$6,xhttp=$7::jsonb
    WHERE project_id=$1 AND name=$2`, project, name, cfg.Mode, cfg.Fingerprint, string(bal), cfg.DisableXHTTPPing, cfg.XHTTP.RawJSON())
		}
		if err != nil {
			return err
		}
		if n, _ := result.RowsAffected(); n == 0 {
			if req.Action == "create" {
				return errPresetExists
			}
			return errPresetMissing
		}
	case "delete":
		result, err := tx.ExecContext(ctx, `DELETE FROM axottle_flow_presets WHERE project_id=$1 AND name=$2`, project, name)
		if err != nil {
			return err
		}
		if n, _ := result.RowsAffected(); n == 0 {
			return errPresetMissing
		}
	case "least_ping":
		var settings map[string]json.RawMessage
		if json.Unmarshal(bal, &settings) != nil || settings == nil {
			return flowconfig.ErrInvalid
		}
		settings["strategy"] = json.RawMessage(`{"type":"leastPing"}`)
		bal, err = json.Marshal(settings)
		if err != nil {
			return err
		}
		if _, _, err = saveLocked(ctx, tx, flow, nil, nil, nil, nil, bal); err != nil {
			return err
		}
	case "apply", "recommend":
		p := flowconfig.RecommendedPreset()
		if req.Action == "apply" {
			err = tx.QueryRowContext(ctx, `SELECT mode,fingerprint,disable_xhttp_ping,xhttp,balancer_settings FROM axottle_flow_presets WHERE project_id=$1 AND name=$2 FOR SHARE`, project, name).Scan(&p.Mode, &p.Fingerprint, &p.DisableXHTTPPing, &p.XHTTP, &p.Balancer)
			if errors.Is(err, sql.ErrNoRows) {
				return errPresetMissing
			}
			if err != nil {
				return err
			}
		}
		if !flowconfig.ValidConfiguratorMode(p.Mode) || (p.Fingerprint != "" && !flowconfig.ValidFingerprint(p.Fingerprint)) {
			return flowconfig.ErrInvalid
		}
		if _, _, err = saveLocked(ctx, tx, flow, &p.Mode, &p.Fingerprint, &p.DisableXHTTPPing, &p.XHTTP, p.Balancer); err != nil {
			return err
		}
	default:
		return errPresetInvalid
	}
	return rev.commit(ctx, tx, flow)
}

// Package healthstore loads persisted global health policy settings from PostgreSQL.
package healthstore

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/looksmm/AxottleV2-sdk/healthpolicy"
)

type Reader interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func Load(ctx context.Context, db Reader) (healthpolicy.Policy, string, error) {
	var raw []byte
	var at time.Time
	err := db.QueryRowContext(ctx, `SELECT value_json,updated_at FROM system_settings WHERE key='health.settings'`).Scan(&raw, &at)
	if errors.Is(err, sql.ErrNoRows) {
		return healthpolicy.Default(), "initial", nil
	}
	if err != nil {
		return healthpolicy.Policy{}, "", err
	}
	p, err := healthpolicy.Default().Apply(raw, false)
	return p, at.UTC().Format(time.RFC3339Nano), err
}

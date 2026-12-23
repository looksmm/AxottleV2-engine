// Package subpool stores operator-selected SUB assignments separately from
// the controller inventory and franchise publication leases.
package subpool

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

const Prefix = "delivery.domain.v1."

type Entry struct {
	Project    string    `json:"project"`
	Connection string    `json:"connection"`
	Domain     string    `json:"domain"`
	Node       string    `json:"node"`
	IP         string    `json:"ip"`
	TXT        string    `json:"txt"`
	VerifiedAt time.Time `json:"verified_at"`
	CheckedAt  time.Time `json:"checked_at"`
	Initial    bool      `json:"initial,omitempty"`
	HTTPS      bool      `json:"https"`
}

func Key(host string) string { return Prefix + host }
func (e Entry) Ready() bool {
	age := time.Since(e.VerifiedAt)
	return e.TXT != "" && age >= 0 && age < 15*time.Minute
}

type reader interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func Read(ctx context.Context, q reader, host string, lock bool) (Entry, error) {
	key := Key(host)
	if lock {
		// Lock missing entries as well, so creation and first use cannot race.
		var held bool
		if err := q.QueryRowContext(ctx, "SELECT pg_try_advisory_xact_lock(hashtextextended($1,0))", key).Scan(&held); err != nil || !held {
			return Entry{}, errors.New("повторите операцию с доменом")
		}
	}
	var b []byte
	err := q.QueryRowContext(ctx, "SELECT value_json FROM system_settings WHERE key=$1", key).Scan(&b)
	if errors.Is(err, sql.ErrNoRows) {
		return Entry{}, nil
	}
	if err != nil {
		return Entry{}, err
	}
	return decode(key, b)
}

func decode(key string, b []byte) (Entry, error) {
	var e Entry
	if json.Unmarshal(b, &e) != nil || e.Domain == "" || Key(e.Domain) != key || e.Project == "" || e.Connection == "" || e.TXT == "" || e.Node == "" || e.IP == "" {
		return Entry{}, errors.New("не удалось прочитать назначение домена")
	}
	return e, nil
}

type batchReader interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

// ReadMany resolves only the requested hosts. As with Read, callers must
// match the project and connection before using an assignment.
func ReadMany(ctx context.Context, q batchReader, hosts []string) (map[string]Entry, error) {
	if len(hosts) == 0 {
		return nil, nil
	}
	keys := make([]string, len(hosts))
	for i, host := range hosts {
		keys[i] = Key(host)
	}
	raw, err := json.Marshal(keys)
	if err != nil {
		return nil, err
	}
	rows, err := q.QueryContext(ctx, `SELECT key,value_json FROM system_settings
 WHERE key IN (SELECT jsonb_array_elements_text($1::jsonb))`, raw)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	entries := make(map[string]Entry)
	for rows.Next() {
		var key string
		var value []byte
		if err := rows.Scan(&key, &value); err != nil {
			return nil, err
		}
		entry, err := decode(key, value)
		if err != nil {
			return nil, err
		}
		entries[entry.Domain] = entry
	}
	return entries, rows.Err()
}

// List loads a connection's assignments without resolving public DNS. A
// mismatched key must never be shown as an assignment to another name.
func List(ctx context.Context, q batchReader, project, connection string) (map[string]Entry, error) {
	rows, err := q.QueryContext(ctx, `SELECT key,value_json FROM system_settings
 WHERE key LIKE 'delivery.domain.v1.%' AND value_json->>'project'=$1 AND value_json->>'connection'=$2`, project, connection)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := map[string]Entry{}
	for rows.Next() {
		var key string
		var raw []byte
		if err := rows.Scan(&key, &raw); err != nil {
			return nil, err
		}
		e, err := decode(key, raw)
		if err != nil {
			return nil, err
		}
		items[e.Domain] = e
	}
	return items, rows.Err()
}

var ErrConflict = errors.New("изменилось назначение домена")

// Save is used under the host lock acquired by Read(..., true). The database
// also enforces that a connection cannot take another connection's name.
func Save(ctx context.Context, tx *sql.Tx, e Entry) error {
	data, err := json.Marshal(e)
	if err != nil {
		return err
	}
	if _, err = decode(Key(e.Domain), data); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO system_settings(key,value_json,updated_at)
 VALUES($1,$2::jsonb,clock_timestamp()) ON CONFLICT(key) DO UPDATE
 SET value_json=excluded.value_json,updated_at=excluded.updated_at
 WHERE system_settings.value_json->>'project'=$3 AND system_settings.value_json->>'connection'=$4`, Key(e.Domain), string(data), e.Project, e.Connection)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrConflict
	}
	return nil
}

// ReassignDraft only moves a reservation. The server's own domain, publication,
// access grants and node configuration belong to different operations.
func ReassignDraft(prev Entry, project, connection, host, node, ip, txt string) (Entry, error) {
	if host == "" || node == "" || ip == "" || txt == "" || project == "" || connection == "" ||
		prev.Domain != "" && (prev.Domain != host || prev.Project != project || prev.Connection != connection ||
			prev.Initial || prev.Node == node || prev.IP == ip || prev.TXT == txt) {
		return Entry{}, ErrConflict
	}
	return Entry{Project: project, Connection: connection, Domain: host, Node: node, IP: ip, TXT: txt}, nil
}

// LockDraft competes with publication on the service row. Call after taking
// the per-host advisory lock and before making a new assignment. A current
// TLS grant, another draft or a historical claim makes this a live migration.
func LockDraft(ctx context.Context, tx *sql.Tx, project, connection, host, id string, revision int64) error {
	var found string
	err := tx.QueryRowContext(ctx, `SELECT id FROM franchise_services
 WHERE project_id=$1 AND id=$2 AND revision=$3 AND draft->>'Connection'=$4
 AND draft->>'Domain'=$5 AND draft @> '{"PartnerDomain":true}'
 AND deletion IS NULL AND live IS NULL AND published IS NULL
 FOR NO KEY UPDATE NOWAIT`, project, id, revision, connection, host).Scan(&found)
	if err != nil {
		return err
	}
	var occupied bool
	err = tx.QueryRowContext(ctx, `SELECT EXISTS(
 SELECT FROM franchise_services WHERE (id<>$1 AND lower(draft->>'Domain')=$2) OR lower(live->>'Domain')=$2
 UNION ALL SELECT FROM franchise_claims WHERE resource='host:'||$2
 UNION ALL SELECT FROM franchise_partner_domains WHERE host=$2 AND expires>now()
 UNION ALL SELECT FROM nodes WHERE lower(domain)=$2 AND status<>'removed'
 UNION ALL SELECT FROM node_domains d JOIN nodes n ON n.id=d.node_id WHERE lower(d.domain)=$2 AND n.status<>'removed'
 UNION ALL SELECT FROM subscription_page_instances WHERE lower(domain)=$2
   OR lower(split_part(split_part(split_part(public_base_url,'://',2),'/',1),':',1))=$2
 UNION ALL SELECT FROM decoy_site_deployments WHERE lower(domain)=$2
 UNION ALL SELECT FROM system_settings WHERE key LIKE 'delivery.pool.v1.%' AND lower(value_json->>'requested')=$2
 UNION ALL SELECT FROM system_settings WHERE key=$3 AND (value_json->>'project' IS DISTINCT FROM $4
   OR value_json->>'connection' IS DISTINCT FROM $5 OR value_json @> '{"initial":true}'))`, id, host, Key(host), project, connection).Scan(&occupied)
	if err != nil {
		return err
	}
	if occupied {
		return ErrConflict
	}
	return nil
}

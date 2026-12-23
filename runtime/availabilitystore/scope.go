package availabilitystore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"

	"github.com/looksmm/AxottleV2-sdk/availability"
)

const scopeKey = "availability_peers.v1."

type PeerScope struct {
	Project  string                  `json:"project"`
	Node     string                  `json:"node_id"`
	Revision int64                   `json:"revision"`
	Policy   availability.PeerPolicy `json:"policy"`
}

type PeerOption struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Country string `json:"country"`
}

func decodeScope(raw []byte, project, id string) PeerScope {
	var s PeerScope
	if len(raw) == 0 || json.Unmarshal(raw, &s) != nil || s.Project != project || s.Node != id || s.Revision < 1 || !s.Policy.Valid() {
		return PeerScope{Project: project, Node: id, Policy: availability.PeerPolicy{Mode: availability.AllCountries, Countries: []string{}, Overrides: map[string]string{}}}
	}
	return s
}

// Lock the target even on the first write, when no setting exists yet.
// Keep temporarily offline sources available for editing.
func LoadPeerScope(ctx context.Context, tx *sql.Tx, project, id string, write bool) (PeerScope, string, []PeerOption, error) {
	lock := " FOR SHARE"
	if write {
		lock = " FOR NO KEY UPDATE"
	}
	var name, ip string
	err := tx.QueryRowContext(ctx, `SELECT name,coalesce(ip::text,'') FROM nodes n WHERE n.project_id=$1 AND n.id=$2 AND `+managed+` AND n.node_type<>'relay'`+lock, project, id).Scan(&name, &ip)
	if err != nil {
		return PeerScope{}, "", nil, err
	}
	var raw []byte
	err = tx.QueryRowContext(ctx, `SELECT value_json FROM system_settings WHERE key=$1`, scopeKey+id).Scan(&raw)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return PeerScope{}, "", nil, err
	}
	scope := decodeScope(raw, project, id)
	rows, err := tx.QueryContext(ctx, `SELECT n.id,n.name,coalesce(n.country_code,'') FROM nodes n
 WHERE n.project_id=$1 AND n.id<>$2 AND n.node_type<>'relay' AND `+managed+` AND coalesce(n.ip::text,'')<>$3
 ORDER BY n.name,n.id`, project, id, ip)
	if err != nil {
		return PeerScope{}, "", nil, err
	}
	defer rows.Close()
	options := []PeerOption{}
	for rows.Next() {
		var v PeerOption
		if err = rows.Scan(&v.ID, &v.Name, &v.Country); err != nil {
			return PeerScope{}, "", nil, err
		}
		v.Country = availability.CountryCode(v.Country)
		options = append(options, v)
	}
	return scope, name, options, rows.Err()
}

func ValidPolicy(policy availability.PeerPolicy, options []PeerOption, previous availability.PeerPolicy) bool {
	if !policy.Valid() {
		return false
	}
	peers := make(map[string]bool, len(options))
	countries := map[string]bool{}
	for _, o := range options {
		peers[o.ID] = true
		countries[o.Country] = true
	}
	for id := range policy.Overrides {
		if !peers[id] {
			return false
		}
	}
	for _, c := range policy.Countries {
		if !countries[c] && !slices.Contains(previous.Countries, c) {
			return false
		}
	}
	return true
}

// SavePeerScope and the audit record share the caller's locked transaction.
func SavePeerScope(ctx context.Context, tx *sql.Tx, s PeerScope, name, actor string) error {
	data, err := json.Marshal(s)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO system_settings(key,value_json,updated_at) VALUES($1,$2::jsonb,clock_timestamp())
 ON CONFLICT(key) DO UPDATE SET value_json=excluded.value_json,updated_at=excluded.updated_at`, scopeKey+s.Node, data)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO audit_log(actor_type,actor_id,action,resource_type,resource_id,resource_name,summary,status,metadata_json,created_at)
 VALUES('admin',$1,'health.availability_scope.update','node',$2,$3,'Изменены обязательные проверки доступности','ok',($4::jsonb-'project')||jsonb_build_object('project_id',$4::jsonb->'project'),clock_timestamp())`,
		actor, s.Node, name, data)
	return err
}

package subpool

import (
	"context"
	"database/sql"
	"encoding/json"
)

// Pool names are global. Do not filter references by the requesting project.
// Only the preview may discount the two rows created when the pool assigned
// an initial name to an empty SUB. Release requires both to be gone.
const protectionSQL = `WITH wanted(host) AS (
 SELECT DISTINCT unnest($1::text[])
), initial AS (
 SELECT w.host,n.id FROM wanted w
 JOIN system_settings s ON s.key='` + Prefix + `'||w.host
 JOIN nodes n ON n.id=s.value_json->>'node' AND n.domain=w.host
 WHERE $2 AND s.value_json @> '{"initial":true,"https":false}'
 AND s.value_json->>'domain'=w.host AND s.value_json->>'project'=n.project_id
 AND s.value_json->>'connection'=n.connection_id AND s.value_json->>'ip'=n.ip
 AND n.status='active' AND n.node_type='subscription' AND n.runtime_mode='subscription_page'
 AND n.management_mode='axottle_managed' AND n.cert_not_after IS NULL AND n.cert_checked_at IS NULL
 AND coalesce(n.cert_issuer,'')='' AND coalesce(n.cert_serial_hex,'')='' AND coalesce(n.cert_last_error,'')=''
 AND NOT EXISTS (SELECT FROM system_settings b WHERE
   (b.key LIKE 'delivery.sub.v1.%' OR b.key LIKE 'delivery.target.v1.%') AND b.value_json->>'node'=n.id)
), occupied(host) AS (
 SELECT substring(resource FROM 6) FROM franchise_claims WHERE resource LIKE 'host:%'
 UNION ALL SELECT h.host FROM franchise_services s
 CROSS JOIN LATERAL (VALUES(s.draft->>'Domain'),(s.live->>'Domain')) h(host)
 UNION ALL SELECT host FROM franchise_partner_domains WHERE expires>now()
 UNION ALL SELECT value_json->>'requested' FROM system_settings WHERE key LIKE 'delivery.pool.v1.%'
 UNION ALL SELECT domain FROM subscription_page_instances
 UNION ALL SELECT split_part(split_part(split_part(public_base_url,'://',2),'/',1),':',1)
 FROM subscription_page_instances WHERE public_base_url<>''
 UNION ALL SELECT domain FROM decoy_site_deployments
 UNION ALL SELECT n.domain FROM nodes n LEFT JOIN initial i ON i.id=n.id AND i.host=n.domain
 WHERE n.status<>'removed' AND i.id IS NULL
 UNION ALL SELECT d.domain FROM node_domains d LEFT JOIN nodes n ON n.id=d.node_id
 LEFT JOIN initial i ON i.id=d.node_id AND i.host=d.domain
 WHERE n.status IS DISTINCT FROM 'removed' AND
 (i.id IS NULL OR d.cert_not_after IS NOT NULL OR d.cert_checked_at IS NOT NULL
  OR d.cert_issuer<>'' OR d.cert_last_error<>'' OR EXISTS (SELECT FROM flow_blocks WHERE node_domain_id=d.id))
), protected AS (
 SELECT DISTINCT w.host FROM wanted w JOIN occupied o ON lower(o.host)=w.host
) `

// Protected batches the deletion preview. A missing key in the result only
// means no reference was found; Core still validates ownership and bindings.
func Protected(ctx context.Context, q batchReader, hosts []string) (map[string]bool, error) {
	out := make(map[string]bool)
	if len(hosts) == 0 {
		return out, nil
	}
	rows, err := q.QueryContext(ctx, protectionSQL+"SELECT host FROM protected", hosts, true)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var host string
		if err := rows.Scan(&host); err != nil {
			return nil, err
		}
		out[host] = true
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// Release deletes only the exact reservation read with Read(..., true) by
// the caller in tx. Check all live references in the same SQL statement as
// deletion. A stale snapshot or new claim must roll back the entire change.
func Release(ctx context.Context, tx *sql.Tx, expected Entry) error {
	if tx == nil || expected.Project == "" || expected.Connection == "" || expected.Node == "" ||
		expected.IP == "" || expected.Domain == "" || expected.TXT == "" {
		return ErrConflict
	}
	raw, err := json.Marshal(expected)
	if err != nil {
		return err
	}
	result, err := tx.ExecContext(ctx, protectionSQL+`DELETE FROM system_settings
 WHERE key=$3 AND value_json=$4::jsonb AND NOT EXISTS (SELECT FROM protected)`,
		[]string{expected.Domain}, false, Key(expected.Domain), string(raw))
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrConflict
	}
	return nil
}

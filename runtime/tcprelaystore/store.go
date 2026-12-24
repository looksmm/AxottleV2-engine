// Package tcprelaystore queries and resolves verified TCP relay listeners in PostgreSQL.
package tcprelaystore

import (
	"context"
	"database/sql"

	"github.com/looksmm/AxottleV2-sdk/tcprelay"
)

// Schema is applied by the Engine migration transaction.
const Schema = `CREATE TABLE IF NOT EXISTS core_tcp_relays(
 node_id text PRIMARY KEY, target_id text NOT NULL, listen_ip text NOT NULL, port integer NOT NULL,
 target_ip text NOT NULL, server_name text NOT NULL, max_connections integer NOT NULL,
 state text NOT NULL CHECK(state IN ('pending','verified','disabled','removing')),
 updated_at timestamptz NOT NULL DEFAULT now());
ALTER TABLE core_tcp_relays ADD COLUMN IF NOT EXISTS backend text NOT NULL DEFAULT 'systemd' CHECK (backend IN ('systemd','nginx'));
ALTER TABLE core_tcp_relays ADD COLUMN IF NOT EXISTS site jsonb, ADD COLUMN IF NOT EXISTS site_pending jsonb;
ALTER TABLE core_tcp_relays ADD COLUMN IF NOT EXISTS target_port integer NOT NULL DEFAULT 443 CHECK(target_port=443 OR target_port BETWEEN 1024 AND 65535)`

type Rows interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

// Only active entry contributions in the current revision authorize a destination.
// A node may also have an unrelated management API or a private transit listener.
const targetsSQL = `SELECT DISTINCT n.id,n.name,n.ip,lower(n.domain) AS domain,n.connection_id,ep.port
 FROM nodes n JOIN node_config_contributions c ON c.node_id=n.id
 JOIN connection_bundles b ON b.id=c.bundle_id AND b.project_id=n.project_id AND b.active_version_id=c.version_id
 CROSS JOIN LATERAL jsonb_array_elements(CASE WHEN jsonb_typeof(c.body_fragment_json->'inbounds')='array'
    THEN c.body_fragment_json->'inbounds' END) i
 CROSS JOIN LATERAL (SELECT CASE WHEN i->>'port' ~ '^[1-9][0-9]{0,4}$' THEN (i->>'port')::int END AS port) ep
 WHERE n.project_id=$1 AND n.status='active' AND n.management_mode='axottle_managed'
 AND n.node_type<>'relay' AND coalesce(n.remnawave_node_id,'')<>'' AND n.ssh_port<>ep.port AND n.node_port<>ep.port
 AND EXISTS (SELECT FROM agents a WHERE a.node_id=n.id AND a.role='node' AND a.status='online'
 AND a.last_heartbeat_at>now()-interval '2 minutes')
 AND c.status='active' AND c.profile_role='entry' AND b.status<>'archived'
 AND i->>'protocol'='vless' AND (ep.port=443 OR ep.port BETWEEN 1024 AND 65535)
 AND (coalesce(i->>'listen','') IN ('',n.ip) OR i->>'listen'=CASE WHEN position(':' in n.ip)>0 THEN '::' ELSE '0.0.0.0' END)
 AND i#>>'{streamSettings,network}'='xhttp' AND i#>>'{streamSettings,security}'='reality'
 AND (i#>'{streamSettings,realitySettings,serverNames}') ? lower(n.domain)`

func Targets(ctx context.Context, db Rows, project, conn string) ([]tcprelay.Target, error) {
	rows, err := db.QueryContext(ctx, targetsSQL+" AND n.connection_id=$2 ORDER BY n.name,n.id,ep.port", project, conn)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := []tcprelay.Target{}
	for rows.Next() {
		var t tcprelay.Target
		if e := rows.Scan(&t.ID, &t.Name, &t.IP, &t.Domain, &t.Conn, &t.Port); e != nil {
			return nil, e
		}
		if tcprelay.RelayIP(t.IP) && tcprelay.ValidDomain(t.Domain) {
			list = append(list, t)
		}
	}
	return list, rows.Err()
}

// Require a live registration and the same inventory, target and membership
// captured when the agent verified the pair. A changed IP requires revalidation.
func Available(ctx context.Context, db Rows, project string) ([]tcprelay.Binding, error) {
	rows, err := db.QueryContext(ctx, `WITH targets AS (`+targetsSQL+`)
 SELECT n.id,n.name,t.id,t.name,r.listen_ip,r.port,r.target_ip,r.server_name,r.max_connections,r.backend, CASE WHEN r.target_port=443 THEN 0 ELSE r.target_port END,
 coalesce(n.domain,''),coalesce(r.site->>'domain','')
 FROM core_tcp_relays r JOIN nodes n ON n.id=r.node_id
 JOIN targets t ON t.id=r.target_id AND t.port=r.target_port AND t.ip=r.target_ip AND t.domain=r.server_name AND t.connection_id=n.connection_id
 WHERE n.project_id=$1 AND n.node_type='relay' AND n.runtime_mode='systemd_relay'
 AND n.status='active' AND n.management_mode='axottle_managed' AND n.ip=r.listen_ip AND n.node_port=r.port
 AND n.ssh_port<>r.port AND r.state='verified' AND coalesce(n.remnawave_node_id,'')=''
 AND EXISTS (SELECT FROM agents a WHERE a.node_id=n.id AND a.role='node' AND a.status='online'
 AND a.last_heartbeat_at>now()-interval '2 minutes') ORDER BY n.name`, project)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []tcprelay.Binding{}
	for rows.Next() {
		var b tcprelay.Binding
		var primary, site string
		if err := rows.Scan(&b.ID, &b.Name, &b.Target, &b.Bridge, &b.ListenIP, &b.Port, &b.TargetIP, &b.ServerName, &b.Limit, &b.Backend, &b.TargetPort, &primary, &site); err != nil {
			return nil, err
		}
		b.ClientAddress = tcprelay.ClientDomain(primary, site)
		if b.Valid() {
			out = append(out, b)
		}
	}
	return out, rows.Err()
}

func Resolve(ctx context.Context, db Rows, project string, selections map[string]string) (map[string]tcprelay.Binding, error) {
	if len(selections) == 0 {
		return nil, nil
	}
	options, err := Available(ctx, db, project)
	if err != nil {
		return nil, err
	}
	out := map[string]tcprelay.Binding{}
	for _, b := range options {
		if selections[b.Target] == b.ID {
			// Service choice does not affect the address, keys or revision
			// of a published client route. Keep it in the UI choices only.
			b.Backend = ""
			out[b.Target] = b
		}
	}
	if len(out) != len(selections) {
		return nil, tcprelay.ErrBinding
	}
	return out, nil
}

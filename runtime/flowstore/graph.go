// Package flowstore persists Flow graphs, configurator settings, presets,
// legacy relay bindings and System squad registrations in PostgreSQL.
package flowstore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/looksmm/AxottleV2-engine/runtime/tcprelaystore"
	"github.com/looksmm/AxottleV2-sdk/flowconfig"
	"github.com/looksmm/AxottleV2-sdk/tcprelay"
)

// ReadGraph is shared by the canvas, compiler, version store and cascade editor.
// A damaged row must not become an empty object on the next save.
func ReadGraph(ctx context.Context, q interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, flow, graph string) ([]flowconfig.GraphBlock, []flowconfig.GraphEdge, error) {
	blocks := []flowconfig.GraphBlock{}
	edges := []flowconfig.GraphEdge{}
	rows, err := q.QueryContext(ctx, `SELECT id,type,position_x,position_y,coalesce(status,'ok'),coalesce(data_json,'{}'::jsonb) FROM flow_blocks WHERE graph_id=$1 AND bundle_id=$2 ORDER BY id`, graph, flow)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		b := flowconfig.GraphBlock{BundleID: flow, GraphID: graph}
		var raw []byte
		if err = rows.Scan(&b.ID, &b.Type, &b.PositionX, &b.PositionY, &b.Status, &raw); err != nil {
			return nil, nil, err
		}
		if err = json.Unmarshal(raw, &b.Data); err != nil || b.Data == nil {
			return nil, nil, errors.New("invalid flow block data")
		}
		blocks = append(blocks, b)
	}
	if err = rows.Err(); err != nil {
		return nil, nil, err
	}
	rows, err = q.QueryContext(ctx, `SELECT id,source_block_id,target_block_id,coalesce(edge_type,'flow'),coalesce(priority,100),coalesce(condition_json,'{}'::jsonb) FROM flow_edges WHERE graph_id=$1 AND bundle_id=$2 ORDER BY id`, graph, flow)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		e := flowconfig.GraphEdge{BundleID: flow, GraphID: graph}
		var raw []byte
		if err = rows.Scan(&e.ID, &e.SourceBlockID, &e.TargetBlockID, &e.EdgeType, &e.Priority, &raw); err != nil {
			return nil, nil, err
		}
		if err = json.Unmarshal(raw, &e.Condition); err != nil || e.Condition == nil {
			return nil, nil, errors.New("invalid flow edge data")
		}
		if err = e.NormalizePriority(); err != nil {
			return nil, nil, err
		}
		edges = append(edges, e)
	}
	if err = rows.Err(); err != nil {
		return nil, nil, err
	}
	return blocks, edges, nil
}

func ResolveRelays(ctx context.Context, db tcprelaystore.Rows, project string, legacy flowconfig.Relays) (map[string]tcprelay.Binding, error) {
	m, err := legacy.Decode()
	if err != nil {
		return nil, err
	}
	return tcprelaystore.Resolve(ctx, db, project, m)
}

func ResolveRelayPaths(ctx context.Context, db tcprelaystore.Rows, project string, paths flowconfig.RelayPaths, legacy flowconfig.Relays) (map[string]tcprelay.Binding, error) {
	if len(paths) == 0 {
		return ResolveRelays(ctx, db, project, legacy)
	}
	if !paths.Consistent(legacy) {
		return nil, tcprelay.ErrBinding
	}
	available, err := tcprelaystore.Available(ctx, db, project)
	if err != nil {
		return nil, err
	}
	matched, bad := paths.Match(available)
	if bad != "" {
		return nil, tcprelay.ErrBinding
	}
	return matched, nil
}

func DraftLegacy(ctx context.Context, tx *sql.Tx, flow string) (flowconfig.Relays, error) {
	var legacy flowconfig.Relays
	err := tx.QueryRowContext(ctx, `SELECT coalesce((SELECT tcp_relays FROM axottle_flow_configurator WHERE bundle_id=$1),'')`, flow).Scan(&legacy)
	return legacy, err
}

// Restoring a historical version must also restore its own legacy binding,
// never the settings of the draft being replaced.
func RestoreRelays(ctx context.Context, tx *sql.Tx, flow, plan string, blocks []flowconfig.GraphBlock) error {
	var old flowconfig.Relays
	if !flowconfig.HasRelay(blocks) && plan != "" {
		var raw []byte
		if err := tx.QueryRowContext(ctx, `SELECT coalesce(p.summary_json#>'{configurator,tcp_relays}','{}'::jsonb)
   FROM flow_compile_plans p WHERE p.bundle_id=$1 AND p.id=$2`, flow, plan).Scan(&raw); err != nil {
			return err
		}
		if err := json.Unmarshal(raw, &old); err != nil {
			return err
		}
	}
	if old != "" {
		_, err := tx.ExecContext(ctx, `INSERT INTO axottle_flow_configurator(bundle_id,mode,tcp_relays) VALUES($1,'inject_hosts',$2) ON CONFLICT(bundle_id) DO UPDATE SET tcp_relays=excluded.tcp_relays,updated_at=now()`, flow, string(old))
		return err
	}
	_, err := tx.ExecContext(ctx, `UPDATE axottle_flow_configurator SET tcp_relays='',updated_at=now() WHERE bundle_id=$1 AND tcp_relays<>''`, flow)
	return err
}

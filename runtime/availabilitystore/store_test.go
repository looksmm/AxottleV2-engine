package availabilitystore

import (
	"database/sql"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/looksmm/AxottleV2-engine/runtime/coredata"
	"github.com/looksmm/AxottleV2-engine/runtime/healthstore"
	"github.com/looksmm/AxottleV2-engine/runtime/internal/testdb"
	"github.com/looksmm/AxottleV2-sdk/availability"
)

func availabilityDB(t *testing.T) *sql.DB {
	t.Helper()
	db := testdb.Open(t, coredata.MigrateNative)
	if _, err := db.Exec(`INSERT INTO projects(id,name) VALUES ('project','Test')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(schema); err != nil {
		t.Fatal(err)
	}
	return db
}

func TestRelayAvailabilityStore(t *testing.T) {
	db := availabilityDB(t)
	exec := func(q string) {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO projects(id,name) VALUES ('relayproj','relay');
 INSERT INTO remnawave_connections(id,name,api_url,api_token_encrypted,project_id)
 VALUES ('c','test','https://panel.example.org','fixture','relayproj');
 INSERT INTO nodes(id,project_id,name,ip,domain,node_port,management_mode,status,node_type,runtime_mode,connection_id) VALUES
 ('edge','relayproj','Relay','1.1.1.1','edge.example.org',8443,'axottle_managed','active','relay','systemd_relay','c'),
 ('bridge','relayproj','Bridge','8.8.8.8','bridge.example.org',3000,'axottle_managed','active','worker','remnanode_docker','c');
 INSERT INTO core_tcp_relays(node_id,target_id,listen_ip,port,target_ip,server_name,max_connections,state)
 VALUES ('edge','bridge','1.1.1.1',8443,'8.8.8.8','bridge.example.org',256,'verified');
 INSERT INTO system_settings(key,value_json) VALUES ('availability.v1.edge','{"project":"relayproj","ip":"1.1.1.1","host":"edge.example.org","sources":{"core":{"code":"certificate","alarm":true}}}');`)
	ctx := t.Context()
	read := func() availability.Node {
		list, err := Inventory(ctx, db, "relayproj")
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range list {
			if n.ID == "edge" {
				return n
			}
		}
		t.Fatal("missing relay")
		return availability.Node{}
	}
	n := read()
	if !n.Valid() || n.PeerEligible() || len(n.State.Sources) > 0 || n.Relay.SNI != "bridge.example.org" {
		t.Fatal(n)
	}
	pol, rev, err := healthstore.Load(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	pol.Front = true
	now := time.Now()
	n.State.Add("core", availability.Reading{At: now.Unix(), Total: 1, OK: 1, Sample: availability.Sample{Code: "ok"}}, pol)
	n.State.RefreshReadings(now, pol, nil)
	if !strings.Contains(n.State.Signal.Title, "8443") || !strings.Contains(n.State.Signal.Title, "bridge.example.org") {
		t.Fatal(n.State.Signal)
	}
	if err = save(ctx, db, n, nil, rev); err != nil {
		t.Fatal(err)
	}
	if read().State.Sources["core"].OK != 1 {
		t.Fatal("verified sample missing")
	}
	exec(`INSERT INTO axottle_path_history(project_id,node_id,source,ts,reading) VALUES
 ('relayproj','edge','other',extract(epoch from now())::bigint,'{"total":1,"ok":0}'),
 ('relayproj','edge','core',extract(epoch from now())::bigint,'{"total":1,"ok":1,"revision":"relay:1"}')`)
	if events, e := History(ctx, db, "relayproj", "edge"); e != nil || len(events) != 1 || events[0].Source != "core" {
		t.Fatal(events, e)
	}
	if days, e := Daily(ctx, db, "relayproj", "edge", 7); e != nil || len(days) != 1 || days[0].OK != 1 || days[0].Total != 1 {
		t.Fatal(days, e)
	}
	exec("UPDATE core_tcp_relays SET updated_at=updated_at+interval '1 second' WHERE node_id='edge'")
	if len(read().State.Sources) != 0 {
		t.Fatal("inherited stale outcome")
	}
	exec("DELETE FROM system_settings WHERE key='availability.v1.edge'")
	if err = save(ctx, db, n, nil, rev); err != nil {
		t.Fatal(err)
	}
	var count int
	if err = db.QueryRow("SELECT count(*) FROM system_settings WHERE key='availability.v1.edge'").Scan(&count); err != nil || count != 0 {
		t.Fatal(count, err)
	}
	exec("UPDATE core_tcp_relays SET state='disabled' WHERE node_id='edge'")
	if reset := read(); reset.Valid() || reset.PeerEligible() {
		t.Fatal("disabled relay probed")
	}
}

func TestRoundWithFourFlows(t *testing.T) {
	db := availabilityDB(t)
	exec := func(q string, args ...any) {
		if _, e := db.Exec(q, args...); e != nil {
			t.Fatal(e)
		}
	}
	exec(`INSERT INTO projects(id,name) VALUES ('proj2','other');
 INSERT INTO nodes(id,project_id,name,ip,management_mode,status) VALUES('ru6','project','RU-6','192.0.2.1','axottle_managed','active'),('other','proj2','Hidden','192.0.2.2','axottle_managed','active');
 INSERT INTO connection_bundles(id,project_id,name,active_version_id)
 SELECT 'f'||i,'project','flow'||i,'rev'||i FROM generate_series(1,4) i;
 INSERT INTO system_settings(key,value_json) VALUES('health.tunnels.project','{}'),('health.settings','{"scheduler_enabled":true}')`)
	var last time.Time
	ctx := t.Context()
	w := Worker{DB: db}
	for i := 0; i < 6; i++ {
		at := time.Now().Add(time.Duration(i-7) * time.Second)
		v := "failed"
		if i >= 3 {
			v = "ok"
		}
		exec(`UPDATE system_settings SET value_json=jsonb_build_object('at_tunnel',$1::timestamptz) WHERE key='health.tunnels.project'`, at)
		exec(`INSERT INTO health_unit_status(connection_unit_id,last_checked_at) SELECT id,$1 FROM connection_bundles WHERE project_id='project' ON CONFLICT(connection_unit_id) DO UPDATE SET last_checked_at=excluded.last_checked_at`, at)
		exec(`INSERT INTO synthetic_probes(connection_unit_id,node_id,probe_level,probe_type,checked_at,status,details_json)
 SELECT id,'ru6','level_4_route_synthetic_probe','connection_path',$1,$2,jsonb_build_object('active_revision',active_version_id,'source','axottle_xray') FROM connection_bundles WHERE project_id='project'`, at, v)
		for range 2 {
			if e := w.tick(ctx, &last); e != nil {
				t.Fatalf("%+v", e)
			}
		}
		items, e := Inventory(ctx, db, "project")
		if e != nil || len(items) != 1 {
			t.Fatal(items, e)
		}
		sig := items[0].State.Signal
		if (sig.Status == "incident") != (i >= 2 && i < 5) {
			t.Fatal(i, sig)
		}
		if i == 2 && !strings.Contains(sig.Title, "Flow 4") {
			t.Fatal(sig)
		}
		var signal []byte
		var v2 availability.Signal
		if e = db.QueryRow("SELECT value_json->'signal' FROM system_settings WHERE key='availability.v1.ru6'").Scan(&signal); e != nil || json.Unmarshal(signal, &v2) != nil || v2 != sig {
			t.Fatal(e, string(signal))
		}
	}
	buckets, e := Daily(ctx, db, "project", "ru6", 30)
	if e != nil || len(buckets) == 0 {
		t.Fatal(buckets, e)
	}
	hist, e := History(ctx, db, "project", "ru6")
	if e != nil || len(hist) != 6 {
		t.Fatal(hist, e)
	}
	if hist, e = History(ctx, db, "proj2", "ru6"); e != nil || len(hist) != 0 {
		t.Fatal("cross project")
	}
	var count int
	if e = db.QueryRow("SELECT count(*) FROM system_settings WHERE key LIKE 'availability.v1.%' AND value_json->>'project'='project'").Scan(&count); e != nil || count != 1 {
		t.Fatal(count, e)
	}
}

func TestAgentScope(t *testing.T) {
	db := availabilityDB(t)
	_, e := db.Exec(`INSERT INTO nodes(id,project_id,name,ip,management_mode,status) VALUES('probe-agent','project','Observer','192.0.2.9','axottle_managed','active');
 INSERT INTO agents(id,node_id,auth_token_hash,status,last_heartbeat_at,capabilities_json) VALUES('agent-1','probe-agent','testing','online',now(),'{"can_check_availability":true}')`)
	if e != nil {
		t.Fatal(e)
	}
	ctx := t.Context()
	w := Worker{DB: db, Wake: func(id string) {
		res, e := db.Exec(`UPDATE agent_tasks SET result_json='{"evidence":"zero"}',finished_at=now(),status='succeeded' WHERE node_id=$1 AND payload_json->>'axottle_expected_agent_id'='agent-1' AND kind='availability.check'`, id)
		if e != nil {
			t.Fatal(e)
		}
		count, _ := res.RowsAffected()
		if count != 1 {
			t.Fatal(count)
		}
	}}
	items, e := Inventory(ctx, db, "project")
	if e != nil {
		t.Fatal(e)
	}
	var n availability.Node
	for _, it := range items {
		if it.ID == "probe-agent" {
			n = it
		}
	}
	q := availability.Request{Socket: &availability.Observation{Client: "1.1.1.1:21537", Local: "1.1.1.2"}}
	res, ok := w.run(ctx, n, q)
	if !ok || res.Evidence != "zero" {
		t.Fatal(res)
	}
	n.State.Project = "another"
	if _, ok = w.run(ctx, n, q); ok {
		t.Fatal("cross project task")
	}
}

func TestAppliedTransitSingleDestination(t *testing.T) {
	db := testdb.Open(t, nil)
	_, err := db.Exec(`CREATE TABLE connection_bundles(id text,project_id text,active_version_id text);
 CREATE TABLE node_config_contributions(node_id text,bundle_id text,version_id text,profile_role text,status text,body_fragment_json jsonb);
 CREATE TABLE nodes(id text,project_id text,ip text);
 CREATE TABLE node_ips(node_id text,ip text,present boolean,standby boolean);
 INSERT INTO connection_bundles VALUES('bundle','p','v');
 INSERT INTO nodes VALUES ('exit','p','192.0.2.1'),('alien','other','192.0.2.2');
 INSERT INTO node_ips VALUES ('exit','2001:db8::1',true,false), ('exit','2001:db8::2',true,true);
 INSERT INTO node_config_contributions VALUES
 ('entry','bundle','v','entry','active','{}'),
 ('exit','bundle','v','transit','active','{}'),
 ('alien','bundle','v','transit','active','{}');`)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ settings, want string }{
		{`{"address":"192.0.2.1","port":2053,"id":"test"}`, "192.0.2.1"},
		{`{"vnext":[{"address":"2001:db8::1","port":2053,"users":[{"id":"test"}]}]}`, "2001:db8::1"},
		{`{"address":"192.0.2.2","port":2053}`, ""},
		{`{"address":"2001:db8::2","port":2053}`, ""},
		{`{"address":"192.0.2.1","port":443}`, ""},
		{`{"address":"192.0.2.1","port":"2053"}`, ""},
		{`{"address":"192.0.2.1","port":2053,"vnext":null}`, ""},
		{`{"vnext":[{"address":"192.0.2.1","port":2053},{}]}`, ""},
		{`{"vnext":[{"address":"192.0.2.1","port":2053,"users":[{},{}]}]}`, ""},
		{`{"vnext":[{"address":"192.0.2.1","port":2053,"users":"malformed"}]}`, ""},
		{`{"vnext":{}}`, ""},
		{`{"address":"192.0.2.1","port":2053,"Port":443}`, ""},
		{`{"address":"192.0.2.1","port":2053,"VNext":[]}`, ""},
		{`{"vnext":[{"address":"192.0.2.1","port":2053,"Address":"192.0.2.2"}]}`, ""},
		{`{"vnext":[{"address":"192.0.2.1","port":2053,"id":"mixed"}]}`, ""},
		{`{"vnext":[{"address":"192.0.2.1","port":2053,"users":[{"Port":443}]}]}`, ""},
	} {
		if _, err := db.Exec(`UPDATE node_config_contributions SET body_fragment_json=$1::jsonb WHERE node_id='entry'`,
			`{"outbounds":[{"protocol":"vless","settings":`+tc.settings+`}]}`); err != nil {
			t.Fatal(err)
		}
		got, err := AppliedTransit(t.Context(), db, "p", "entry")
		if err != nil || tc.want == "" && len(got) != 0 || tc.want != "" && (len(got) != 1 || got[0].ID != "exit" || got[0].Address != tc.want) {
			t.Fatalf("expected %q, got %v err %v", tc.want, got, err)
		}
	}
}

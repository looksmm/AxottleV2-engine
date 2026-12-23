package availabilitystore

import (
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/looksmm/AxottleV2-engine/runtime/healthstore"
	"github.com/looksmm/AxottleV2-sdk/availability"
)

func TestPeerScopeInventory(t *testing.T) {
	db := availabilityDB(t)
	if _, err := db.Exec(`INSERT INTO projects(id,name) VALUES ('else','Other');
 INSERT INTO nodes(id,project_id,name,ip,domain,management_mode,status,country_code) VALUES
 ('edge','project','A','1.1.1.1','edge.example.org','axottle_managed','active','US'),
 ('a','project','B','8.8.8.8','first.example.org','axottle_managed','active','RU'),
 ('b','project','C','4.4.4.4','second.example.org','axottle_managed','active','fi'),
 ('foreign','else','D','8.8.4.4','foreign.example.org','axottle_managed','active','FI')`); err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, _, _, err := LoadPeerScope(ctx, tx, "else", "edge", true); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("cross-project", err)
	}
	scope, name, opts, err := LoadPeerScope(ctx, tx, "project", "edge", true)
	if err != nil || scope.Revision != 0 || len(opts) != 2 || opts[1].Country != "FI" {
		t.Fatal(scope, opts, err)
	}
	for _, id := range []string{"edge", "foreign", "xray", "core"} {
		if ValidPolicy(availability.PeerPolicy{Mode: "all", Overrides: map[string]string{id: "statistics"}}, opts, scope.Policy) {
			t.Fatal(id)
		}
	}
	scope.Policy = availability.PeerPolicy{Mode: "selected", Countries: []string{"RU"}}
	scope.Revision++
	if !ValidPolicy(scope.Policy, opts, availability.PeerPolicy{}) {
		t.Fatal("valid selection rejected")
	}
	if err = SavePeerScope(ctx, tx, scope, name, "operator"); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	var audit int
	if err := db.QueryRow(`SELECT count(*) FROM audit_log WHERE action='health.availability_scope.update' AND metadata_json->>'project_id'='project' AND resource_id='edge'`).Scan(&audit); err != nil || audit != 1 {
		t.Fatal("missing project audit", err)
	}
	p, rev, err := healthstore.Load(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	p.Peers, p.Failures = true, 1
	now := time.Now()
	peers := map[string]string{"a": "A", "b": "B"}
	list, err := Inventory(ctx, db, "project")
	if err != nil || len(list) != 3 {
		t.Fatal(err, len(list))
	}
	n := list[0]
	good := availability.Reading{Sample: availability.Sample{Code: "ok"}, OK: 1, Total: 1, At: now.Unix()}
	bad := availability.Reading{Sample: availability.Sample{Code: "tcp"}, Total: 1, At: now.Unix()}
	n.State.Add("a", good, p)
	n.State.Add("b", bad, p)
	n.State.RefreshReadings(now, p, peers)
	if n.State.Signal.Status != "ok" || !n.State.Signal.StatisticsOnly("b") {
		t.Fatal(n.State.Signal)
	}
	if err = save(ctx, db, n, []availability.Event{{Source: "b", Reading: bad}}, rev); err != nil {
		t.Fatal(err)
	}
	list, err = InventoryForReport(ctx, db, "project", "edge")
	if err != nil {
		t.Fatal(err)
	}
	list[0].State.RefreshReadings(now, p, peers)
	history, err := History(ctx, db, "project", "edge")
	if err != nil || len(history) != 1 || history[0].Code != "tcp" || !list[0].State.Signal.StatisticsOnly("b") {
		t.Fatal(err, history, list[0])
	}
	if _, err = db.Exec(`UPDATE nodes SET country_code='RU' WHERE id='b'`); err != nil {
		t.Fatal(err)
	}
	list, err = Inventory(ctx, db, "project")
	if err != nil {
		t.Fatal(err)
	}
	list[0].State.RefreshReadings(now, p, peers)
	if list[0].State.Signal.Status != "incident" {
		t.Fatal("source country change was ignored", list[0].State.Signal)
	}
}

package subpool

import (
	"database/sql"
	"os"
	"strings"
	"testing"

	_ "github.com/jackc/pgx/v5/stdlib"
)

func TestReleasePostgres(t *testing.T) {
	dsn := os.Getenv("TEST_ENGINE_DATABASE_URL")
	if dsn == "" {
		t.Skip("requires disposable PostgreSQL")
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := t.Context()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	exec := func(q string) {
		t.Helper()
		if _, err := tx.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range strings.Fields("system_settings nodes node_domains flow_blocks decoy_site_deployments subscription_page_instances") {
		exec("CREATE TEMP TABLE " + name + " (LIKE public." + name + " INCLUDING ALL) ON COMMIT DROP")
	}
	exec(`CREATE TEMP TABLE franchise_services(draft jsonb,live jsonb);
 CREATE TEMP TABLE franchise_claims(resource text);
 CREATE TEMP TABLE franchise_partner_domains(host text,expires timestamptz);
 INSERT INTO nodes(id,project_id,connection_id,ip,name,status,node_type,runtime_mode,management_mode,domain)
 VALUES('sub','p','rw','192.0.2.1','SUB','active','subscription','subscription_page','axottle_managed','main.example.org');
 INSERT INTO node_domains(id,node_id,domain) VALUES('d','sub','main.example.org')`)
	main := Entry{Project: "p", Connection: "rw", Node: "sub", Domain: "main.example.org", IP: "192.0.2.1", TXT: "proof", Initial: true}
	free := main
	free.Domain, free.Initial = "free.example.org", false
	for _, e := range []Entry{main, free} {
		if _, err := Read(ctx, tx, e.Domain, true); err != nil {
			t.Fatal(err)
		}
		if err := Save(ctx, tx, e); err != nil {
			t.Fatal(err)
		}
	}
	preview := func(wantMain, wantFree bool) {
		t.Helper()
		m, err := Protected(ctx, tx, []string{main.Domain, free.Domain, free.Domain})
		if err != nil || m[main.Domain] != wantMain || m[free.Domain] != wantFree {
			t.Fatal(m, err)
		}
	}
	preview(false, false)
	if err := Release(ctx, tx, main); err != ErrConflict {
		t.Fatal("initial must be detached first", err)
	}
	for _, q := range []string{
		"UPDATE node_domains SET cert_checked_at=now()",
		"UPDATE nodes SET cert_not_after=now()",
		"UPDATE nodes SET project_id='other'",
		"INSERT INTO flow_blocks(id,bundle_id,graph_id,type,node_domain_id) VALUES('a','b','c','test','d')",
		`INSERT INTO system_settings(key,value_json) VALUES('delivery.target.v1.x','{"node":"sub"}')`,
	} {
		exec("SAVEPOINT item")
		exec(q)
		preview(true, false)
		exec("ROLLBACK TO item")
	}
	for _, q := range []string{
		"INSERT INTO franchise_claims VALUES ('host:free.example.org')",
		`INSERT INTO franchise_services(draft) VALUES ('{"Domain":"free.example.org"}')`,
		`INSERT INTO franchise_services(live) VALUES ('{"Domain":"free.example.org"}')`,
		"INSERT INTO franchise_partner_domains VALUES ('free.example.org',now()+interval '1 minute')",
		"INSERT INTO node_domains(id,node_id,domain) VALUES('alias','sub','free.example.org')",
		"INSERT INTO subscription_page_instances(id,domain) VALUES('i','free.example.org')",
		"INSERT INTO decoy_site_deployments(id,template_id,node_id,domain) VALUES('i','t','sub','free.example.org')",
		`INSERT INTO system_settings(key,value_json) VALUES('delivery.pool.v1.x','{"requested":"free.example.org"}')`,
	} {
		exec("SAVEPOINT item")
		exec(q)
		preview(false, true)
		if err := Release(ctx, tx, free); err != ErrConflict {
			t.Fatal("released protected host", q, err)
		}
		exec("ROLLBACK TO item")
	}
	stale := free
	stale.TXT = "old"
	if err := Release(ctx, tx, stale); err != ErrConflict {
		t.Fatal("stale proof accepted", err)
	}
	exec("INSERT INTO franchise_partner_domains VALUES ('free.example.org',now()-interval '1 minute')")
	if err := Release(ctx, tx, free); err != nil {
		t.Fatal(err)
	}
	if err := Release(ctx, tx, free); err != ErrConflict {
		t.Fatal(err)
	}
	exec("UPDATE nodes SET domain=''; DELETE FROM node_domains WHERE id='d'")
	if err := Release(ctx, tx, main); err != nil {
		t.Fatal(err)
	}
}

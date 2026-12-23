package subpool

import (
	"crypto/sha256"
	"database/sql"
	"fmt"
	"strings"
	"testing"

	"github.com/looksmm/AxottleV2-engine/runtime/coredata"
	"github.com/looksmm/AxottleV2-engine/runtime/internal/testdb"
	"github.com/looksmm/AxottleV2-engine/runtime/secretstore"
)

func poolTx(t *testing.T, tables string) (*sql.Tx, func(string), *secretstore.Service) {
	t.Helper()
	db := testdb.Open(t, coredata.MigrateNative)
	vault, err := secretstore.New(db, strings.Repeat("x", 36))
	if err != nil {
		t.Fatal(err)
	}
	tx, err := db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback() })
	exec := func(q string) {
		t.Helper()
		if _, err := tx.ExecContext(t.Context(), q); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range strings.Fields(tables) {
		exec("CREATE TEMP TABLE " + name + " (LIKE " + name + " INCLUDING ALL) ON COMMIT DROP")
	}
	return tx, exec, vault
}

func TestReconcileGatewayPostgres(t *testing.T) {
	ctx := t.Context()
	tx, exec, s := poolTx(t, "nodes agents remnawave_connections")
	exec(`INSERT INTO remnawave_connections(id,project_id,name,api_url,api_token_encrypted) VALUES ('rw','p','Test','https://panel.example.org/api/','fixture');
 INSERT INTO nodes(id,project_id,name,ip,status,node_type,runtime_mode,management_mode,connection_id)
 VALUES ('n','p','SUB','11.22.33.66','active','subscription','subscription_page','axottle_managed','rw');
 INSERT INTO agents(id,node_id,auth_token_hash,status,enrolled_at) VALUES ('a','n','test','online',to_timestamp(1000))`)
	first := ManagedGateway{Project: "p", Connection: "rw", Node: "n", IP: "11.22.33.66", Agent: "a", Enrollment: "1000.000000"}
	g, err := ReconcileGateway(ctx, tx, s, first)
	if err != nil || ActivateGateway(ctx, tx, s, g) != nil {
		t.Fatal("initial registration", err)
	}
	again, err := ReconcileGateway(ctx, tx, s, first)
	if err != nil || !again.Active || again.Key != g.Key {
		t.Fatal("active changed", err)
	}
	next := first
	next.Enrollment = "2000.000000"
	if _, err = ReconcileGateway(ctx, tx, s, next); err != ErrConflict {
		t.Fatal("unconfirmed enrollment", err)
	}
	exec("UPDATE agents SET enrolled_at=to_timestamp(2000)")
	replacement, err := ReconcileGateway(ctx, tx, s, next)
	if err != nil || replacement.Key == g.Key || replacement.Active || replacement.PreviousSHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(g.Key))) {
		t.Fatal("bad replacement", err)
	}
	if again, err = ReconcileGateway(ctx, tx, s, next); err != nil || again != replacement {
		t.Fatal("unstable retry", err)
	}
	if ActivateGateway(ctx, tx, s, g) != ErrConflict || ActivateGateway(ctx, tx, s, replacement) != nil {
		t.Fatal("wrong completion accepted")
	}
	entries, err := ManagedGateways(ctx, s.WithTx(tx))
	if err != nil || len(entries) != 1 || !entries[0].Active || entries[0].PreviousSHA256 != "" {
		t.Fatal("stale registry", err)
	}
	exec(`UPDATE agents SET status='offline';
 INSERT INTO nodes(id,project_id,name,ip,status,node_type,runtime_mode,management_mode,connection_id)
 VALUES ('new','p','SUB2','11.22.33.66','active','subscription','subscription_page','axottle_managed','rw');
 INSERT INTO agents(id,node_id,auth_token_hash,status,enrolled_at) VALUES ('other','new','test2','online',to_timestamp(3000))`)
	next.Node, next.Agent, next.Enrollment = "new", "other", "3000.000000"
	if _, err = ReconcileGateway(ctx, tx, s, next); err != ErrConflict {
		t.Fatal("offline owner lost registration", err)
	}
	exec("DELETE FROM nodes WHERE id='n'; DELETE FROM agents WHERE id='a'")
	if n, err := ReconcileGateway(ctx, tx, s, next); err != nil || n.Active || n.Key == replacement.Key {
		t.Fatal("IP reuse", err)
	}
}

func TestLockDraftOccupiedPostgres(t *testing.T) {
	tx, exec, _ := poolTx(t, "nodes node_domains subscription_page_instances decoy_site_deployments system_settings")
	exec(`CREATE TEMP TABLE franchise_services(id text,project_id text,revision bigint,draft jsonb,live jsonb,published bigint,deletion jsonb);
 CREATE TEMP TABLE franchise_claims(resource text);
 CREATE TEMP TABLE franchise_partner_domains(host text,expires timestamptz);
 INSERT INTO franchise_services(id,project_id,revision,draft) VALUES('f','p',1,'{"Connection":"rw","Domain":"sub.example","PartnerDomain":true}');
 INSERT INTO nodes(id,project_id,connection_id,ip,name,status,node_type,runtime_mode,management_mode,domain)
 VALUES('sub','p','rw','192.0.2.1','SUB','active','subscription','subscription_page','axottle_managed','main.example')`)
	lock := func() error { return LockDraft(t.Context(), tx, "p", "rw", "sub.example", "f", 1) }
	if err := lock(); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		"UPDATE nodes SET domain='Sub.Example'",
		"INSERT INTO node_domains(id,node_id,domain) VALUES('d','sub','SUB.example')",
		"INSERT INTO subscription_page_instances(id,domain) VALUES('i','SUB.example')",
		"INSERT INTO subscription_page_instances(id,domain,public_base_url) VALUES('i','other.example','https://Sub.Example:443/page')",
		"INSERT INTO decoy_site_deployments(id,template_id,node_id,domain) VALUES('i','t','sub','SUB.example')",
		`INSERT INTO system_settings(key,value_json) VALUES('delivery.pool.v1.x','{"requested":"sub.example"}')`,
		`INSERT INTO system_settings(key,value_json) VALUES('delivery.domain.v1.sub.example','{"project":"other","connection":"rw"}')`,
	} {
		exec("SAVEPOINT item")
		exec(q)
		if err := lock(); err != ErrConflict {
			t.Fatal(q, err)
		}
		exec("ROLLBACK TO item")
	}
}

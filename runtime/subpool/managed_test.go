package subpool

import (
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/looksmm/AxottleV2-engine/runtime/secretstore"
)

func TestManagedGatewayVisibility(t *testing.T) {
	if gateways, err := ManagedGateways(t.Context(), nil); err != nil || len(gateways) != 0 {
		t.Fatal("expected empty registry")
	}
	g := ManagedGateway{Key: strings.Repeat("c", 64)}
	raw, err := json.Marshal(g)
	if err != nil || strings.Contains(string(raw)+fmt.Sprint(g)+fmt.Sprintf("%#v", g), g.Key) {
		t.Fatal("gateway key exposed")
	}
}

func TestManagedGatewaysPostgres(t *testing.T) {
	dsn := os.Getenv("TEST_ENGINE_DATABASE_URL")
	if dsn == "" {
		t.Skip("requires disposable PostgreSQL")
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	s, err := secretstore.New(db, strings.Repeat("x", 36))
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	schema := "subpool_" + strings.ToLower(rand.Text())
	if _, err := db.ExecContext(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	defer db.Exec("DROP SCHEMA " + schema + " CASCADE")
	if _, err := db.ExecContext(ctx, "CREATE TABLE "+schema+".secrets (LIKE public.secrets INCLUDING ALL)"); err != nil {
		t.Fatal(err)
	}
	begin := func() *sql.Tx {
		t.Helper()
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.ExecContext(ctx, "SET LOCAL search_path="+schema); err != nil {
			tx.Rollback()
			t.Fatal(err)
		}
		return tx
	}
	tx := begin()
	defer tx.Rollback()
	other := begin()
	defer other.Rollback()
	v := s.WithTx(tx)
	if rows, err := ManagedGateways(ctx, v); err != nil || len(rows) != 0 {
		t.Fatal("unexpected initial state", err)
	}
	scope := ManagedGateway{Project: "p", Connection: "c", Node: "n", IP: "192.0.2.1", Agent: "a", Enrollment: "1.000000"}
	pending, err := PrepareGateway(ctx, tx, s, scope)
	if err != nil || pending.Active || !gatewayKey.MatchString(pending.Key) {
		t.Fatal("invalid pending registration", err)
	}
	if _, err = PrepareGateway(ctx, other, s, scope); err != ErrConflict {
		t.Fatal("second writer should retry")
	}
	if again, err := PrepareGateway(ctx, tx, s, scope); err != nil || again != pending {
		t.Fatal("unexpected rotation", err)
	}
	for _, change := range []func(*ManagedGateway){
		func(g *ManagedGateway) { g.Project = "q" }, func(g *ManagedGateway) { g.Connection = "d" },
		func(g *ManagedGateway) { g.IP = "192.0.2.2" }, func(g *ManagedGateway) { g.Node = "m" },
		func(g *ManagedGateway) { g.Agent = "b" }, func(g *ManagedGateway) { g.Enrollment = "2" },
		func(g *ManagedGateway) { g.Key = strings.Repeat("b", 64) },
		func(g *ManagedGateway) { g.Agent, g.Node = "b", "m" },
		func(g *ManagedGateway) { g.IP, g.Node = "192.0.2.2", "m" },
	} {
		wrong, stale := scope, pending
		change(&wrong)
		change(&stale)
		if _, err = PrepareGateway(ctx, tx, s, wrong); err != ErrConflict || ActivateGateway(ctx, tx, s, stale) != ErrConflict {
			t.Fatal("conflicting registration accepted")
		}
	}
	if _, err = tx.ExecContext(ctx, "SAVEPOINT pending"); err != nil {
		t.Fatal(err)
	}
	if err = ActivateGateway(ctx, tx, s, pending); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.ExecContext(ctx, "ROLLBACK TO pending"); err != nil {
		t.Fatal(err)
	}
	if rows, err := ManagedGateways(ctx, v); err != nil || len(rows) != 1 || rows[0] != pending {
		t.Fatal("transaction rollback lost pending registration", err)
	}
	for range 2 {
		if err = ActivateGateway(ctx, tx, s, pending); err != nil {
			t.Fatal(err)
		}
	}
	active, err := PrepareGateway(ctx, tx, s, scope)
	if err != nil || !active.Active || active.Key != pending.Key {
		t.Fatal("unexpected re-activation", err)
	}
	scope.IP, scope.Agent, scope.Node = "192.0.2.2", "b", "m"
	second, err := PrepareGateway(ctx, tx, s, scope)
	if err != nil || second.Active || second.Key == active.Key {
		t.Fatal("second node inherited an existing key", err)
	}
	var clean bool
	if err := tx.QueryRowContext(ctx, `SELECT metadata_json='{}'::jsonb AND octet_length(nonce)>0 FROM secrets WHERE id=$1`, gatewaySecret).Scan(&clean); err != nil || !clean {
		t.Fatal("unexpected metadata", err)
	}
	if err = v.Put(ctx, gatewaySecret, "subscription-gateways", []byte("[{}]"), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := PrepareGateway(ctx, tx, s, scope); err == nil {
		t.Fatal("invalid registry overwritten")
	}
}

package coreapi

import (
	"database/sql"
	"errors"
	"github.com/looksmm/AxottleV2-engine/runtime/auth"
	"github.com/looksmm/AxottleV2-engine/runtime/secretstore"
	"strings"
	"testing"
)

func TestPasswordChangeGuardsDB(t *testing.T) {
	s, _ := standaloneDB(t)
	ctx := t.Context()
	if err := s.setup.CreateAdmin(ctx, "owner", "owner-core-password"); err != nil {
		t.Fatal(err)
	}
	session, err := s.auth.Login(ctx, "owner", "owner-core-password", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.Exec(`INSERT INTO admins(id,username,status) VALUES('nopass','nopass','active'),('inactive','inactive','disabled')`); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]error{"nopass": auth.ErrWrongPassword, "inactive": auth.ErrAccountNotFound} {
		if err := s.auth.ChangePassword(ctx, id, "", "new-core-password", ""); !errors.Is(err, want) {
			t.Fatalf("%s: %v", id, err)
		}
	}
	for i := 0; i < 6; i++ {
		got := call(s, "POST", "/api/v1/auth/change-password", `{"old_password":"unconfirmed","new_password":"new-core-password"}`, session.Token, "")
		want := 400
		if i == 5 {
			want = 429
		}
		if got.Code != want {
			t.Fatalf("step %d: HTTP %d", i, got.Code)
		}
	}
}

func TestLastActiveFullAdministratorDB(t *testing.T) {
	s, _ := standaloneDB(t)
	ctx := t.Context()
	if _, err := s.db.Exec(`INSERT INTO admins(id,username,status,permissions) VALUES
 ('first','first','active','["global.admin"]'),('second','second','active','["global.admin"]'),
 ('scoped','scoped','active','["*"]'),('disabled','disabled','disabled','["global.admin"]')`); err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	done := make(chan error, 2)
	for _, id := range []string{"first", "second"} {
		go func() { <-start; _, e := s.auth.UpdateAccountPermissions(ctx, id, []string{"*"}); done <- e }()
	}
	close(start)
	a, b := <-done, <-done
	if !(a == nil && errors.Is(b, auth.ErrLastFullAdmin) || b == nil && errors.Is(a, auth.ErrLastFullAdmin)) {
		t.Fatal(a, b)
	}
	var last string
	if err := s.db.QueryRow(`SELECT id FROM admins WHERE status='active' AND permissions ? 'global.admin' `).Scan(&last); err != nil {
		t.Fatal(err)
	}
	disabled := "disabled"
	if _, err := s.auth.UpdateAccountProfile(ctx, last, nil, &disabled); !errors.Is(err, auth.ErrLastFullAdmin) {
		t.Fatal(err)
	}
	if err := s.auth.DeleteAccount(ctx, last); !errors.Is(err, auth.ErrLastFullAdmin) {
		t.Fatal(err)
	}
}

func TestResealWithinCallerTransactionDB(t *testing.T) {
	s, _ := standaloneDB(t)
	ctx := t.Context()
	old := strings.Repeat("a", 64)
	current := strings.Repeat("b", 64)
	previous, err := secretstore.New(s.db.DB, old)
	if err != nil {
		t.Fatal(err)
	}
	if err := previous.Put(ctx, "sample", "test", []byte("fixture"), nil); err != nil {
		t.Fatal(err)
	}
	next, err := secretstore.New(s.db.DB, current, old)
	if err != nil {
		t.Fatal(err)
	}
	for _, ro := range []bool{true, false} {
		tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: ro})
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if v, _, err := next.WithTx(tx).Get(ctx, "sample"); err != nil || string(v) != "fixture" {
			t.Fatal(err)
		}
		if _, err := tx.ExecContext(ctx, "SELECT 1"); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	fresh, err := secretstore.New(s.db.DB, current)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := fresh.Get(ctx, "sample"); err != nil {
		t.Fatal(err)
	}
}

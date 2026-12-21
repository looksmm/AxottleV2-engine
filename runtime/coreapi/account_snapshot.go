package coreapi

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/looksmm/AxottleV2-engine/runtime/auth"
	"github.com/looksmm/AxottleV2-engine/runtime/authhttp"
	"github.com/looksmm/AxottleV2-engine/runtime/projects"
)

var errAccountChanged = errors.New("account has changed")

type accountSnapshot struct {
	auth.Admin
	grants       []string
	global, totp bool
}

// Version only the fields that the account editor can display and change.
// Logging in or starting a TOTP enrollment must not invalidate an open editor.
func (a accountSnapshot) revision() string {
	data, _ := json.Marshal([]any{a.ID, a.Username, a.DisplayName, a.Status, a.Role, a.IsBootstrapSuperuser, a.Permissions, a.grants, a.global})
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func (a accountSnapshot) exclusive(project string) bool {
	return !a.IsBootstrapSuperuser && !a.global && project != "" && len(a.grants) == 1 && a.grants[0] == project
}

func (a accountSnapshot) view(r *http.Request) map[string]any {
	actor := auth.AdminFromContext(r.Context())
	project := projects.ID(r.Context())
	v := authhttp.AccountView(a.Admin)
	manageable := actor.IsBootstrapSuperuser || (actor.Can(auth.PermAccountsManage) && a.exclusive(project) && auth.ValidateDelegation(actor, a.Permissions) == nil)
	v["can_manage"] = manageable
	if manageable {
		v["revision"] = a.revision()
	}
	if !actor.IsBootstrapSuperuser && project != "" {
		v["project_ids"] = []string{project}
		delete(v, "last_login_at")
		delete(v, "has_password")
		return v
	}
	v["project_ids"] = a.grants
	v["global_projects"] = a.global
	v["auth_methods"] = map[string]bool{"password": a.HasPassword, "totp": a.totp}
	return v
}

// Resolve membership, methods and editor fields at one statement snapshot.
// Neither the number of SQL round trips nor the snapshot depends on list size.
const accountColumns = `SELECT a.id,a.username,a.display_name,a.role,a.status,a.is_bootstrap_superuser,
 a.permissions,a.password_hash IS NOT NULL,a.created_at,a.last_login_at,a.global_projects,
 to_jsonb(ARRAY(SELECT ap.project_id FROM admin_projects ap WHERE ap.admin_id=a.id ORDER BY ap.project_id COLLATE "C")),
 EXISTS(SELECT 1 FROM admin_totp t WHERE t.admin_id=a.id AND t.confirmed_at IS NOT NULL)
 FROM admins a`

func scanAccount(row interface{ Scan(...any) error }) (accountSnapshot, error) {
	var a accountSnapshot
	var permissions, grants []byte
	err := row.Scan(&a.ID, &a.Username, &a.DisplayName, &a.Role, &a.Status, &a.IsBootstrapSuperuser, &permissions, &a.HasPassword, &a.CreatedAt, &a.LastLoginAt, &a.global, &grants, &a.totp)
	if errors.Is(err, sql.ErrNoRows) {
		return a, auth.ErrAccountNotFound
	}
	if err != nil {
		return a, err
	}
	if err = json.Unmarshal(grants, &a.grants); err != nil {
		return a, err
	}
	if err = json.Unmarshal(permissions, &a.Permissions); err != nil {
		return a, err
	}
	a.Permissions, err = auth.NormalizePermissions(auth.ActiveGrants(a.Permissions))
	return a, err
}

func (s *Server) accountSnapshot(ctx context.Context, id, project string) (accountSnapshot, error) {
	return scanAccount(s.db.DB.QueryRowContext(ctx, accountColumns+" WHERE a.id=$1 AND "+projects.AccountPredicate(ctx, "a.id", 2), id, project))
}

func (s *Server) listAccounts(w http.ResponseWriter, r *http.Request) {
	r, ok := s.accountWorkspace(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	rows, err := s.db.DB.QueryContext(ctx, accountColumns+" WHERE "+projects.AccountPredicate(ctx, "a.id", 1)+
		" AND ($2 OR NOT a.is_bootstrap_superuser) ORDER BY a.is_bootstrap_superuser DESC,a.created_at DESC,a.id",
		projects.ID(ctx), auth.AdminFromContext(ctx).IsBootstrapSuperuser)
	if err != nil {
		accountError(w, err)
		return
	}
	defer rows.Close()
	accounts := []map[string]any{}
	for rows.Next() {
		a, err := scanAccount(rows)
		if err != nil {
			accountError(w, err)
			return
		}
		accounts = append(accounts, a.view(r))
	}
	if err = rows.Err(); err != nil {
		accountError(w, err)
		return
	}
	respond(w, 200, map[string]any{"accounts": accounts})
}

// The service has locked the target admin. Hold existing grants through the
// commit as well. A new grant needs the parent row's FK key-share lock.
func (s *Server) checkAccountEdit(ctx context.Context, tx *sql.Tx, id, token, revision string, permissions *[]string) error {
	actor, err := s.auth.ValidateTokenTx(ctx, tx, token)
	if err != nil || actor.ID != auth.AdminFromContext(ctx).ID || !actor.Can(auth.PermAccountsManage) {
		return auth.ErrPermissionDelegation
	}
	if _, err = tx.ExecContext(ctx, `SELECT project_id FROM admin_projects WHERE admin_id IN ($1,$2) ORDER BY admin_id,project_id FOR SHARE`, id, actor.ID); err != nil {
		return err
	}
	current, err := scanAccount(tx.QueryRowContext(ctx, accountColumns+" WHERE a.id=$1", id))
	if err != nil {
		return err
	}
	if !actor.IsBootstrapSuperuser {
		project := projects.ID(ctx)
		if !current.exclusive(project) {
			return projects.ErrNotFound
		}
		var allowed bool
		if err = tx.QueryRowContext(ctx, `SELECT global_projects OR EXISTS(SELECT FROM admin_projects WHERE admin_id=$1 AND project_id=$2) FROM admins WHERE id=$1`, actor.ID, project).Scan(&allowed); err != nil {
			return err
		}
		if !allowed {
			return auth.ErrPermissionDelegation
		}
		if err = auth.ValidateDelegation(actor, current.Permissions); err != nil {
			return err
		}
		if permissions != nil {
			if err = auth.ValidateDelegation(actor, *permissions); err != nil {
				return err
			}
		}
	}
	// Creation checks the new account in the uncommitted transaction.
	if revision != "" && current.revision() != revision {
		return errAccountChanged
	}
	return nil
}

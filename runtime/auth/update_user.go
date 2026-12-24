package auth

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

type UpdateUserInput struct {
	// CheckLocked runs after the target is locked and before any edit.
	CheckLocked func(context.Context, *sql.Tx) error
	DisplayName *string
	Status      *string
	Permissions *[]string
	ProjectIDs  *[]string
}

// UpdateUser commits profile, permissions, memberships and module extensions
// together. A failed grant, extension or audit write leaves no partial edit.
func (s *Service) UpdateUser(ctx context.Context, id string, in UpdateUserInput, provisioners ...ProvisionUser) (*Admin, error) {
	if err := s.authorizeAccountEdit(ctx, id); err != nil {
		return nil, err
	}
	if in.Status != nil && *in.Status != "active" && *in.Status != "invited" && *in.Status != "disabled" {
		return nil, fmt.Errorf("invalid account status")
	}
	var permissions any
	if in.Permissions != nil {
		p, err := NormalizePermissions(*in.Permissions)
		if err != nil {
			return nil, err
		}
		if err := ValidateDelegation(AdminFromContext(ctx), p); err != nil {
			return nil, err
		}
		in.Permissions = &p
		encoded, err := marshalPermissions(p)
		if err != nil {
			return nil, err
		}
		permissions = encoded
	}
	if in.ProjectIDs != nil && len(*in.ProjectIDs) == 0 && (AdminFromContext(ctx) == nil || !AdminFromContext(ctx).IsBootstrapSuperuser) {
		return nil, ErrProjectsRequired
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	// Account edits are infrequent. Serialize them with legacy account writers
	// as well as this path while ordinary session reads remain available.
	if _, err := tx.ExecContext(ctx, `LOCK TABLE admins IN SHARE ROW EXCLUSIVE MODE`); err != nil {
		return nil, err
	}
	var current Admin
	if err := tx.QueryRowContext(ctx, `SELECT is_bootstrap_superuser FROM admins WHERE id=$1 FOR UPDATE`, id).Scan(&current.IsBootstrapSuperuser); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrAccountNotFound
		}
		return nil, err
	}
	if in.CheckLocked != nil {
		if err := in.CheckLocked(ctx, tx); err != nil {
			return nil, err
		}
	}
	if current.IsBootstrapSuperuser && (in.ProjectIDs != nil || in.Status != nil && *in.Status != "active" || in.Permissions != nil && !HasWildcard(*in.Permissions)) {
		return nil, ErrSuperuserProtected
	}
	if in.Status != nil && *in.Status != "active" || in.Permissions != nil && !(&Admin{IsBootstrapSuperuser: current.IsBootstrapSuperuser, Permissions: *in.Permissions}).FullAccess() {
		if err := ensureAdminRemains(ctx, tx, id); err != nil {
			return nil, err
		}
	}
	var raw []byte
	if err := tx.QueryRowContext(ctx, `UPDATE admins SET display_name=COALESCE($2,display_name),status=COALESCE($3,status),permissions=COALESCE($4::jsonb,permissions)
	 WHERE id=$1 RETURNING id,username,display_name,role,status,is_bootstrap_superuser,permissions,password_hash IS NOT NULL,created_at,last_login_at`, id, in.DisplayName, in.Status, permissions).Scan(&current.ID, &current.Username, &current.DisplayName, &current.Role, &current.Status, &current.IsBootstrapSuperuser, &raw, &current.HasPassword, &current.CreatedAt, &current.LastLoginAt); err != nil {
		if isSuperuserTriggerViolation(err) {
			return nil, ErrSuperuserProtected
		}
		return nil, err
	}
	current.Permissions, err = decodePermissions(raw)
	if err != nil {
		return nil, err
	}
	if in.ProjectIDs != nil {
		if _, err := tx.ExecContext(ctx, `DELETE FROM admin_projects WHERE admin_id=$1`, id); err != nil {
			return nil, err
		}
		if err := insertProjectGrants(ctx, tx, id, *in.ProjectIDs); err != nil {
			return nil, err
		}
	}
	if in.Status != nil && *in.Status == "disabled" {
		if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE admin_id=$1`, id); err != nil {
			return nil, err
		}
	}
	for _, provision := range provisioners {
		if provision != nil {
			if err := provision(ctx, tx, &current); err != nil {
				return nil, err
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	if in.Status != nil && *in.Status == "disabled" {
		s.recordSecurityEvent(ctx, "auth.sessions.revoked", id)
	}
	return &current, nil
}

// Call under the same SHARE ROW EXCLUSIVE lock as the edit or deletion.
// Project wildcards confer global access only on the bootstrap account.
func ensureAdminRemains(ctx context.Context, tx *sql.Tx, id string) error {
	var last bool
	err := tx.QueryRowContext(ctx, `SELECT count(*)=1 AND coalesce(bool_or(id=$1),false)
 FROM admins WHERE status='active' AND jsonb_typeof(permissions)='array'
 AND ((is_bootstrap_superuser AND permissions @> '["*"]'::jsonb) OR permissions @> '["global.admin"]'::jsonb)`, id).Scan(&last)
	if err != nil {
		return fmt.Errorf("check active administrators: %w", err)
	}
	if last {
		return ErrLastFullAdmin
	}
	return nil
}

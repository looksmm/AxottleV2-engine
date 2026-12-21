package coreapi

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/looksmm/AxottleV2-engine/runtime/audit"
	"github.com/looksmm/AxottleV2-engine/runtime/auth"
	"github.com/looksmm/AxottleV2-engine/runtime/projects"
)

// A project-scoped account manager must select one of their own projects.
// Wildcard permissions never substitute for current project membership.
func (s *Server) accountWorkspace(w http.ResponseWriter, r *http.Request) (*http.Request, bool) {
	a := auth.AdminFromContext(r.Context())
	id := strings.TrimSpace(r.Header.Get("X-Axottle-Project"))
	if id == "" && a.IsBootstrapSuperuser {
		return r, true
	}
	if id == "" {
		list, err := s.projects.List(r.Context())
		if err != nil {
			failure(w, 500, "projects unavailable")
			return r, false
		}
		if len(list) != 1 {
			failure(w, 409, "select an accessible project")
			return r, false
		}
		id = list[0].ID
	}
	if _, err := s.projects.Get(r.Context(), id); err != nil {
		projectError(w, err)
		return r, false
	}
	return r.WithContext(projects.WithWorkspace(r.Context(), id, "")), true
}

func accountError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errAccountChanged):
		respond(w, http.StatusConflict, map[string]string{"code": "account_changed", "error": "account has changed"})
	case errors.Is(err, auth.ErrAccountNotFound), errors.Is(err, projects.ErrNotFound):
		failure(w, 404, "account not found")
	case errors.Is(err, auth.ErrPermissionDelegation):
		failure(w, 403, err.Error())
	case errors.Is(err, auth.ErrUsernameTaken):
		failure(w, 409, "username already taken")
	case errors.Is(err, auth.ErrSuperuserProtected), errors.Is(err, auth.ErrLastAdmin), errors.Is(err, auth.ErrLastFullAdmin):
		failure(w, 409, "account protection prevents this change")
	case errors.Is(err, auth.ErrProjectsRequired), errors.Is(err, auth.ErrUnknownPermission), errors.Is(err, auth.ErrNoPermissions), errors.Is(err, auth.ErrEmptyUsername), errors.Is(err, auth.ErrNoLoginMethod):
		failure(w, 400, err.Error())
	default:
		failure(w, 500, "account request failed")
	}
}

func (s *Server) getAccount(w http.ResponseWriter, r *http.Request) {
	actor := auth.AdminFromContext(r.Context())
	id := r.PathValue("id")
	own := actor.ID == id
	if !own && !actor.Can(auth.PermAccountsManage) {
		failure(w, 403, "permission required")
		return
	}
	if !own || (actor.Can(auth.PermAccountsManage) && r.Header.Get("X-Axottle-Project") != "") {
		var ok bool
		r, ok = s.accountWorkspace(w, r)
		if !ok {
			return
		}
	}
	project := projects.ID(r.Context())
	a, err := s.accountSnapshot(r.Context(), id, project)
	if err != nil {
		accountError(w, err)
		return
	}
	if !actor.IsBootstrapSuperuser && a.IsBootstrapSuperuser {
		accountError(w, auth.ErrAccountNotFound)
		return
	}
	// An operator may always read their own profile. Infer an editor scope
	// only for a single explicit grant, just as the directory does.
	if own && actor.Can(auth.PermAccountsManage) && project == "" && !actor.IsBootstrapSuperuser && !a.global && len(a.grants) == 1 {
		r = r.WithContext(projects.WithWorkspace(r.Context(), a.grants[0], ""))
	}
	respond(w, 200, a.view(r))
}

func (s *Server) validateAccountProjects(r *http.Request, ids []string) error {
	if len(ids) == 0 {
		return auth.ErrProjectsRequired
	}
	for _, id := range ids {
		if _, err := s.projects.Get(r.Context(), id); err != nil {
			return projects.ErrNotFound
		}
	}
	return nil
}

func (s *Server) createAccount(w http.ResponseWriter, r *http.Request) {
	r, ok := s.accountWorkspace(w, r)
	if !ok {
		return
	}
	var req struct {
		Username       string   `json:"username"`
		DisplayName    string   `json:"display_name"`
		Password       string   `json:"password"`
		Permissions    []string `json:"permissions"`
		ProjectIDs     []string `json:"project_ids"`
		GlobalProjects bool     `json:"global_projects"`
	}
	if !decode(w, r, &req) {
		return
	}
	actor := auth.AdminFromContext(r.Context())
	if !actor.IsBootstrapSuperuser && (req.GlobalProjects || len(req.ProjectIDs) != 1 || req.ProjectIDs[0] != projects.ID(r.Context())) {
		failure(w, 403, "account must belong only to the selected project")
		return
	}
	if err := auth.ValidatePassword(req.Password); err != nil {
		failure(w, 400, err.Error())
		return
	}
	if err := s.validateAccountProjects(r, req.ProjectIDs); err != nil {
		accountError(w, err)
		return
	}
	token, _ := s.sessions.RequestToken(r)
	var record accountSnapshot
	_, err := s.auth.CreateUser(r.Context(), auth.CreateUserInput{
		Username: req.Username, DisplayName: req.DisplayName, Password: req.Password,
		Permissions: req.Permissions, ProjectIDs: req.ProjectIDs, GlobalProjects: req.GlobalProjects,
	}, func(ctx context.Context, tx *sql.Tx, a *auth.Admin) error {
		if err := s.checkAccountEdit(ctx, tx, a.ID, token, "", nil); err != nil {
			return err
		}
		created, err := scanAccount(tx.QueryRowContext(ctx, accountColumns+" WHERE a.id=$1", a.ID))
		if err != nil {
			return err
		}
		record = created
		return audit.WriteTx(ctx, tx, audit.Entry{ActorType: "admin", ActorID: actor.Username, Action: "auth.account.created", ResourceType: "admin", ResourceID: a.ID, ResourceName: a.Username})
	})
	if err != nil {
		accountError(w, err)
		return
	}
	respond(w, 201, record.view(r))
}

func (s *Server) updateAccount(w http.ResponseWriter, r *http.Request) {
	r, ok := s.accountWorkspace(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	if err := projects.RequireManagedAccount(r.Context(), s.db.DB, id); err != nil {
		accountError(w, err)
		return
	}
	target, err := s.accountSnapshot(r.Context(), id, "")
	if err != nil {
		accountError(w, err)
		return
	}
	var req struct {
		Revision    json.RawMessage `json:"revision"`
		DisplayName *string         `json:"display_name"`
		Status      *string         `json:"status"`
		Permissions *[]string       `json:"permissions"`
		ProjectIDs  *[]string       `json:"project_ids"`
	}
	if !decode(w, r, &req) {
		return
	}
	// Legacy clients omit the revision. Protect their read-to-write interval
	// inside this request. A supplied revision also covers time spent editing.
	revision := target.revision()
	if req.Revision != nil {
		var supplied string
		if json.Unmarshal(req.Revision, &supplied) != nil || strings.TrimSpace(supplied) == "" || len(supplied) > 128 {
			failure(w, 400, "invalid account revision")
			return
		}
		revision = supplied
	}
	if req.DisplayName == nil && req.Status == nil && req.Permissions == nil && req.ProjectIDs == nil {
		failure(w, 400, "account change is required")
		return
	}
	actor := auth.AdminFromContext(r.Context())
	if actor.ID == id && (req.Status != nil || req.Permissions != nil || req.ProjectIDs != nil) {
		failure(w, 400, "cannot change your own access")
		return
	}
	// Validate all supplied fields before invoking any write service.
	if req.Status != nil && *req.Status != "active" && *req.Status != "invited" && *req.Status != "disabled" {
		failure(w, 400, "invalid account status")
		return
	}
	if req.Permissions != nil {
		perms, err := auth.NormalizePermissions(*req.Permissions)
		if err != nil {
			accountError(w, err)
			return
		}
		if err := auth.ValidateDelegation(actor, perms); err != nil {
			accountError(w, err)
			return
		}
		req.Permissions = &perms
		if target.IsBootstrapSuperuser && !auth.HasWildcard(perms) {
			accountError(w, auth.ErrSuperuserProtected)
			return
		}
	}
	if target.IsBootstrapSuperuser && (req.ProjectIDs != nil || req.Status != nil && *req.Status != "active") {
		accountError(w, auth.ErrSuperuserProtected)
		return
	}
	if req.ProjectIDs != nil {
		if err := s.validateAccountProjects(r, *req.ProjectIDs); err != nil && !(actor.IsBootstrapSuperuser && len(*req.ProjectIDs) == 0) {
			accountError(w, err)
			return
		}
		if !actor.IsBootstrapSuperuser && (len(*req.ProjectIDs) != 1 || (*req.ProjectIDs)[0] != projects.ID(r.Context())) {
			failure(w, 403, "account must stay in the selected project")
			return
		}
	}
	token, _ := s.sessions.RequestToken(r)
	var updated accountSnapshot
	_, err = s.auth.UpdateUser(r.Context(), id, auth.UpdateUserInput{
		DisplayName: req.DisplayName, Status: req.Status, Permissions: req.Permissions, ProjectIDs: req.ProjectIDs,
		CheckLocked: func(ctx context.Context, tx *sql.Tx) error {
			return s.checkAccountEdit(ctx, tx, id, token, revision, req.Permissions)
		},
	}, func(ctx context.Context, tx *sql.Tx, a *auth.Admin) error {
		snapshot, err := scanAccount(tx.QueryRowContext(ctx, accountColumns+" WHERE a.id=$1", a.ID))
		if err != nil {
			return err
		}
		updated = snapshot
		return audit.WriteTx(ctx, tx, audit.Entry{ActorType: "admin", ActorID: actor.Username, Action: "auth.account.updated", ResourceType: "admin", ResourceID: a.ID, ResourceName: a.Username})
	})
	if err != nil {
		accountError(w, err)
		return
	}
	respond(w, 200, updated.view(r))
}

func (s *Server) deleteAccount(w http.ResponseWriter, r *http.Request) {
	r, ok := s.accountWorkspace(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	if id == auth.AdminFromContext(r.Context()).ID {
		failure(w, 400, "cannot delete your own account")
		return
	}
	if err := projects.RequireManagedAccount(r.Context(), s.db.DB, id); err != nil {
		accountError(w, err)
		return
	}
	target, err := s.accountSnapshot(r.Context(), id, "")
	if err != nil {
		accountError(w, err)
		return
	}
	token, _ := s.sessions.RequestToken(r)
	actor := auth.AdminFromContext(r.Context())
	err = s.auth.DeleteAccountChecked(r.Context(), id, func(ctx context.Context, tx *sql.Tx) error {
		if err := s.checkAccountEdit(ctx, tx, id, token, target.revision(), nil); err != nil {
			return err
		}
		return audit.WriteTx(ctx, tx, audit.Entry{ActorType: "admin", ActorID: actor.Username, Action: "auth.account.deleted", ResourceType: "admin", ResourceID: id, ResourceName: target.Username})
	})
	if err != nil {
		accountError(w, err)
		return
	}
	respond(w, 200, map[string]string{"status": "account deleted"})
}

func (s *Server) permissions(w http.ResponseWriter, r *http.Request) {
	respond(w, 200, map[string]any{"groups": auth.PermissionRegistry()})
}

package handlers

import (
	"context"
	"errors"
	"net/http"

	"github.com/denilson-oliveira/auth/internal/appcontext"
	"github.com/denilson-oliveira/auth/internal/keycloak"
	"github.com/gin-gonic/gin"
)

// UserAdminAPI is the interface the UsersHandler depends on.
// Using an interface allows the handler to be tested with a mock client.
type UserAdminAPI interface {
	CreateUser(ctx context.Context, req *keycloak.CreateUserRequest) (string, error)
	DeleteUser(ctx context.Context, userID string) error
	GroupIDByTenant(ctx context.Context, tenant string) (string, error)
	AddUserToGroup(ctx context.Context, userID, groupID string) error
	AssignRealmRole(ctx context.Context, userID, roleName string) error
	ExecuteActionsEmail(ctx context.Context, userID string, actions []string) error
	ListUsersByGroupID(ctx context.Context, groupID string) ([]keycloak.UserRepresentation, error)
}

// UsersHandler handles user management endpoints.
type UsersHandler struct {
	admin UserAdminAPI
}

// NewUsersHandler creates a UsersHandler backed by the given UserAdminAPI.
func NewUsersHandler(admin UserAdminAPI) *UsersHandler {
	return &UsersHandler{admin: admin}
}

// ------------------------------------------------------------------
// Request / response types
// ------------------------------------------------------------------

type createUserRequest struct {
	Username  string `json:"username"  binding:"required"`
	Email     string `json:"email"     binding:"required,email"`
	FirstName string `json:"firstName"`
	LastName  string `json:"lastName"`
	// Password is optional. When absent, Keycloak sends an UPDATE_PASSWORD
	// required-action e-mail to the user.
	Password string `json:"password"`
}

type createUserResponse struct {
	ID       string `json:"id"`
	Username string `json:"username"`
	Email    string `json:"email"`
	EmailSent bool  `json:"emailSent"`
}

type userItem struct {
	ID        string `json:"id"`
	Username  string `json:"username"`
	Email     string `json:"email"`
	FirstName string `json:"firstName"`
	LastName  string `json:"lastName"`
	Enabled   bool   `json:"enabled"`
}

// ------------------------------------------------------------------
// POST /api/users
// ------------------------------------------------------------------

// CreateUser creates a new user inside the caller's tenant group.
// Only client-admin and verttice-admin may call this endpoint.
// The tenant is always sourced from the validated JWT (never from the body).
func (h *UsersHandler) CreateUser(c *gin.Context) {
	if !appcontext.IsClientAdmin(c) && !appcontext.IsVertticeAdmin(c) {
		c.JSON(http.StatusForbidden, gin.H{"error": "insufficient permissions"})
		return
	}

	tenant := appcontext.Tenant(c)
	if tenant == "" {
		c.JSON(http.StatusForbidden, gin.H{"error": "no tenant associated with the authenticated user"})
		return
	}

	var req createUserRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	ctx := c.Request.Context()

	groupID, err := h.admin.GroupIDByTenant(ctx, tenant)
	if err != nil {
		if errors.Is(err, keycloak.ErrGroupNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": "tenant group not found in Keycloak"})
			return
		}
		c.JSON(http.StatusBadGateway, gin.H{"error": "failed to resolve tenant group"})
		return
	}

	kcReq := &keycloak.CreateUserRequest{
		Username:  req.Username,
		Email:     req.Email,
		FirstName: req.FirstName,
		LastName:  req.LastName,
		Enabled:   true,
	}
	if req.Password != "" {
		kcReq.Credentials = []keycloak.Credential{
			{Type: "password", Value: req.Password, Temporary: false},
		}
	}

	userID, err := h.admin.CreateUser(ctx, kcReq)
	if err != nil {
		if errors.Is(err, keycloak.ErrUserAlreadyExists) {
			c.JSON(http.StatusConflict, gin.H{"error": "username or email already exists"})
			return
		}
		c.JSON(http.StatusBadGateway, gin.H{"error": "failed to create user"})
		return
	}

	// rollback deletes the just-created user when any post-creation step fails,
	// keeping Keycloak consistent (no orphaned users without group or role).
	rollback := func(status int, reason string) {
		_ = h.admin.DeleteUser(ctx, userID)
		c.JSON(status, gin.H{"error": reason})
	}

	if err := h.admin.AddUserToGroup(ctx, userID, groupID); err != nil {
		rollback(http.StatusBadGateway, "failed to assign user to tenant group")
		return
	}

	if err := h.admin.AssignRealmRole(ctx, userID, "client-user"); err != nil {
		
		if errors.Is(err, keycloak.ErrRoleNotFound) {
			rollback(http.StatusInternalServerError, "realm role client-user not found — contact the administrator")
			return
		}
		rollback(http.StatusBadGateway, "failed to assign role to user")
		return
	}

	emailSent := false
	if req.Password == "" {
		if err := h.admin.ExecuteActionsEmail(ctx, userID, []string{"UPDATE_PASSWORD"}); err != nil {
			// Non-fatal: user is fully set up; e-mail failure is an operational
			// issue (e.g. SMTP not configured). The caller sees emailSent: false.
			_ = err
		} else {
			emailSent = true
		}
	}

	c.JSON(http.StatusCreated, createUserResponse{
		ID:        userID,
		Username:  req.Username,
		Email:     req.Email,
		EmailSent: emailSent,
	})
}

// ------------------------------------------------------------------
// GET /api/users
// ------------------------------------------------------------------

// ListUsers returns all users in the caller's tenant group.
// Only client-admin and verttice-admin may call this endpoint.
// The tenant is always sourced from the validated JWT (never from query params).
func (h *UsersHandler) ListUsers(c *gin.Context) {
	if !appcontext.IsClientAdmin(c) && !appcontext.IsVertticeAdmin(c) {
		c.JSON(http.StatusForbidden, gin.H{"error": "insufficient permissions"})
		return
	}

	tenant := appcontext.Tenant(c)
	if tenant == "" {
		c.JSON(http.StatusForbidden, gin.H{"error": "no tenant associated with the authenticated user"})
		return
	}

	ctx := c.Request.Context()

	groupID, err := h.admin.GroupIDByTenant(ctx, tenant)
	if err != nil {
		if errors.Is(err, keycloak.ErrGroupNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": "tenant group not found in Keycloak"})
			return
		}
		c.JSON(http.StatusBadGateway, gin.H{"error": "failed to resolve tenant group"})
		return
	}

	kcUsers, err := h.admin.ListUsersByGroupID(ctx, groupID)
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": "failed to list users"})
		return
	}

	users := make([]userItem, 0, len(kcUsers))
	for _, u := range kcUsers {
		users = append(users, userItem{
			ID:        u.ID,
			Username:  u.Username,
			Email:     u.Email,
			FirstName: u.FirstName,
			LastName:  u.LastName,
			Enabled:   u.Enabled,
		})
	}

	c.JSON(http.StatusOK, users)
}

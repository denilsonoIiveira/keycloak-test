// Package appcontext provides typed helpers for storing and retrieving
// authentication information (tenant, roles, user identity) in a Gin context.
// Unexported string constants are used as keys to avoid collisions with other
// middleware that also call gin.Context.Set.
package appcontext

import "github.com/gin-gonic/gin"

const (
	keyTenant = "auth.tenant"
	keyRoles  = "auth.roles"
	keyUser   = "auth.user"
)

// UserInfo holds the basic identity fields sourced from the JWT.
type UserInfo struct {
	Username string
	Email    string
	Name     string
}

// --- Tenant ---

// SetTenant stores the primary tenant name in the Gin context.
func SetTenant(c *gin.Context, tenant string) {
	c.Set(keyTenant, tenant)
}

// Tenant retrieves the primary tenant name. Returns an empty string when not set.
func Tenant(c *gin.Context) string {
	v, _ := c.Get(keyTenant)
	s, _ := v.(string)
	return s
}

// --- Roles ---

// SetRoles stores the realm roles slice in the Gin context.
func SetRoles(c *gin.Context, roles []string) {
	c.Set(keyRoles, roles)
}

// Roles retrieves the realm roles slice. Returns nil when not set.
func Roles(c *gin.Context) []string {
	v, _ := c.Get(keyRoles)
	roles, _ := v.([]string)
	return roles
}

// --- User ---

// SetUser stores the user identity fields in the Gin context.
func SetUser(c *gin.Context, u UserInfo) {
	c.Set(keyUser, u)
}

// User retrieves the user identity. Returns a zero-value UserInfo when not set.
func User(c *gin.Context) UserInfo {
	v, _ := c.Get(keyUser)
	u, _ := v.(UserInfo)
	return u
}

// --- Role helpers ---

// HasRole reports whether the authenticated user holds the given realm role.
func HasRole(c *gin.Context, role string) bool {
	for _, r := range Roles(c) {
		if r == role {
			return true
		}
	}
	return false
}

// IsVertticeAdmin reports whether the user carries the verttice-admin role,
// which grants full platform access.
func IsVertticeAdmin(c *gin.Context) bool {
	return HasRole(c, "verttice-admin")
}

// IsClientAdmin reports whether the user carries the client-admin role.
// A client-admin may only manage users within their own tenant group.
//
// Enforcement pattern for protected endpoints:
//
//	if !appcontext.IsVertticeAdmin(c) && !appcontext.IsClientAdmin(c) {
//	    c.AbortWithStatus(http.StatusForbidden); return
//	}
//	if appcontext.IsClientAdmin(c) && !appcontext.IsVertticeAdmin(c) {
//	    if appcontext.Tenant(c) != targetGroup {
//	        c.AbortWithStatus(http.StatusForbidden); return
//	    }
//	}
func IsClientAdmin(c *gin.Context) bool {
	return HasRole(c, "client-admin")
}

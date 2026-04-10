package auth

import "github.com/golang-jwt/jwt/v5"

// RealmAccess holds the realm-level roles embedded in the Keycloak JWT.
type RealmAccess struct {
	Roles []string `json:"roles"`
}

// Claims extends jwt.RegisteredClaims with Keycloak-specific fields produced by
// the Group Membership mapper and the standard user attributes.
type Claims struct {
	jwt.RegisteredClaims

	// Tenant is populated by the Keycloak Group Membership mapper (claim name "tenant").
	// It contains the group name(s) the user belongs to, e.g. ["acme"].
	Tenant []string `json:"tenant"`

	RealmAccess RealmAccess `json:"realm_access"`

	PreferredUsername string `json:"preferred_username"`
	Email             string `json:"email"`
	Name              string `json:"name"`
}

// HasRole reports whether any of the realm roles matches the given role name.
func (c *Claims) HasRole(role string) bool {
	for _, r := range c.RealmAccess.Roles {
		if r == role {
			return true
		}
	}
	return false
}

// IsVertticeAdmin reports whether the user carries the verttice-admin realm role.
func (c *Claims) IsVertticeAdmin() bool {
	return c.HasRole("verttice-admin")
}

// IsClientAdmin reports whether the user carries the client-admin realm role.
func (c *Claims) IsClientAdmin() bool {
	return c.HasRole("client-admin")
}

// PrimaryTenant returns the first tenant value, or an empty string when the
// slice is empty (users should always belong to at least one group).
func (c *Claims) PrimaryTenant() string {
	if len(c.Tenant) == 0 {
		return ""
	}
	return c.Tenant[0]
}

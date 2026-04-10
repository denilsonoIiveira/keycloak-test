package middleware

import (
	"net/http"
	"strings"

	"github.com/denilson-oliveira/auth/internal/appcontext"
	"github.com/denilson-oliveira/auth/internal/auth"
	"github.com/gin-gonic/gin"
)

// Auth returns a Gin middleware that enforces JWT authentication.
// It reads the Bearer token from the Authorization header, validates it using
// the provided Validator (JWKS-backed), and populates the Gin context with the
// claims extracted from the token.
//
// Tenant and roles are ALWAYS sourced from the validated JWT, never from the
// request body or query parameters.
func Auth(v *auth.Validator) gin.HandlerFunc {
	return func(c *gin.Context) {
		tokenStr, ok := extractBearer(c.GetHeader("Authorization"))
		if !ok {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "missing or malformed authorization header"})
			return
		}

		claims, err := v.ValidateAccessToken(tokenStr)
		if err != nil {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "invalid or expired token"})
			return
		}

		appcontext.SetTenant(c, claims.PrimaryTenant())
		appcontext.SetRoles(c, claims.RealmAccess.Roles)
		appcontext.SetUser(c, appcontext.UserInfo{
			Username: claims.PreferredUsername,
			Email:    claims.Email,
			Name:     claims.Name,
		})

		c.Next()
	}
}

// extractBearer splits "Bearer <token>" and returns the token string.
func extractBearer(header string) (string, bool) {
	const prefix = "Bearer "
	if !strings.HasPrefix(header, prefix) {
		return "", false
	}
	token := strings.TrimSpace(header[len(prefix):])
	if token == "" {
		return "", false
	}
	return token, true
}

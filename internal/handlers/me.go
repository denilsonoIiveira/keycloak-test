package handlers

import (
	"net/http"

	"github.com/denilson-oliveira/auth/internal/appcontext"
	"github.com/gin-gonic/gin"
)

type meResponse struct {
	Username string   `json:"username"`
	Email    string   `json:"email"`
	Name     string   `json:"name"`
	Tenant   string   `json:"tenant"`
	Roles    []string `json:"roles"`
}

// Me handles GET /api/me.
// It returns the identity information extracted from the validated JWT by the
// auth middleware. This endpoint is useful during development to verify that
// the middleware pipeline and claim mapping are working correctly.
func Me(c *gin.Context) {
	user := appcontext.User(c)
	c.JSON(http.StatusOK, meResponse{
		Username: user.Username,
		Email:    user.Email,
		Name:     user.Name,
		Tenant:   appcontext.Tenant(c),
		Roles:    appcontext.Roles(c),
	})
}

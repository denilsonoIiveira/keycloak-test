package handlers

import (
	"errors"
	"net/http"

	"github.com/denilson-oliveira/auth/internal/auth"
	"github.com/gin-gonic/gin"
)

// LoginHandler handles POST /login.
// It reads username and password from the JSON body, exchanges them for
// Keycloak tokens via the password grant, and returns the token set to the
// caller.
//
// Tenant is never read from the body; it is always extracted from the JWT by
// the auth middleware on subsequent protected requests.
type LoginHandler struct {
	tokenClient *auth.TokenClient
}

// NewLoginHandler creates a LoginHandler backed by the given TokenClient.
func NewLoginHandler(tc *auth.TokenClient) *LoginHandler {
	return &LoginHandler{tokenClient: tc}
}

type loginRequest struct {
	Username string `json:"username" binding:"required"`
	Password string `json:"password" binding:"required"`
}

type loginResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    int    `json:"expires_in"`
	TokenType    string `json:"token_type"`
}

// Login is the handler function registered on POST /login.
func (h *LoginHandler) Login(c *gin.Context) {
	var req loginRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "username and password are required"})
		return
	}

	tr, err := h.tokenClient.ExchangePassword(c.Request.Context(), req.Username, req.Password)
	if err != nil {
		if errors.Is(err, auth.ErrInvalidCredentials) {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid username or password"})
			return
		}
		c.JSON(http.StatusBadGateway, gin.H{"error": "authentication service unavailable"})
		return
	}

	c.JSON(http.StatusOK, loginResponse{
		AccessToken:  tr.AccessToken,
		RefreshToken: tr.RefreshToken,
		ExpiresIn:    tr.ExpiresIn,
		TokenType:    tr.TokenType,
	})
}

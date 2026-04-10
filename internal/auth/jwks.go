package auth

import (
	"context"
	"fmt"
	"time"

	"github.com/MicahParks/keyfunc/v2"
	"github.com/golang-jwt/jwt/v5"
)

// Validator holds the JWKS-backed key function and the expected issuer URL.
// It is safe for concurrent use after construction.
type Validator struct {
	jwks   *keyfunc.JWKS
	issuer string
}

// NewValidator initialises a JWKS client that refreshes automatically every
// 5 minutes and validates tokens against the supplied issuer.
func NewValidator(ctx context.Context, jwksURL, issuer string) (*Validator, error) {
	opts := keyfunc.Options{
		Ctx: ctx,
		RefreshErrorHandler: func(err error) {
			// Non-fatal: the previously cached key set will continue to work.
			
		},
		RefreshInterval:   5 * time.Minute,
		RefreshRateLimit:  time.Minute,
		RefreshTimeout:    10 * time.Second,
		RefreshUnknownKID: true,
	}

	jwks, err := keyfunc.Get(jwksURL, opts)
	
	if err != nil {
		return nil, fmt.Errorf("initialising JWKS client: %w", err)
	}

	return &Validator{jwks: jwks, issuer: issuer}, nil
}

// ValidateAccessToken parses the token string, verifies its signature using the
// JWKS and checks standard claims (exp, iss).
// Returns fully populated *Claims on success.
func (v *Validator) ValidateAccessToken(tokenString string) (*Claims, error) {
	claims := &Claims{}

	token, err := jwt.ParseWithClaims(
		tokenString,
		claims,
		v.jwks.Keyfunc,
		jwt.WithExpirationRequired(),
		jwt.WithIssuer(v.issuer),
		jwt.WithAudience("account"),
		jwt.WithValidMethods([]string{
			"RS256", "RS384", "RS512",
			"ES256", "ES384", "ES512",
		}),
	)
	if err != nil {
	
		return nil, fmt.Errorf("invalid token: %w", err)
	}

	if !token.Valid {
	
		return nil, fmt.Errorf("token is not valid")
	}

	return claims, nil
}

// Close shuts down the background JWKS refresh goroutine.
func (v *Validator) Close() {
	v.jwks.EndBackground()
}

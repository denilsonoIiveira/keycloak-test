// Package keycloak provides a client for the Keycloak Admin REST API.
// It authenticates using a service account (client_credentials grant) and
// automatically renews the token on demand when it is about to expire.
package keycloak

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/denilson-oliveira/auth/internal/config"
)

// Sentinel errors returned by the Admin client.
var (
	ErrGroupNotFound    = errors.New("keycloak: tenant group not found")
	ErrUserAlreadyExists = errors.New("keycloak: user already exists")
	ErrRoleNotFound     = errors.New("keycloak: role not found")
)

// ------------------------------------------------------------------
// Token holder (client_credentials, on-demand renewal)
// ------------------------------------------------------------------

type tokenHolder struct {
	mu          sync.RWMutex
	accessToken string
	expiresAt   time.Time
}

// valid reports whether the stored token can still be used for at least
// one more minute (avoids edge-case expiry mid-request).
func (h *tokenHolder) valid() bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.accessToken != "" && time.Until(h.expiresAt) > time.Minute
}

func (h *tokenHolder) store(token string, expiresIn int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.accessToken = token
	h.expiresAt = time.Now().Add(time.Duration(expiresIn) * time.Second)
}

func (h *tokenHolder) get() string {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.accessToken
}

// ------------------------------------------------------------------
// Keycloak Admin API representations
// ------------------------------------------------------------------

// CreateUserRequest maps to the Keycloak UserRepresentation used on POST /users.
type CreateUserRequest struct {
	Username      string        `json:"username"`
	Email         string        `json:"email"`
	FirstName     string        `json:"firstName"`
	LastName      string        `json:"lastName"`
	Enabled       bool          `json:"enabled"`
	EmailVerified bool          `json:"emailVerified"`
	Credentials   []Credential  `json:"credentials,omitempty"`
}

// Credential represents a password credential for user creation.
type Credential struct {
	Type      string `json:"type"`
	Value     string `json:"value"`
	Temporary bool   `json:"temporary"`
}

// UserRepresentation is the subset of Keycloak's UserRepresentation returned
// to callers of this client.
type UserRepresentation struct {
	ID        string `json:"id"`
	Username  string `json:"username"`
	Email     string `json:"email"`
	FirstName string `json:"firstName"`
	LastName  string `json:"lastName"`
	Enabled   bool   `json:"enabled"`
}

// groupRepresentation is used internally to parse the group tree from the Admin API.
type groupRepresentation struct {
	ID          string                `json:"id"`
	Name        string                `json:"name"`
	Path        string                `json:"path"`
	SubGroups   []groupRepresentation `json:"subGroups"`
}

// roleRepresentation is used internally for role-mappings calls.
type roleRepresentation struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// tokenResponse holds the fields we need from the Keycloak token endpoint.
type tokenResponse struct {
	AccessToken string `json:"access_token"`
	ExpiresIn   int    `json:"expires_in"`
}

// ------------------------------------------------------------------
// Client
// ------------------------------------------------------------------

// Client is a thread-safe client for the Keycloak Admin REST API.
// Obtain one via NewAdminClient; do not copy after first use.
type Client struct {
	baseURL     string // e.g. http://localhost:8080/admin/realms/verttice
	tokenURL    string // realm token endpoint (openid-connect/token)
	clientID    string
	clientSecret string
	httpClient  *http.Client
	token       tokenHolder
}

// NewAdminClient creates a Client from the application config.
func NewAdminClient(cfg *config.Config) *Client {
	return &Client{
		baseURL:      cfg.AdminRealmURL,
		tokenURL:     cfg.TokenURL,
		clientID:     cfg.KeycloakAdminClientID,
		clientSecret: cfg.KeycloakAdminSecret,
		httpClient:   &http.Client{Timeout: 15 * time.Second},
	}
}

// getToken returns a valid service-account access token, fetching a new one
// from the Keycloak token endpoint when the current one is expired or absent.
func (c *Client) getToken(ctx context.Context) (string, error) {
	if c.token.valid() {
		return c.token.get(), nil
	}

	form := url.Values{}
	form.Set("grant_type", "client_credentials")
	form.Set("client_id", c.clientID)
	form.Set("client_secret", c.clientSecret)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", fmt.Errorf("keycloak admin token request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("keycloak admin token fetch: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return "", fmt.Errorf("keycloak admin token: unexpected status %d: %s", resp.StatusCode, body)
	}

	var tr tokenResponse
	if err := json.NewDecoder(resp.Body).Decode(&tr); err != nil {
		return "", fmt.Errorf("keycloak admin token decode: %w", err)
	}

	c.token.store(tr.AccessToken, tr.ExpiresIn)
	return tr.AccessToken, nil
}

// doJSON is a convenience helper that builds an authenticated JSON request,
// executes it, and optionally decodes the response body into dst.
// query may be nil when no query parameters are needed.
func (c *Client) doJSON(ctx context.Context, method, path string, query url.Values, body any, dst any) (*http.Response, error) {
	token, err := c.getToken(ctx)
	if err != nil {
		return nil, err
	}

	var bodyReader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("marshal request body: %w", err)
		}
		bodyReader = bytes.NewReader(b)
	}

	rawURL := c.baseURL + path
	if len(query) > 0 {
		rawURL += "?" + query.Encode()
	}

	req, err := http.NewRequestWithContext(ctx, method, rawURL, bodyReader)
	if err != nil {
		return nil, fmt.Errorf("build admin API request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("admin API %s %s: %w", method, path, err)
	}

	// Only decode the body when the request succeeded (2xx) and the caller
	// wants the response unmarshalled. For non-2xx responses, read the body
	// to build a meaningful error message and leave status-code checking to
	// the caller.
	if dst != nil && resp.StatusCode >= 200 && resp.StatusCode < 300 {
		defer resp.Body.Close()
		if err := json.NewDecoder(resp.Body).Decode(dst); err != nil {
			return resp, fmt.Errorf("decode admin API response: %w", err)
		}
	}

	return resp, nil
}

// ------------------------------------------------------------------
// CreateUser — POST /users
// ------------------------------------------------------------------

// CreateUser creates a new user in the Keycloak realm and returns the new user's ID.
// Returns ErrUserAlreadyExists when the username or e-mail is already taken.
func (c *Client) CreateUser(ctx context.Context, req *CreateUserRequest) (string, error) {
	resp, err := c.doJSON(ctx, http.MethodPost, "/users", nil, req, nil)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusConflict {
		return "", ErrUserAlreadyExists
	}
	if resp.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(resp.Body)
		return "", fmt.Errorf("create user: unexpected status %d: %s", resp.StatusCode, body)
	}

	// Keycloak returns the new user URL in the Location header.
	location := resp.Header.Get("Location")
	if location == "" {
		return "", fmt.Errorf("create user: missing Location header")
	}
	parts := strings.Split(strings.TrimRight(location, "/"), "/")
	return parts[len(parts)-1], nil
}

// ------------------------------------------------------------------
// DeleteUser — DELETE /users/{id}
// ------------------------------------------------------------------

// DeleteUser removes a user from the realm. Used for rollback when post-creation
// steps (group assignment, role assignment) fail.
func (c *Client) DeleteUser(ctx context.Context, userID string) error {
	resp, err := c.doJSON(ctx, http.MethodDelete, "/users/"+userID, nil, nil, nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("delete user: unexpected status %d: %s", resp.StatusCode, body)
	}
	return nil
}

// ------------------------------------------------------------------
// GroupIDByTenant — GET /groups (tree walk)
// ------------------------------------------------------------------

// GroupIDByTenant resolves the Keycloak group ID for the given tenant name.
// It searches for a group named exactly <tenant> (e.g. "acme") and then
// confirms the path is /clientes/<tenant> to avoid ambiguous matches.
// Returns ErrGroupNotFound when no matching group exists.
func (c *Client) GroupIDByTenant(ctx context.Context, tenant string) (string, error) {
	q := url.Values{}
	q.Set("search", tenant)
	q.Set("exact", "true")

	var groups []groupRepresentation
	resp, err := c.doJSON(ctx, http.MethodGet, "/groups", q, nil, &groups)
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("list groups: unexpected status %d", resp.StatusCode)
	}

	// The search may return parent groups whose subgroups match; walk the
	// result to find the entry with path /clientes/<tenant>.
	targetPath := "/clients/" + tenant
	for _, g := range groups {
		if id := findGroupByPath(g, targetPath); id != "" {
			return id, nil
		}
	}
	return "", ErrGroupNotFound
}

// findGroupByPath recursively walks the group tree looking for a group whose
// path matches targetPath. Returns the group ID when found, empty string otherwise.
func findGroupByPath(g groupRepresentation, targetPath string) string {
	if g.Path == targetPath {
		return g.ID
	}
	for _, sub := range g.SubGroups {
		if id := findGroupByPath(sub, targetPath); id != "" {
			return id
		}
	}
	return ""
}

// ------------------------------------------------------------------
// AddUserToGroup — PUT /users/{id}/groups/{groupId}
// ------------------------------------------------------------------

// AddUserToGroup adds the user to the specified group.
func (c *Client) AddUserToGroup(ctx context.Context, userID, groupID string) error {
	path := fmt.Sprintf("/users/%s/groups/%s", userID, groupID)
	resp, err := c.doJSON(ctx, http.MethodPut, path, nil, nil, nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("add user to group: unexpected status %d: %s", resp.StatusCode, body)
	}
	return nil
}

// ------------------------------------------------------------------
// AssignRealmRole — POST /users/{id}/role-mappings/realm
// ------------------------------------------------------------------

// AssignRealmRole assigns the named realm role to the user.
// Returns ErrRoleNotFound when the role does not exist in the realm.
func (c *Client) AssignRealmRole(ctx context.Context, userID, roleName string) error {
	// First fetch the role representation to obtain its ID.
	var role roleRepresentation
	resp, err := c.doJSON(ctx, http.MethodGet, "/roles/"+roleName, nil, nil, &role)
	if err != nil {
		return err
	}
	if resp.StatusCode == http.StatusNotFound {
		return ErrRoleNotFound
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("get role %q: unexpected status %d", roleName, resp.StatusCode)
	}

	path := fmt.Sprintf("/users/%s/role-mappings/realm", userID)
	resp2, err := c.doJSON(ctx, http.MethodPost, path, nil, []roleRepresentation{role}, nil)
	if err != nil {
		return err
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusNoContent {
		body, _ := io.ReadAll(resp2.Body)
		return fmt.Errorf("assign realm role: unexpected status %d: %s", resp2.StatusCode, body)
	}
	return nil
}

// ------------------------------------------------------------------
// ExecuteActionsEmail — PUT /users/{id}/execute-actions-email
// ------------------------------------------------------------------

// ExecuteActionsEmail triggers the required-actions e-mail for the user.
// Common actions: "UPDATE_PASSWORD", "VERIFY_EMAIL".
func (c *Client) ExecuteActionsEmail(ctx context.Context, userID string, actions []string) error {
	path := fmt.Sprintf("/users/%s/execute-actions-email", userID)
	resp, err := c.doJSON(ctx, http.MethodPut, path, nil, actions, nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("execute actions email: unexpected status %d: %s", resp.StatusCode, body)
	}
	return nil
}

// ------------------------------------------------------------------
// ListUsersByGroupID — GET /groups/{id}/members
// ------------------------------------------------------------------

// ListUsersByGroupID returns all users that belong to the given group.
func (c *Client) ListUsersByGroupID(ctx context.Context, groupID string) ([]UserRepresentation, error) {
	path := fmt.Sprintf("/groups/%s/members", groupID)
	var users []UserRepresentation
	resp, err := c.doJSON(ctx, http.MethodGet, path, nil, nil, &users)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("list group members: unexpected status %d", resp.StatusCode)
	}
	return users, nil
}

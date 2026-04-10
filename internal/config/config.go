package config

import (
	"fmt"
	"os"
)

type Config struct {
	KeycloakURL            string
	KeycloakRealm          string
	KeycloakClientID       string
	KeycloakSecret         string
	KeycloakAdminClientID  string
	KeycloakAdminSecret    string
	TokenURL               string
	JWKSURL                string
	AdminRealmURL          string
	Port                   string
}

func Load() (*Config, error) {
	keycloakURL := getEnv("KEYCLOAK_URL", "http://localhost:8080")
	realm := getEnv("KEYCLOAK_REALM", "verttice")
	clientID := mustGetEnv("KEYCLOAK_CLIENT_ID")
	clientSecret := mustGetEnv("KEYCLOAK_CLIENT_SECRET")
	adminClientID := mustGetEnv("KEYCLOAK_ADMIN_CLIENT_ID")
	adminClientSecret := mustGetEnv("KEYCLOAK_ADMIN_CLIENT_SECRET")

	if clientID == "" {
		return nil, fmt.Errorf("KEYCLOAK_CLIENT_ID is required")
	}
	if clientSecret == "" {
		return nil, fmt.Errorf("KEYCLOAK_CLIENT_SECRET is required")
	}
	if adminClientID == "" {
		return nil, fmt.Errorf("KEYCLOAK_ADMIN_CLIENT_ID is required")
	}
	if adminClientSecret == "" {
		return nil, fmt.Errorf("KEYCLOAK_ADMIN_CLIENT_SECRET is required")
	}

	base := fmt.Sprintf("%s/realms/%s/protocol/openid-connect", keycloakURL, realm)

	return &Config{
		KeycloakURL:           keycloakURL,
		KeycloakRealm:         realm,
		KeycloakClientID:      clientID,
		KeycloakSecret:        clientSecret,
		KeycloakAdminClientID: adminClientID,
		KeycloakAdminSecret:   adminClientSecret,
		TokenURL:              base + "/token",
		JWKSURL:               base + "/certs",
		AdminRealmURL:         fmt.Sprintf("%s/admin/realms/%s", keycloakURL, realm),
		Port:                  getEnv("PORT", "8081"),
	}, nil
}

func getEnv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func mustGetEnv(key string) string {
	return os.Getenv(key)
}

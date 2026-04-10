package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/denilson-oliveira/auth/internal/auth"
	"github.com/denilson-oliveira/auth/internal/config"
	"github.com/denilson-oliveira/auth/internal/handlers"
	"github.com/denilson-oliveira/auth/internal/keycloak"
	"github.com/denilson-oliveira/auth/internal/middleware"
	"github.com/gin-contrib/cors"
	"github.com/gin-gonic/gin"
	"github.com/joho/godotenv"
)

func main() {
	// Load .env file when present (development convenience; ignored in production).
	_ = godotenv.Load()

	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("configuration error: %v", err)
	}

	// Background context tied to process lifetime; passed to the JWKS client so
	// it can stop its refresh goroutine when the server shuts down.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	issuerURL := fmt.Sprintf("%s/realms/%s", cfg.KeycloakURL, cfg.KeycloakRealm)
	
	validator, err := auth.NewValidator(ctx, cfg.JWKSURL, issuerURL)
	if err != nil {
		log.Fatalf("JWKS initialisation error: %v", err)
	}
	defer validator.Close()

	tokenClient := auth.NewTokenClient(cfg.TokenURL, cfg.KeycloakClientID, cfg.KeycloakSecret)
	loginHandler := handlers.NewLoginHandler(tokenClient)

	adminClient := keycloak.NewAdminClient(cfg)

	usersHandler := handlers.NewUsersHandler(adminClient)

	router := gin.New()
	router.Use(cors.New(cors.Config{
		AllowOrigins:     []string{"http://localhost:5173", "http://127.0.0.1:5173"},
		AllowMethods:     []string{"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"},
		AllowHeaders:     []string{"Origin", "Content-Type", "Accept", "Authorization"},
		ExposeHeaders:   []string{"Content-Length"},
		AllowCredentials: false,
		MaxAge:           12 * time.Hour,
	}))
	router.Use(gin.Logger(), gin.Recovery())

	// Public routes — no JWT required.
	router.POST("/login", loginHandler.Login)

	// Protected routes — JWT required; claims are read from the Gin context set
	// by the Auth middleware. Tenant and roles must NEVER be read from the body.
	api := router.Group("/api", middleware.Auth(validator))
	{
		api.GET("/me", handlers.Me)
		api.POST("/users", usersHandler.CreateUser)
		api.GET("/users", usersHandler.ListUsers)
	}

	srv := &http.Server{
		Addr:         ":" + cfg.Port,
		Handler:      router,
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 15 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	// Graceful shutdown on SIGINT / SIGTERM.
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		log.Printf("server listening on :%s", cfg.Port)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("server error: %v", err)
		}
	}()

	<-quit
	log.Println("shutting down server…")

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer shutdownCancel()

	if err := srv.Shutdown(shutdownCtx); err != nil {
		log.Fatalf("server forced shutdown: %v", err)
	}

	log.Println("server exited")
}

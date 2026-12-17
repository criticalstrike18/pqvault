package main

import (
	"context"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/criticalstrike18/pqvault-backend/internal/config"
	"github.com/criticalstrike18/pqvault-backend/internal/crypto"
	"github.com/criticalstrike18/pqvault-backend/internal/httpapi"
	"github.com/criticalstrike18/pqvault-backend/internal/store"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "create-owner" {
		runCreateOwner(os.Args[2:])
		return
	}
	if len(os.Args) > 1 && os.Args[1] != "serve" {
		log.Fatalf("unknown subcommand %q (expected: serve or create-owner)", os.Args[1])
	}
	runServer()
}

func runCreateOwner(args []string) {
	fs := flag.NewFlagSet("create-owner", flag.ExitOnError)
	email := fs.String("email", "", "Owner email address (required)")
	name := fs.String("name", "Owner", "Owner display name")
	password := fs.String("password", "", "Owner password (auto-generated if omitted)")
	reset := fs.Bool("reset-password", false, "Update password if email already exists")
	_ = fs.Parse(args)

	if *email == "" {
		log.Fatal("create-owner: --email is required")
	}

	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("config error: %v", err)
	}
	st, err := store.Open(cfg.DBPath, cfg.MasterKey)
	if err != nil {
		log.Fatalf("store error: %v", err)
	}
	defer func() { _ = st.Close() }()

	pw := *password
	generated := false
	if pw == "" {
		raw, err := crypto.GenerateRandomBytes(18)
		if err != nil {
			log.Fatalf("generate password: %v", err)
		}
		pw = base64.RawURLEncoding.EncodeToString(raw)
		generated = true
	}

	ctx := context.Background()
	user, err := st.CreateUser(ctx, *email, *name, pw, "admin")
	if errors.Is(err, store.ErrConflict) && *reset {
		if err := st.UpdateUserPassword(ctx, *email, pw); err != nil {
			log.Fatalf("reset password: %v", err)
		}
		st.RecordAudit(ctx, "", "server-cli", *email, "auth.password_reset", *email, "localhost", "Owner password rotated via server CLI")
		fmt.Printf("Owner password updated for %s\n", *email)
		if generated {
			fmt.Printf("Generated Password: %s\n", pw)
		}
		return
	}
	if err != nil {
		log.Fatalf("create owner: %v", err)
	}

	st.RecordAudit(ctx, "", "server-cli", user.Email, "auth.owner_created", user.Email, "localhost", "Owner created via server CLI")
	fmt.Printf("Owner created: %s (%s)\n", user.Email, user.ID)
	if generated {
		fmt.Printf("Generated Password: %s\n", pw)
	}
}

func runServer() {
	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("config error: %v", err)
	}

	st, err := store.Open(cfg.DBPath, cfg.MasterKey)
	if err != nil {
		log.Fatalf("store error: %v", err)
	}
	defer func() { _ = st.Close() }()

	srv := httpapi.NewServer(cfg, st)
	addr := cfg.ListenHost + ":" + cfg.Port
	httpSrv := &http.Server{
		Addr:              addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       20 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	go func() {
		log.Printf("PQVault listening on http://%s (env=%s, self_signup=%v, edge_secret=%v)",
			addr, cfg.AppEnv, cfg.AllowSelfSignup, cfg.EdgeSharedSecret != "")
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("server error: %v", err)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(ctx)
}

// Sprag - a post-quantum-safe end-to-end encrypted file dropbox.
// Copyright (C) 2026 Tobias von Dewitz <tobias@vondewitz.org>
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.

package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	sprag "github.com/elcamino/sprag"
	"github.com/elcamino/sprag/internal/blob"
	"github.com/elcamino/sprag/internal/config"
	"github.com/elcamino/sprag/internal/filesystem"
	httpapi "github.com/elcamino/sprag/internal/http"
	s3store "github.com/elcamino/sprag/internal/s3"
	"github.com/elcamino/sprag/internal/store"
)

var healthHTTPClient = http.DefaultClient

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))

	if len(os.Args) > 1 && os.Args[1] == "hash-password" {
		if err := hashPassword(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		endpoint := defaultHealthEndpoint()
		if len(os.Args) > 2 {
			endpoint = os.Args[2]
		}
		if err := healthCheck(endpoint); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
		return
	}

	if err := run(logger); err != nil {
		logger.Error("startup failed", "error", err)
		os.Exit(1)
	}
}

func defaultHealthEndpoint() string {
	port := strings.TrimSpace(os.Getenv("PORT"))
	if port == "" {
		port = "8080"
	}
	return "http://127.0.0.1:" + port + "/healthz"
}

func healthCheck(endpoint string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	resp, err := healthHTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("health endpoint returned %s", resp.Status)
	}
	return nil
}

// hashPassword prints a bcrypt hash for an admin password, suitable for the
// ADMIN_PASSWORD_HASH configuration value. The password is read from the first
// argument or, if none is given, from stdin (so it can be piped in).
func hashPassword(args []string) error {
	var password string
	if len(args) > 0 {
		password = args[0]
	} else {
		fmt.Fprint(os.Stderr, "Enter admin password: ")
		scanner := bufio.NewScanner(os.Stdin)
		if !scanner.Scan() {
			if err := scanner.Err(); err != nil {
				return err
			}
			return fmt.Errorf("no password provided")
		}
		password = scanner.Text()
	}
	password = strings.TrimRight(password, "\r\n")
	if password == "" {
		return fmt.Errorf("password must not be empty")
	}
	hash, err := httpapi.HashAdminPassword(password)
	if err != nil {
		return err
	}
	fmt.Println(hash)
	return nil
}

func run(logger *slog.Logger) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	cfg, err := config.Load()
	if err != nil {
		return err
	}
	logger.Info("configuration loaded", "config", cfg.Redacted())

	db, err := store.Open(ctx, cfg.DBPath)
	if err != nil {
		return err
	}
	defer db.Close()

	objects, err := newBlobStore(ctx, cfg)
	if err != nil {
		return err
	}

	frontend, err := sprag.FrontendFS()
	if err != nil {
		return err
	}
	handler, err := httpapi.New(httpapi.Dependencies{
		Store:     db,
		BlobStore: objects,
		Config:    newHTTPConfig(cfg),
		Logger:    logger,
		StaticFS:  httpapi.FS(frontend),
	})
	if err != nil {
		return err
	}

	server := newHTTPServer(cfg.Port, handler)
	errCh := make(chan error, 1)
	go func() {
		logger.Info("server listening", "addr", server.Addr)
		errCh <- server.ListenAndServe()
	}()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		return server.Shutdown(shutdownCtx)
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

func newBlobStore(ctx context.Context, cfg config.Config) (blob.Store, error) {
	switch cfg.Storage.Backend {
	case config.StorageBackendS3:
		return s3store.New(ctx, s3store.Config{
			Endpoint:     cfg.S3.Endpoint,
			Region:       cfg.S3.Region,
			Bucket:       cfg.S3.Bucket,
			AccessKey:    cfg.S3.AccessKey,
			SecretKey:    cfg.S3.SecretKey,
			UsePathStyle: cfg.S3.UsePathStyle,
		})
	case config.StorageBackendLocal:
		return filesystem.New(cfg.Storage.LocalPath)
	default:
		return nil, fmt.Errorf("unsupported storage backend %q", cfg.Storage.Backend)
	}
}

// newHTTPServer bounds connection lifetimes without capping transfer time:
// ReadHeaderTimeout stops slow-header connections and IdleTimeout reaps idle
// keep-alive connections, but ReadTimeout/WriteTimeout stay unset because
// multi-gigabyte uploads and downloads over slow links are legitimate and any
// whole-request deadline would kill them mid-transfer.
func newHTTPServer(port string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              ":" + port,
		Handler:           handler,
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
}

func newHTTPConfig(cfg config.Config) httpapi.Config {
	storagePrefix := cfg.Storage.Prefix
	if cfg.Storage.Backend == config.StorageBackendS3 {
		storagePrefix = cfg.S3.Prefix
	}
	return httpapi.Config{
		BaseURL:           cfg.BaseURL,
		SessionSecret:     cfg.SessionSecret,
		AdminUsername:     cfg.AdminUsername,
		AdminPassword:     cfg.AdminPassword,
		AdminPasswordHash: cfg.AdminPasswordHash,
		AdminAPIToken:     cfg.AdminAPIToken,
		IPStorageMode:     cfg.IPStorageMode,
		IPHashSecret:      cfg.IPHashSecret,
		MaxFileSize:       cfg.MaxFileSize,
		AllowedExtensions: cfg.AllowedExtensions,
		StoragePrefix:     storagePrefix,
		SecureCookies:     cfg.SecureCookies,
		TrustedProxyHops:  cfg.TrustedProxyHops,
		AnonymousIngress:  cfg.AnonymousIngress,
		E2EIntake: httpapi.E2EConfig{
			Enabled:   cfg.E2EIntake.Enabled,
			Required:  cfg.E2EIntake.Required,
			Algorithm: cfg.E2EIntake.Algorithm,
		},
	}
}

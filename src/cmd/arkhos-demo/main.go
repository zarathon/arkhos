package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/zarathon/arkhos/internal/demoapp"
	"github.com/zarathon/arkhos/pkg/arkhos"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}))
	slog.SetDefault(logger)

	port := strings.TrimSpace(os.Getenv("DEMO_PORT"))
	if port == "" {
		port = "3000"
	}
	listenAddr := ":" + strings.TrimPrefix(port, ":")

	arkhosURL := strings.TrimSpace(os.Getenv("ARKHOS_SERVER_URL"))
	if arkhosURL == "" {
		arkhosURL = "http://127.0.0.1:8080"
	}

	adminToken := strings.TrimSpace(os.Getenv("ARKHOS_ADMIN_TOKEN"))
	if adminToken == "" {
		adminToken = "arkhos-dev-admin-token"
	}

	apiKey := strings.TrimSpace(os.Getenv("ARKHOS_API_KEY"))
	slug := strings.TrimSpace(os.Getenv("DEMO_CLIENT_SLUG"))
	if slug == "" {
		slug = "demo-local-portal"
	}
	bucket := strings.TrimSpace(os.Getenv("DEMO_BUCKET_NAME"))
	if bucket == "" {
		bucket = "arkhos-demo-local-bucket"
	}

	cfg := demoapp.Config{
		ListenAddr:       listenAddr,
		ArkhosBaseURL:    arkhosURL,
		ArkhosAdminToken: adminToken,
		ArkhosAPIKey:     apiKey,
		ClientSlug:       slug,
		ClientName:       "Arkhos Sample Document Portal",
		BucketName:       bucket,
	}

	bootCtx, bootCancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer bootCancel()

	clientID, resolvedKey, err := demoapp.BootstrapLocalClient(bootCtx, nil, cfg)
	if err != nil {
		logger.Error("failed bootstrapping demo client on Arkhos server",
			slog.String("arkhos_url", arkhosURL),
			slog.String("error", err.Error()),
		)
		os.Exit(1)
	}

	sdkClient, err := arkhos.NewClient(arkhosURL, arkhos.WithAPIKey(resolvedKey))
	if err != nil {
		logger.Error("failed creating Arkhos SDK client", slog.String("error", err.Error()))
		os.Exit(1)
	}

	app, err := demoapp.NewApp(sdkClient, arkhosURL, slug, bucket, logger)
	if err != nil {
		logger.Error("failed initializing demo web app", slog.String("error", err.Error()))
		os.Exit(1)
	}

	srv := &http.Server{
		Addr:              listenAddr,
		Handler:           app.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		logger.Info("starting arkhos-demo web application",
			slog.String("listen_addr", "http://127.0.0.1"+listenAddr),
			slog.String("arkhos_server_url", arkhosURL),
			slog.String("client_id", clientID),
			slog.String("bucket_name", bucket),
			slog.String("storage_provider", "LOCAL_DISK"),
		)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("demo web server failed", slog.String("error", err.Error()))
			os.Exit(1)
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdownCtx)
	logger.Info("arkhos-demo web application stopped")
}

package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/zarathon/arkhos/internal/api"
	"github.com/zarathon/arkhos/internal/auth"
	"github.com/zarathon/arkhos/internal/config"
	"github.com/zarathon/arkhos/internal/kms"
	"github.com/zarathon/arkhos/internal/repository"
	"github.com/zarathon/arkhos/internal/service"
	"github.com/zarathon/arkhos/internal/storage"
	"github.com/zarathon/arkhos/internal/worker"
)

func main() {
	baseLogger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}))

	cfg, err := config.Load()
	if err != nil {
		baseLogger.Error("configuration load failed", slog.String("error", err.Error()))
		os.Exit(1)
	}
	defer cfg.ZeroMasterKey()

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		Level: cfg.LogLevel,
	}))
	slog.SetDefault(logger)

	startupCtx, startupCancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer startupCancel()

	pool, err := repository.ConnectPool(startupCtx, cfg.DatabaseURL)
	if err != nil {
		logger.Error("database connection failed", slog.String("error", err.Error()))
		os.Exit(1)
	}
	defer pool.Close()

	if cfg.AutoMigrate {
		if err := repository.RunMigrations(startupCtx, pool); err != nil {
			logger.Error("database migration failed", slog.String("error", err.Error()))
			os.Exit(1)
		}
		logger.Info("database migrations applied")
	}

	internalKMS, err := kms.NewInternalMasterProvider(cfg.MasterKey)
	if err != nil {
		logger.Error("failed initializing internal KMS provider", slog.String("error", err.Error()))
		os.Exit(1)
	}
	defer internalKMS.Close()

	cachedKMS, err := kms.NewCachedProvider(internalKMS, cfg.KMSCacheTTL)
	if err != nil {
		logger.Error("failed initializing cached KMS provider", slog.String("error", err.Error()))
		os.Exit(1)
	}
	defer cachedKMS.Clear()

	storageFactory := storage.NewFactory(cfg.LocalStorageDir)

	clientRepo := repository.NewClientRepository(pool)
	apiKeyRepo := repository.NewAPIKeyRepository(pool)
	fileRepo := repository.NewFileRepository(pool)
	policyRepo := repository.NewPolicyRepository(pool)
	auditRepo := repository.NewAuditRepository(pool)

	adminAuth := auth.NewAdminAuthenticator(cfg.AdminToken)
	apiKeyAuth := auth.NewAPIKeyAuthenticator(apiKeyRepo)
	jwtAuth := auth.NewJWTAuthenticator(clientRepo)
	dualAuth := auth.NewDualAuthenticator(apiKeyAuth, jwtAuth)
	tokenSigner, err := auth.NewDownloadTokenSigner(cfg.MasterKey)
	if err != nil {
		logger.Error("failed initializing download token signer", slog.String("error", err.Error()))
		os.Exit(1)
	}
	defer tokenSigner.Close()

	adminSvc := service.NewAdminService(clientRepo, apiKeyRepo, cachedKMS, storageFactory).
		WithPolicyStore(policyRepo).
		WithAuditRecorder(auditRepo)
	presignSvc := service.NewPresignService(fileRepo, clientRepo, cachedKMS, storageFactory).
		WithPolicyStore(policyRepo).
		WithAuditRecorder(auditRepo)
	fileSvc := service.NewFileService(fileRepo, cachedKMS, storageFactory).
		WithDownloadAuth(clientRepo, tokenSigner).
		WithPresignReconciler(presignSvc).
		WithPolicyStore(policyRepo).
		WithAuditRecorder(auditRepo)

	reconciler := worker.NewReconciler(fileRepo, presignSvc, 15*time.Second, 100, logger).
		WithExpiration(fileRepo, fileSvc)
	workerCtx, workerCancel := context.WithCancel(context.Background())
	defer workerCancel()
	go reconciler.Run(workerCtx)

	adminHandler := api.NewAdminHandler(adminSvc, logger)
	fileHandler := api.NewFileHandler(fileSvc, logger, presignSvc)
	auditHandler := api.NewAuditHandler(auditRepo, logger)
	healthHandler := api.NewHealthHandler(pool, logger)

	router := api.NewRouter(
		adminAuth,
		dualAuth,
		adminHandler,
		fileHandler,
		logger,
		api.WithAuditHandler(auditHandler),
		api.WithHealthHandler(healthHandler),
	)

	srv := &http.Server{
		Addr:              cfg.ListenAddr(),
		Handler:           router,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       15 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("starting arkhos server", slog.Any("config", cfg))
		if serveErr := srv.ListenAndServe(); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- serveErr
		}
		close(errCh)
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case sig := <-sigCh:
		logger.Info("shutdown signal received", slog.String("signal", sig.String()))
	case serveErr := <-errCh:
		if serveErr != nil {
			logger.Error("http server error", slog.String("error", serveErr.Error()))
			os.Exit(1)
		}
	}

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer shutdownCancel()

	workerCancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		logger.Error("graceful shutdown failed", slog.String("error", err.Error()))
		os.Exit(1)
	}
	cachedKMS.Clear()
	internalKMS.Close()
	cfg.ZeroMasterKey()
	logger.Info("arkhos server stopped cleanly")
	os.Exit(0)
}

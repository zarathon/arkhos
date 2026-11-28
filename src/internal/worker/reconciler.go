package worker

import (
	"context"
	"log/slog"
	"time"

	"github.com/zarathon/arkhos/internal/domain"
)

const (
	defaultReconcileInterval  = 15 * time.Second
	defaultReconcileBatchSize = 100
)

// ExpiredPendingFileLister lists PENDING_UPLOAD files whose upload_expires_at has passed.
type ExpiredPendingFileLister interface {
	ListExpiredPendingUploads(ctx context.Context, now time.Time, limit int) ([]*domain.File, error)
}

// PendingFileReconciler reconciles a single PENDING_UPLOAD file against cloud object storage.
type PendingFileReconciler interface {
	ReconcilePendingFile(ctx context.Context, file *domain.File) (*domain.File, error)
}

// ExpiredSealedFileLister lists SEALED files whose expires_at has passed and which are not WORM-locked.
type ExpiredSealedFileLister interface {
	ListExpiredSealedFiles(ctx context.Context, now time.Time, limit int) ([]*domain.File, error)
}

// SealedFileExpirer removes the cloud object and zeroes cryptographic material for an expired SEALED file.
type SealedFileExpirer interface {
	ExpireSealedFile(ctx context.Context, file *domain.File) (*domain.File, error)
}

// Reconciler periodically sweeps expired PENDING_UPLOAD records and expired SEALED files.
type Reconciler struct {
	lister        ExpiredPendingFileLister
	reconciler    PendingFileReconciler
	expiredLister ExpiredSealedFileLister
	fileExpirer   SealedFileExpirer
	interval      time.Duration
	batchSize     int
	logger        *slog.Logger
	now           func() time.Time
}

// NewReconciler constructs a background Reconciler worker.
func NewReconciler(
	lister ExpiredPendingFileLister,
	reconciler PendingFileReconciler,
	interval time.Duration,
	batchSize int,
	logger *slog.Logger,
) *Reconciler {
	if interval <= 0 {
		interval = defaultReconcileInterval
	}
	if batchSize <= 0 {
		batchSize = defaultReconcileBatchSize
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &Reconciler{
		lister:     lister,
		reconciler: reconciler,
		interval:   interval,
		batchSize:  batchSize,
		logger:     logger,
		now:        time.Now,
	}
}

// WithExpiration attaches a lister and expirer for automatic expiration of SEALED files with expires_at < now.
func (r *Reconciler) WithExpiration(lister ExpiredSealedFileLister, expirer SealedFileExpirer) *Reconciler {
	r.expiredLister = lister
	r.fileExpirer = expirer
	return r
}

// SetClock overrides the wall-clock time source for testing.
func (r *Reconciler) SetClock(nowFn func() time.Time) {
	if nowFn != nil {
		r.now = nowFn
	}
}

// Run starts the periodic reconciliation loop until ctx is cancelled.
func (r *Reconciler) Run(ctx context.Context) {
	ticker := time.NewTicker(r.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if _, err := r.RunOnce(ctx); err != nil && ctx.Err() == nil {
				r.logger.WarnContext(ctx, "reconciler sweep failed", slog.String("error", err.Error()))
			}
		}
	}
}

// RunOnce executes a single reconciliation sweep of expired PENDING_UPLOAD files
// and, if configured, auto-expires SEALED files whose expires_at has passed.
func (r *Reconciler) RunOnce(ctx context.Context) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}

	now := r.now().UTC()
	processed := 0

	if r.lister != nil && r.reconciler != nil {
		pending, err := r.lister.ListExpiredPendingUploads(ctx, now, r.batchSize)
		if err != nil {
			return 0, err
		}

		for _, file := range pending {
			if err := ctx.Err(); err != nil {
				return processed, err
			}
			updated, recErr := r.reconciler.ReconcilePendingFile(ctx, file)
			if recErr != nil {
				r.logger.WarnContext(ctx, "failed reconciling pending upload",
					slog.String("file_id", file.ID.String()),
					slog.String("client_id", file.ClientID.String()),
					slog.String("error", recErr.Error()),
				)
				continue
			}
			processed++
			if updated != nil {
				r.logger.InfoContext(ctx, "reconciled pending upload",
					slog.String("file_id", updated.ID.String()),
					slog.String("client_id", updated.ClientID.String()),
					slog.String("new_status", string(updated.Status)),
				)
			}
		}
	}

	if r.expiredLister != nil && r.fileExpirer != nil {
		expiredFiles, err := r.expiredLister.ListExpiredSealedFiles(ctx, now, r.batchSize)
		if err != nil {
			return processed, err
		}

		for _, file := range expiredFiles {
			if err := ctx.Err(); err != nil {
				return processed, err
			}
			updated, expErr := r.fileExpirer.ExpireSealedFile(ctx, file)
			if expErr != nil {
				r.logger.WarnContext(ctx, "failed auto-expiring sealed file",
					slog.String("file_id", file.ID.String()),
					slog.String("client_id", file.ClientID.String()),
					slog.String("error", expErr.Error()),
				)
				continue
			}
			processed++
			if updated != nil {
				r.logger.InfoContext(ctx, "auto-expired sealed file",
					slog.String("file_id", updated.ID.String()),
					slog.String("client_id", updated.ClientID.String()),
					slog.String("new_status", string(updated.Status)),
				)
			}
		}
	}

	return processed, nil
}

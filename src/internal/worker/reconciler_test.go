package worker_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/zarathon/arkhos/internal/domain"
	"github.com/zarathon/arkhos/internal/worker"
)

type fakePendingStore struct {
	mu      sync.Mutex
	files   []*domain.File
	failID  uuid.UUID
	results map[uuid.UUID]domain.FileStatus
}

func (f *fakePendingStore) ListExpiredPendingUploads(_ context.Context, now time.Time, limit int) ([]*domain.File, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []*domain.File
	for _, file := range f.files {
		if file.Status == domain.FileStatusPendingUpload && file.UploadExpiresAt != nil && file.UploadExpiresAt.Before(now) {
			cp := *file
			out = append(out, &cp)
			if len(out) >= limit {
				break
			}
		}
	}
	return out, nil
}

func (f *fakePendingStore) ReconcilePendingFile(_ context.Context, file *domain.File) (*domain.File, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if file.ID == f.failID {
		return nil, errors.New("transient cloud timeout")
	}
	targetStatus, ok := f.results[file.ID]
	if !ok {
		targetStatus = domain.FileStatusExpired
	}
	for _, stored := range f.files {
		if stored.ID == file.ID {
			stored.Status = targetStatus
		}
	}
	cp := *file
	cp.Status = targetStatus
	return &cp, nil
}

func TestReconcilerRunOnceAndRunLoop(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	now := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	past := now.Add(-5 * time.Minute)
	future := now.Add(5 * time.Minute)

	idSeal := uuid.New()
	idExpire := uuid.New()
	idFail := uuid.New()
	idNotExpired := uuid.New()

	store := &fakePendingStore{
		files: []*domain.File{
			{ID: idSeal, ClientID: uuid.New(), Status: domain.FileStatusPendingUpload, UploadExpiresAt: &past},
			{ID: idExpire, ClientID: uuid.New(), Status: domain.FileStatusPendingUpload, UploadExpiresAt: &past},
			{ID: idFail, ClientID: uuid.New(), Status: domain.FileStatusPendingUpload, UploadExpiresAt: &past},
			{ID: idNotExpired, ClientID: uuid.New(), Status: domain.FileStatusPendingUpload, UploadExpiresAt: &future},
		},
		failID: idFail,
		results: map[uuid.UUID]domain.FileStatus{
			idSeal:   domain.FileStatusSealed,
			idExpire: domain.FileStatusExpired,
		},
	}

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	rec := worker.NewReconciler(store, store, 10*time.Millisecond, 10, logger)
	rec.SetClock(func() time.Time { return now })

	processed, err := rec.RunOnce(ctx)
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if processed != 2 {
		t.Fatalf("processed = %d, want 2 (idSeal and idExpire)", processed)
	}

	store.mu.Lock()
	if store.files[0].Status != domain.FileStatusSealed {
		t.Fatalf("idSeal status = %s, want SEALED", store.files[0].Status)
	}
	if store.files[1].Status != domain.FileStatusExpired {
		t.Fatalf("idExpire status = %s, want EXPIRED", store.files[1].Status)
	}
	if store.files[3].Status != domain.FileStatusPendingUpload {
		t.Fatalf("idNotExpired status = %s, want PENDING_UPLOAD", store.files[3].Status)
	}
	// Clear failID so the ticker loop can reconcile the remaining item
	store.failID = uuid.Nil
	store.mu.Unlock()

	runCtx, cancel := context.WithTimeout(ctx, 35*time.Millisecond)
	defer cancel()
	rec.Run(runCtx)

	store.mu.Lock()
	defer store.mu.Unlock()
	if store.files[2].Status != domain.FileStatusExpired {
		t.Fatalf("idFail status after ticker Run = %s, want EXPIRED", store.files[2].Status)
	}
}

type fakeExpiredSealedStore struct {
	mu      sync.Mutex
	files   []*domain.File
	expired map[uuid.UUID]bool
}

func (f *fakeExpiredSealedStore) ListExpiredSealedFiles(_ context.Context, now time.Time, limit int) ([]*domain.File, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []*domain.File
	for _, file := range f.files {
		if file.Status == domain.FileStatusSealed &&
			file.ExpiresAt != nil && file.ExpiresAt.Before(now) &&
			(file.RetainUntil == nil || !file.RetainUntil.After(now)) {
			cp := *file
			out = append(out, &cp)
			if len(out) >= limit {
				break
			}
		}
	}
	return out, nil
}

func (f *fakeExpiredSealedStore) ExpireSealedFile(_ context.Context, file *domain.File) (*domain.File, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, stored := range f.files {
		if stored.ID == file.ID {
			stored.Status = domain.FileStatusExpired
			stored.EncryptedDEK = nil
			stored.NoncePrefix = nil
			f.expired[file.ID] = true
		}
	}
	cp := *file
	cp.Status = domain.FileStatusExpired
	return &cp, nil
}

func TestReconcilerAutoExpiresSealedFilesRespectingWORM(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	past := now.Add(-10 * time.Minute)
	future := now.Add(24 * time.Hour)

	idExpirable := uuid.New()
	idWORMLocked := uuid.New()
	idStillValid := uuid.New()

	expStore := &fakeExpiredSealedStore{
		files: []*domain.File{
			{ID: idExpirable, ClientID: uuid.New(), Status: domain.FileStatusSealed, ExpiresAt: &past},
			{ID: idWORMLocked, ClientID: uuid.New(), Status: domain.FileStatusSealed, ExpiresAt: &past, RetainUntil: &future},
			{ID: idStillValid, ClientID: uuid.New(), Status: domain.FileStatusSealed, ExpiresAt: &future},
		},
		expired: make(map[uuid.UUID]bool),
	}

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	rec := worker.NewReconciler(nil, nil, 10*time.Millisecond, 10, logger).
		WithExpiration(expStore, expStore)
	rec.SetClock(func() time.Time { return now })

	processed, err := rec.RunOnce(context.Background())
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if processed != 1 {
		t.Fatalf("processed = %d, want 1", processed)
	}
	if !expStore.expired[idExpirable] {
		t.Fatalf("expected idExpirable to be expired")
	}
	if expStore.expired[idWORMLocked] || expStore.files[1].Status != domain.FileStatusSealed {
		t.Fatalf("WORM-locked file must not be expired")
	}
	if expStore.expired[idStillValid] || expStore.files[2].Status != domain.FileStatusSealed {
		t.Fatalf("non-expired file must remain SEALED")
	}
}

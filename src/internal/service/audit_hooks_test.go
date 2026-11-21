package service_test

import (
	"context"
	"sync"
	"testing"

	"github.com/google/uuid"

	"github.com/zarathon/arkhos/internal/domain"
	"github.com/zarathon/arkhos/internal/service"
)

type spyAuditRecorder struct {
	mu      sync.Mutex
	entries []*domain.AuditLog
}

func (s *spyAuditRecorder) Append(_ context.Context, entry *domain.AuditLog) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := *entry
	s.entries = append(s.entries, &cp)
	return nil
}

func TestRecordAuditEventPropagatesIPAndHandlesNilRecorder(t *testing.T) {
	t.Parallel()

	clientID := uuid.New()
	resID := uuid.New()
	ctx := service.WithClientIP(context.Background(), "192.0.2.55")

	// Nil recorder must be a safe no-op.
	service.RecordAuditEvent(ctx, nil, clientID.String(), &clientID, "admin", domain.AuditActionClientCreated, &resID, nil)

	rec := &spyAuditRecorder{}
	service.RecordAuditEvent(ctx, rec, clientID.String(), &clientID, "admin", domain.AuditActionFileConfirmed, &resID, map[string]any{"version": 2})

	if len(rec.entries) != 1 {
		t.Fatalf("expected 1 recorded audit event, got %d", len(rec.entries))
	}
	e := rec.entries[0]
	if e.ChainKey != clientID.String() || e.Action != domain.AuditActionFileConfirmed || e.IPAddress != "192.0.2.55" {
		t.Fatalf("unexpected audit entry: %+v", e)
	}
	if e.ResourceID == nil || *e.ResourceID != resID {
		t.Fatalf("unexpected ResourceID: %v", e.ResourceID)
	}
}

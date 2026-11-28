package service

import (
	"context"
	"log/slog"
	"strings"

	"github.com/google/uuid"

	"github.com/zarathon/arkhos/internal/domain"
)

// AuditRecorder appends immutable hash-chained audit events.
type AuditRecorder interface {
	Append(ctx context.Context, entry *domain.AuditLog) error
}

// AuditStore combines append, listing, and chain verification operations for audit logs.
type AuditStore interface {
	AuditRecorder
	ListByChain(ctx context.Context, chainKey string, limit int) ([]*domain.AuditLog, error)
	VerifyChain(ctx context.Context, chainKey string) (domain.AuditVerifyResult, error)
}

type auditContextKey int

const clientIPContextKey auditContextKey = iota

// WithClientIP attaches the caller IP address to ctx for audit trail recording.
func WithClientIP(ctx context.Context, ip string) context.Context {
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return ctx
	}
	return context.WithValue(ctx, clientIPContextKey, ip)
}

// ClientIPFromContext returns the caller IP address attached to ctx, if present.
func ClientIPFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	ip, _ := ctx.Value(clientIPContextKey).(string)
	return ip
}

// RecordAuditEvent appends an audit entry when recorder is non-nil.
// Failures are logged with structured context so primary operations and domain errors are not masked.
func RecordAuditEvent(
	ctx context.Context,
	recorder AuditRecorder,
	chainKey string,
	clientID *uuid.UUID,
	actor string,
	action string,
	resourceID *uuid.UUID,
	payload map[string]any,
) {
	if recorder == nil {
		return
	}
	if payload == nil {
		payload = map[string]any{}
	}
	entry := &domain.AuditLog{
		ChainKey:   chainKey,
		ClientID:   clientID,
		Actor:      actor,
		Action:     action,
		ResourceID: resourceID,
		Payload:    payload,
		IPAddress:  ClientIPFromContext(ctx),
	}
	if err := recorder.Append(ctx, entry); err != nil {
		slog.Default().WarnContext(ctx, "failed to record audit event",
			slog.String("chain_key", chainKey),
			slog.String("action", action),
			slog.String("actor", actor),
			slog.String("error", err.Error()),
		)
	}
}

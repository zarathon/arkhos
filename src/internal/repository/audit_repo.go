package repository

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/zarathon/arkhos/internal/domain"
)

const (
	defaultAuditListLimit = 100
	maxAuditListLimit     = 1000
)

type auditRows interface {
	Close()
	Err() error
	Next() bool
	Scan(dest ...any) error
}

type auditDB interface {
	Begin(ctx context.Context) (auditTx, error)
	Query(ctx context.Context, sql string, args ...any) (auditRows, error)
}

type auditTx interface {
	Exec(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Commit(ctx context.Context) error
	Rollback(ctx context.Context) error
}

type pgxAuditDB struct {
	pool *pgxpool.Pool
}

func (p pgxAuditDB) Begin(ctx context.Context) (auditTx, error) {
	return p.pool.Begin(ctx)
}

func (p pgxAuditDB) Query(ctx context.Context, sql string, args ...any) (auditRows, error) {
	return p.pool.Query(ctx, sql, args...)
}

// AuditRepository manages partitioned, hash-chained audit logs in PostgreSQL.
type AuditRepository struct {
	db  auditDB
	now func() time.Time
}

// NewAuditRepository constructs an AuditRepository backed by pool.
func NewAuditRepository(pool *pgxpool.Pool) *AuditRepository {
	if pool == nil {
		return &AuditRepository{now: time.Now}
	}
	return &AuditRepository{
		db:  pgxAuditDB{pool: pool},
		now: time.Now,
	}
}

func newAuditRepositoryWithDB(db auditDB) *AuditRepository {
	return &AuditRepository{
		db:  db,
		now: time.Now,
	}
}

// Append atomically acquires an advisory transaction lock on entry.ChainKey, links to the latest
// (seq_num, entry_hash) in that chain, computes the deterministic entry_hash, and persists the entry.
func (r *AuditRepository) Append(ctx context.Context, entry *domain.AuditLog) error {
	if r == nil || r.db == nil {
		return fmt.Errorf("repository: audit repository database is not configured: %w", domain.ErrInvalidInput)
	}
	if entry == nil {
		return fmt.Errorf("repository: audit entry is required: %w", domain.ErrInvalidInput)
	}
	chainKey := strings.TrimSpace(entry.ChainKey)
	if chainKey == "" || len(chainKey) > 64 {
		return fmt.Errorf("repository: audit chain_key is required and must be <= 64 chars: %w", domain.ErrInvalidInput)
	}
	actor := strings.TrimSpace(entry.Actor)
	if actor == "" {
		return fmt.Errorf("repository: audit actor is required: %w", domain.ErrInvalidInput)
	}
	action := strings.TrimSpace(entry.Action)
	if action == "" {
		return fmt.Errorf("repository: audit action is required: %w", domain.ErrInvalidInput)
	}

	if entry.ID == uuid.Nil {
		id, err := uuid.NewV7()
		if err != nil {
			return fmt.Errorf("repository: generate audit log UUIDv7: %w", err)
		}
		entry.ID = id
	}
	entry.ChainKey = chainKey
	entry.Actor = actor
	entry.Action = action
	if entry.Payload == nil {
		entry.Payload = map[string]any{}
	}
	if entry.CreatedAt.IsZero() {
		entry.CreatedAt = r.now()
	}
	entry.CreatedAt = entry.CreatedAt.UTC().Truncate(time.Microsecond)

	payloadJSON, err := domain.CanonicalJSON(entry.Payload)
	if err != nil {
		return fmt.Errorf("repository: serialize audit payload: %w", err)
	}

	var ipPtr *string
	if ip := strings.TrimSpace(entry.IPAddress); ip != "" {
		if len(ip) > 64 {
			ip = ip[:64]
		}
		ipPtr = &ip
		entry.IPAddress = ip
	}

	tx, err := r.db.Begin(ctx)
	if err != nil {
		return fmt.Errorf("repository: begin audit transaction: %w", err)
	}
	defer func() {
		_ = tx.Rollback(ctx)
	}()

	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, chainKey); err != nil {
		return fmt.Errorf("repository: acquire audit chain lock: %w", err)
	}

	var (
		lastSeq  int64
		prevHash = domain.GenesisPrevHash
	)
	const latestQuery = `
SELECT seq_num, entry_hash
FROM audit_logs
WHERE chain_key = $1
ORDER BY seq_num DESC
LIMIT 1`
	if err := tx.QueryRow(ctx, latestQuery, chainKey).Scan(&lastSeq, &prevHash); err != nil {
		if !errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("repository: query latest audit entry: %w", err)
		}
		lastSeq = 0
		prevHash = domain.GenesisPrevHash
	} else {
		prevHash = strings.TrimSpace(prevHash)
	}

	entry.SeqNum = lastSeq + 1
	entry.PrevHash = prevHash

	entryHash, err := domain.ComputeAuditEntryHash(
		entry.PrevHash,
		entry.ChainKey,
		entry.SeqNum,
		entry.CreatedAt,
		entry.Actor,
		entry.Action,
		entry.ResourceID,
		entry.Payload,
	)
	if err != nil {
		return fmt.Errorf("repository: compute audit entry hash: %w", err)
	}
	entry.EntryHash = entryHash

	const insertQuery = `
INSERT INTO audit_logs (
    id, chain_key, client_id, seq_num, actor, action,
    resource_id, payload, ip_address, prev_hash, entry_hash, created_at
) VALUES (
    $1, $2, $3, $4, $5, $6,
    $7, $8::jsonb, $9, $10, $11, $12
)`
	if _, err := tx.Exec(
		ctx,
		insertQuery,
		entry.ID,
		entry.ChainKey,
		entry.ClientID,
		entry.SeqNum,
		entry.Actor,
		entry.Action,
		entry.ResourceID,
		payloadJSON,
		ipPtr,
		entry.PrevHash,
		entry.EntryHash,
		entry.CreatedAt,
	); err != nil {
		return fmt.Errorf("repository: insert audit log: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("repository: commit audit log: %w", err)
	}
	return nil
}

// ListByChain returns up to limit latest audit entries for chainKey ordered by seq_num DESC.
func (r *AuditRepository) ListByChain(ctx context.Context, chainKey string, limit int) ([]*domain.AuditLog, error) {
	if r == nil || r.db == nil {
		return nil, fmt.Errorf("repository: audit repository database is not configured: %w", domain.ErrInvalidInput)
	}
	chainKey = strings.TrimSpace(chainKey)
	if chainKey == "" {
		return nil, fmt.Errorf("repository: chain_key is required: %w", domain.ErrInvalidInput)
	}
	if limit <= 0 {
		limit = defaultAuditListLimit
	}
	if limit > maxAuditListLimit {
		limit = maxAuditListLimit
	}

	const query = `
SELECT
    id, chain_key, client_id, seq_num, actor, action,
    resource_id, payload, ip_address, prev_hash, entry_hash, created_at
FROM audit_logs
WHERE chain_key = $1
ORDER BY seq_num DESC
LIMIT $2`

	rows, err := r.db.Query(ctx, query, chainKey, limit)
	if err != nil {
		return nil, fmt.Errorf("repository: list audit logs: %w", err)
	}
	defer rows.Close()

	entries := make([]*domain.AuditLog, 0)
	for rows.Next() {
		entry, scanErr := scanAuditLog(rows)
		if scanErr != nil {
			return nil, fmt.Errorf("repository: scan audit log: %w", scanErr)
		}
		entries = append(entries, entry)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("repository: iterate audit logs: %w", err)
	}
	return entries, nil
}

// VerifyChain fetches all audit entries for chainKey ordered by seq_num ASC and verifies
// the cryptographic hash chain from seq_num = 1 through the tail.
func (r *AuditRepository) VerifyChain(ctx context.Context, chainKey string) (domain.AuditVerifyResult, error) {
	if r == nil || r.db == nil {
		return domain.AuditVerifyResult{}, fmt.Errorf("repository: audit repository database is not configured: %w", domain.ErrInvalidInput)
	}
	chainKey = strings.TrimSpace(chainKey)
	if chainKey == "" {
		return domain.AuditVerifyResult{}, fmt.Errorf("repository: chain_key is required: %w", domain.ErrInvalidInput)
	}

	const query = `
SELECT
    id, chain_key, client_id, seq_num, actor, action,
    resource_id, payload, ip_address, prev_hash, entry_hash, created_at
FROM audit_logs
WHERE chain_key = $1
ORDER BY seq_num ASC`

	rows, err := r.db.Query(ctx, query, chainKey)
	if err != nil {
		return domain.AuditVerifyResult{}, fmt.Errorf("repository: fetch audit chain for verify: %w", err)
	}
	defer rows.Close()

	entries := make([]*domain.AuditLog, 0)
	for rows.Next() {
		entry, scanErr := scanAuditLog(rows)
		if scanErr != nil {
			return domain.AuditVerifyResult{}, fmt.Errorf("repository: scan audit log for verify: %w", scanErr)
		}
		entries = append(entries, entry)
	}
	if err := rows.Err(); err != nil {
		return domain.AuditVerifyResult{}, fmt.Errorf("repository: iterate audit chain for verify: %w", err)
	}

	return domain.VerifyAuditChain(chainKey, entries), nil
}

func scanAuditLog(row pgx.Row) (*domain.AuditLog, error) {
	var (
		e           domain.AuditLog
		payloadJSON []byte
		ipPtr       *string
	)
	if err := row.Scan(
		&e.ID,
		&e.ChainKey,
		&e.ClientID,
		&e.SeqNum,
		&e.Actor,
		&e.Action,
		&e.ResourceID,
		&payloadJSON,
		&ipPtr,
		&e.PrevHash,
		&e.EntryHash,
		&e.CreatedAt,
	); err != nil {
		return nil, err
	}

	e.PrevHash = strings.TrimSpace(e.PrevHash)
	e.EntryHash = strings.TrimSpace(e.EntryHash)
	e.CreatedAt = e.CreatedAt.UTC().Truncate(time.Microsecond)
	if ipPtr != nil {
		e.IPAddress = *ipPtr
	}
	e.Payload = map[string]any{}
	if len(payloadJSON) > 0 {
		if err := json.Unmarshal(payloadJSON, &e.Payload); err != nil {
			return nil, fmt.Errorf("unmarshal audit payload: %w", err)
		}
	}
	return &e, nil
}

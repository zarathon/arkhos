package repository

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/zarathon/arkhos/internal/domain"
)

// fakeAuditDB simulates PostgreSQL transactional advisory locks and audit_logs storage for unit testing.
type fakeAuditDB struct {
	mu         sync.Mutex
	chainLocks map[string]*sync.Mutex
	lockCalls  []string
	rows       []*fakeAuditRow
}

type fakeAuditRow struct {
	id         uuid.UUID
	chainKey   string
	clientID   *uuid.UUID
	seqNum     int64
	actor      string
	action     string
	resourceID *uuid.UUID
	payload    []byte
	ipAddress  *string
	prevHash   string
	entryHash  string
	createdAt  time.Time
}

func newFakeAuditDB() *fakeAuditDB {
	return &fakeAuditDB{
		chainLocks: make(map[string]*sync.Mutex),
	}
}

func (f *fakeAuditDB) lockForChain(chainKey string) *sync.Mutex {
	f.mu.Lock()
	defer f.mu.Unlock()
	m, ok := f.chainLocks[chainKey]
	if !ok {
		m = &sync.Mutex{}
		f.chainLocks[chainKey] = m
	}
	return m
}

func (f *fakeAuditDB) Begin(_ context.Context) (auditTx, error) {
	return &fakeAuditTx{db: f}, nil
}

func (f *fakeAuditDB) Query(_ context.Context, sql string, args ...any) (auditRows, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	chainKey, _ := args[0].(string)
	filtered := make([]*fakeAuditRow, 0)
	for _, r := range f.rows {
		if r.chainKey == chainKey {
			cp := *r
			cp.payload = append([]byte(nil), r.payload...)
			filtered = append(filtered, &cp)
		}
	}

	if strings.Contains(sql, "ORDER BY seq_num DESC") {
		sort.Slice(filtered, func(i, j int) bool { return filtered[i].seqNum > filtered[j].seqNum })
		if len(args) > 1 {
			if limit, ok := args[1].(int); ok && limit < len(filtered) {
				filtered = filtered[:limit]
			}
		}
	} else {
		sort.Slice(filtered, func(i, j int) bool { return filtered[i].seqNum < filtered[j].seqNum })
	}

	return &fakeAuditRows{rows: filtered, idx: -1}, nil
}

type fakeAuditTx struct {
	db       *fakeAuditDB
	locked   *sync.Mutex
	pending  []*fakeAuditRow
	finished bool
}

func (t *fakeAuditTx) Exec(_ context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	if strings.Contains(sql, "pg_advisory_xact_lock") {
		chainKey := args[0].(string)
		m := t.db.lockForChain(chainKey)
		m.Lock()
		t.locked = m
		t.db.mu.Lock()
		t.db.lockCalls = append(t.db.lockCalls, chainKey)
		t.db.mu.Unlock()
		return pgconn.NewCommandTag("SELECT 1"), nil
	}

	if strings.Contains(sql, "INSERT INTO audit_logs") {
		row := &fakeAuditRow{
			id:         args[0].(uuid.UUID),
			chainKey:   args[1].(string),
			clientID:   args[2].(*uuid.UUID),
			seqNum:     args[3].(int64),
			actor:      args[4].(string),
			action:     args[5].(string),
			resourceID: args[6].(*uuid.UUID),
			payload:    []byte(args[7].(string)),
			ipAddress:  args[8].(*string),
			prevHash:   args[9].(string),
			entryHash:  args[10].(string),
			createdAt:  args[11].(time.Time),
		}
		t.pending = append(t.pending, row)
		return pgconn.NewCommandTag("INSERT 0 1"), nil
	}
	return pgconn.CommandTag{}, fmt.Errorf("unexpected SQL in fakeAuditTx.Exec: %s", sql)
}

func (t *fakeAuditTx) QueryRow(_ context.Context, _ string, args ...any) pgx.Row {
	chainKey := args[0].(string)
	t.db.mu.Lock()
	defer t.db.mu.Unlock()

	var latest *fakeAuditRow
	for _, r := range t.db.rows {
		if r.chainKey == chainKey && (latest == nil || r.seqNum > latest.seqNum) {
			latest = r
		}
	}
	if latest == nil {
		return fakeLatestRow{err: pgx.ErrNoRows}
	}
	return fakeLatestRow{seqNum: latest.seqNum, entryHash: latest.entryHash}
}

func (t *fakeAuditTx) Commit(_ context.Context) error {
	if t.finished {
		return nil
	}
	t.finished = true
	t.db.mu.Lock()
	for _, p := range t.pending {
		for _, existing := range t.db.rows {
			if existing.chainKey == p.chainKey && existing.seqNum == p.seqNum {
				t.db.mu.Unlock()
				if t.locked != nil {
					t.locked.Unlock()
				}
				return errors.New("unique violation on (chain_key, seq_num)")
			}
		}
		t.db.rows = append(t.db.rows, p)
	}
	t.db.mu.Unlock()
	if t.locked != nil {
		t.locked.Unlock()
	}
	return nil
}

func (t *fakeAuditTx) Rollback(_ context.Context) error {
	if t.finished {
		return nil
	}
	t.finished = true
	if t.locked != nil {
		t.locked.Unlock()
	}
	return nil
}

type fakeLatestRow struct {
	seqNum    int64
	entryHash string
	err       error
}

func (r fakeLatestRow) Scan(dest ...any) error {
	if r.err != nil {
		return r.err
	}
	*(dest[0].(*int64)) = r.seqNum
	*(dest[1].(*string)) = r.entryHash
	return nil
}

type fakeAuditRows struct {
	rows []*fakeAuditRow
	idx  int
}

func (r *fakeAuditRows) Close()     {}
func (r *fakeAuditRows) Err() error { return nil }
func (r *fakeAuditRows) Next() bool {
	r.idx++
	return r.idx < len(r.rows)
}
func (r *fakeAuditRows) Scan(dest ...any) error {
	cur := r.rows[r.idx]
	*(dest[0].(*uuid.UUID)) = cur.id
	*(dest[1].(*string)) = cur.chainKey
	*(dest[2].(**uuid.UUID)) = cur.clientID
	*(dest[3].(*int64)) = cur.seqNum
	*(dest[4].(*string)) = cur.actor
	*(dest[5].(*string)) = cur.action
	*(dest[6].(**uuid.UUID)) = cur.resourceID
	*(dest[7].(*[]byte)) = cur.payload
	*(dest[8].(**string)) = cur.ipAddress
	*(dest[9].(*string)) = cur.prevHash
	*(dest[10].(*string)) = cur.entryHash
	*(dest[11].(*time.Time)) = cur.createdAt
	return nil
}

func TestAuditRepositoryAppendListVerifyAndTamperDetection(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	db := newFakeAuditDB()
	repo := newAuditRepositoryWithDB(db)

	clientID := uuid.New()
	chainKey := clientID.String()

	for i := 0; i < 5; i++ {
		resID := uuid.New()
		entry := &domain.AuditLog{
			ChainKey:   chainKey,
			ClientID:   &clientID,
			Actor:      "apikey:test",
			Action:     domain.AuditActionFileUploaded,
			ResourceID: &resID,
			Payload: map[string]any{
				"logical_path": fmt.Sprintf("docs/file-%d.pdf", i),
				"version":      i + 1,
			},
			IPAddress: "10.0.0.5",
		}
		if err := repo.Append(ctx, entry); err != nil {
			t.Fatalf("Append(%d) failed: %v", i, err)
		}
		if entry.SeqNum != int64(i+1) {
			t.Fatalf("entry[%d].SeqNum = %d, want %d", i, entry.SeqNum, i+1)
		}
		if i == 0 && entry.PrevHash != domain.GenesisPrevHash {
			t.Fatalf("first entry prev_hash = %q, want genesis", entry.PrevHash)
		}
	}

	if len(db.lockCalls) != 5 {
		t.Fatalf("expected 5 advisory lock acquisitions, got %d", len(db.lockCalls))
	}

	listed, err := repo.ListByChain(ctx, chainKey, 3)
	if err != nil {
		t.Fatalf("ListByChain failed: %v", err)
	}
	if len(listed) != 3 {
		t.Fatalf("ListByChain returned %d rows, want 3", len(listed))
	}
	if listed[0].SeqNum != 5 || listed[2].SeqNum != 3 {
		t.Fatalf("ListByChain ordering unexpected: seqs = [%d, %d, %d]", listed[0].SeqNum, listed[1].SeqNum, listed[2].SeqNum)
	}

	verifyOK, err := repo.VerifyChain(ctx, chainKey)
	if err != nil {
		t.Fatalf("VerifyChain failed: %v", err)
	}
	if !verifyOK.IntegrityValid || verifyOK.TotalEntries != 5 {
		t.Fatalf("VerifyChain unexpected result: %+v", verifyOK)
	}

	// Simulate direct database payload tampering on seq_num = 3.
	db.mu.Lock()
	for _, row := range db.rows {
		if row.chainKey == chainKey && row.seqNum == 3 {
			tampered, _ := json.Marshal(map[string]any{"logical_path": "docs/tampered.pdf", "version": 3})
			row.payload = tampered
		}
	}
	db.mu.Unlock()

	verifyTampered, err := repo.VerifyChain(ctx, chainKey)
	if err != nil {
		t.Fatalf("VerifyChain after tamper failed: %v", err)
	}
	if verifyTampered.IntegrityValid {
		t.Fatalf("expected VerifyChain to detect tampered payload")
	}
	if verifyTampered.BrokenAtSeqNum == nil || *verifyTampered.BrokenAtSeqNum != 3 {
		t.Fatalf("BrokenAtSeqNum = %v, want 3", verifyTampered.BrokenAtSeqNum)
	}
}

func TestAuditRepositoryConcurrentAppendsAcrossChains(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	db := newFakeAuditDB()
	repo := newAuditRepositoryWithDB(db)

	clientA := uuid.New()
	clientB := uuid.New()
	chains := []struct {
		key      string
		clientID *uuid.UUID
	}{
		{key: domain.SystemChainKey, clientID: nil},
		{key: clientA.String(), clientID: &clientA},
		{key: clientB.String(), clientID: &clientB},
	}

	const perChain = 20
	var wg sync.WaitGroup
	errCh := make(chan error, len(chains)*perChain)

	for _, ch := range chains {
		for i := 0; i < perChain; i++ {
			wg.Add(1)
			go func(chainKey string, cID *uuid.UUID, idx int) {
				defer wg.Done()
				err := repo.Append(ctx, &domain.AuditLog{
					ChainKey: chainKey,
					ClientID: cID,
					Actor:    "worker:test",
					Action:   domain.AuditActionFileUploaded,
					Payload:  map[string]any{"idx": idx},
				})
				if err != nil {
					errCh <- err
				}
			}(ch.key, ch.clientID, i)
		}
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent Append failed: %v", err)
	}

	for _, ch := range chains {
		res, err := repo.VerifyChain(ctx, ch.key)
		if err != nil {
			t.Fatalf("VerifyChain(%s) error: %v", ch.key, err)
		}
		if !res.IntegrityValid || res.TotalEntries != perChain {
			t.Fatalf("VerifyChain(%s) = %+v, want valid with %d entries", ch.key, res, perChain)
		}
	}
}

func TestAuditRepositoryPostgresIntegration(t *testing.T) {
	dbURL := strings.TrimSpace(os.Getenv("ARKHOS_TEST_DATABASE_URL"))
	if dbURL == "" {
		t.Skip("ARKHOS_TEST_DATABASE_URL not set; skipping live PostgreSQL audit integration test")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	pool, err := ConnectPool(ctx, dbURL)
	if err != nil {
		t.Fatalf("ConnectPool: %v", err)
	}
	defer pool.Close()

	if err := RunMigrations(ctx, pool); err != nil {
		t.Fatalf("RunMigrations: %v", err)
	}

	repo := NewAuditRepository(pool)
	chainKey := "test-chain-" + uuid.NewString()[:8]
	defer func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM audit_logs WHERE chain_key = $1`, chainKey)
	}()

	const workers = 10
	var wg sync.WaitGroup
	errCh := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			if err := repo.Append(ctx, &domain.AuditLog{
				ChainKey: chainKey,
				Actor:    "integration-test",
				Action:   domain.AuditActionFileUploaded,
				Payload:  map[string]any{"idx": idx},
			}); err != nil {
				errCh <- err
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("postgres concurrent Append: %v", err)
	}

	res, err := repo.VerifyChain(ctx, chainKey)
	if err != nil {
		t.Fatalf("postgres VerifyChain: %v", err)
	}
	if !res.IntegrityValid || res.TotalEntries != workers {
		t.Fatalf("postgres VerifyChain = %+v, want valid with %d entries", res, workers)
	}

	// Tamper row 4 in PostgreSQL directly and prove detection.
	if _, err := pool.Exec(ctx, `UPDATE audit_logs SET payload = '{"tampered":true}'::jsonb WHERE chain_key = $1 AND seq_num = 4`, chainKey); err != nil {
		t.Fatalf("tamper row 4: %v", err)
	}
	tampered, err := repo.VerifyChain(ctx, chainKey)
	if err != nil {
		t.Fatalf("postgres VerifyChain after tamper: %v", err)
	}
	if tampered.IntegrityValid || tampered.BrokenAtSeqNum == nil || *tampered.BrokenAtSeqNum != 4 {
		t.Fatalf("expected BrokenAtSeqNum=4, got %+v", tampered)
	}
}

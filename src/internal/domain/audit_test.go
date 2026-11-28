package domain_test

import (
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/zarathon/arkhos/internal/domain"
)

func TestCanonicalJSONDeterminism(t *testing.T) {
	t.Parallel()

	p1 := map[string]any{
		"z":      "last",
		"a":      1,
		"nested": map[string]any{"b": true, "a": "first"},
	}
	p2 := map[string]any{
		"nested": map[string]any{"a": "first", "b": true},
		"a":      1,
		"z":      "last",
	}

	c1, err := domain.CanonicalJSON(p1)
	if err != nil {
		t.Fatalf("CanonicalJSON(p1) error: %v", err)
	}
	c2, err := domain.CanonicalJSON(p2)
	if err != nil {
		t.Fatalf("CanonicalJSON(p2) error: %v", err)
	}
	if c1 != c2 {
		t.Fatalf("CanonicalJSON mismatch:\n got: %s\nwant: %s", c1, c2)
	}

	empty, err := domain.CanonicalJSON(nil)
	if err != nil {
		t.Fatalf("CanonicalJSON(nil) error: %v", err)
	}
	if empty != "{}" {
		t.Fatalf("CanonicalJSON(nil) = %q, want {}", empty)
	}
}

func TestComputeAuditEntryHashDeterminismAndMicrosecondNormalization(t *testing.T) {
	t.Parallel()

	resID := uuid.MustParse("01900000-0000-7000-8000-000000000001")
	tsWithNanos := time.Date(2026, 11, 21, 12, 30, 45, 123456789, time.FixedZone("BRT", -3*3600))
	tsTruncatedUTC := tsWithNanos.UTC().Truncate(time.Microsecond)

	payload := map[string]any{
		"logical_path": "financeiro/2026/nf-123.pdf",
		"version":      1,
	}

	h1, err := domain.ComputeAuditEntryHash(
		domain.GenesisPrevHash,
		domain.SystemChainKey,
		1,
		tsWithNanos,
		"admin",
		domain.AuditActionClientCreated,
		&resID,
		payload,
	)
	if err != nil {
		t.Fatalf("ComputeAuditEntryHash(h1) error: %v", err)
	}
	if len(h1) != 64 {
		t.Fatalf("expected 64-char hex hash, got len=%d (%q)", len(h1), h1)
	}

	h2, err := domain.ComputeAuditEntryHash(
		domain.GenesisPrevHash,
		domain.SystemChainKey,
		1,
		tsTruncatedUTC,
		"admin",
		domain.AuditActionClientCreated,
		&resID,
		payload,
	)
	if err != nil {
		t.Fatalf("ComputeAuditEntryHash(h2) error: %v", err)
	}
	if h1 != h2 {
		t.Fatalf("hash must normalize timezone and truncate to microsecond precision:\n h1=%s\n h2=%s", h1, h2)
	}

	// Nil resourceID produces a different hash than non-nil resourceID.
	hNilRes, err := domain.ComputeAuditEntryHash(
		domain.GenesisPrevHash,
		domain.SystemChainKey,
		1,
		tsTruncatedUTC,
		"admin",
		domain.AuditActionClientCreated,
		nil,
		payload,
	)
	if err != nil {
		t.Fatalf("ComputeAuditEntryHash(nil resource) error: %v", err)
	}
	if hNilRes == h1 {
		t.Fatalf("expected different hash when resourceID is nil")
	}
}

func makeValidAuditChain(t *testing.T, chainKey string, clientID *uuid.UUID, count int) []*domain.AuditLog {
	t.Helper()
	entries := make([]*domain.AuditLog, 0, count)
	prevHash := domain.GenesisPrevHash
	baseTime := time.Date(2026, 11, 21, 10, 0, 0, 0, time.UTC)

	for i := 1; i <= count; i++ {
		resID := uuid.New()
		createdAt := baseTime.Add(time.Duration(i) * time.Second).UTC().Truncate(time.Microsecond)
		payload := map[string]any{
			"logical_path": "docs/report.pdf",
			"version":      i,
		}
		entryHash, err := domain.ComputeAuditEntryHash(
			prevHash,
			chainKey,
			int64(i),
			createdAt,
			"apikey:test",
			domain.AuditActionFileUploaded,
			&resID,
			payload,
		)
		if err != nil {
			t.Fatalf("ComputeAuditEntryHash(%d): %v", i, err)
		}
		entry := &domain.AuditLog{
			ID:         uuid.New(),
			ChainKey:   chainKey,
			ClientID:   clientID,
			SeqNum:     int64(i),
			Actor:      "apikey:test",
			Action:     domain.AuditActionFileUploaded,
			ResourceID: &resID,
			Payload:    payload,
			IPAddress:  "127.0.0.1",
			PrevHash:   prevHash,
			EntryHash:  entryHash,
			CreatedAt:  createdAt,
		}
		entries = append(entries, entry)
		prevHash = entryHash
	}
	return entries
}

func TestVerifyAuditChainValidAndEmpty(t *testing.T) {
	t.Parallel()

	emptyRes := domain.VerifyAuditChain(domain.SystemChainKey, nil)
	if !emptyRes.IntegrityValid || emptyRes.TotalEntries != 0 || emptyRes.BrokenAtSeqNum != nil {
		t.Fatalf("unexpected empty chain result: %+v", emptyRes)
	}

	clientID := uuid.New()
	chainKey := clientID.String()
	entries := makeValidAuditChain(t, chainKey, &clientID, 5)

	res := domain.VerifyAuditChain(chainKey, entries)
	if !res.IntegrityValid {
		t.Fatalf("expected valid chain, got %+v", res)
	}
	if res.TotalEntries != 5 {
		t.Fatalf("TotalEntries = %d, want 5", res.TotalEntries)
	}
	if res.BrokenAtSeqNum != nil {
		t.Fatalf("expected nil BrokenAtSeqNum, got %d", *res.BrokenAtSeqNum)
	}
}

func TestVerifyAuditChainDetectsPayloadTampering(t *testing.T) {
	t.Parallel()

	clientID := uuid.New()
	chainKey := clientID.String()
	entries := makeValidAuditChain(t, chainKey, &clientID, 4)

	// Tamper 1 byte in entry #3 payload.
	entries[2].Payload["logical_path"] = "docs/reporX.pdf"

	res := domain.VerifyAuditChain(chainKey, entries)
	if res.IntegrityValid {
		t.Fatalf("expected invalid chain after payload tamper")
	}
	if res.BrokenAtSeqNum == nil || *res.BrokenAtSeqNum != 3 {
		t.Fatalf("BrokenAtSeqNum = %v, want 3 (reason=%q)", res.BrokenAtSeqNum, res.Reason)
	}
}

func TestVerifyAuditChainDetectsDeletedRowGap(t *testing.T) {
	t.Parallel()

	clientID := uuid.New()
	chainKey := clientID.String()
	entries := makeValidAuditChain(t, chainKey, &clientID, 4)

	// Delete entry #2 (seq_num 2), leaving seq_nums [1, 3, 4].
	gapped := append([]*domain.AuditLog{entries[0]}, entries[2:]...)

	res := domain.VerifyAuditChain(chainKey, gapped)
	if res.IntegrityValid {
		t.Fatalf("expected invalid chain after row deletion")
	}
	if res.BrokenAtSeqNum == nil || *res.BrokenAtSeqNum != 2 {
		t.Fatalf("BrokenAtSeqNum = %v, want 2 (reason=%q)", res.BrokenAtSeqNum, res.Reason)
	}
}

func TestVerifyAuditChainDetectsSwappedPrevHash(t *testing.T) {
	t.Parallel()

	clientID := uuid.New()
	chainKey := clientID.String()
	entries := makeValidAuditChain(t, chainKey, &clientID, 3)

	// Swap prev_hash on entry #2 with genesis hash and even recompute its own entry_hash.
	entries[1].PrevHash = domain.GenesisPrevHash
	recomputed, err := domain.ComputeAuditEntryHash(
		entries[1].PrevHash,
		entries[1].ChainKey,
		entries[1].SeqNum,
		entries[1].CreatedAt,
		entries[1].Actor,
		entries[1].Action,
		entries[1].ResourceID,
		entries[1].Payload,
	)
	if err != nil {
		t.Fatalf("recompute hash: %v", err)
	}
	entries[1].EntryHash = recomputed

	res := domain.VerifyAuditChain(chainKey, entries)
	if res.IntegrityValid {
		t.Fatalf("expected invalid chain when prev_hash link is broken")
	}
	if res.BrokenAtSeqNum == nil || *res.BrokenAtSeqNum != 2 {
		t.Fatalf("BrokenAtSeqNum = %v, want 2 (reason=%q)", res.BrokenAtSeqNum, res.Reason)
	}
}

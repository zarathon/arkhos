package domain

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
)

const (
	// GenesisPrevHash is the 64-zero prev_hash used for seq_num = 1 in every audit chain.
	GenesisPrevHash = "0000000000000000000000000000000000000000000000000000000000000000"

	// SystemChainKey identifies the global administrative audit chain.
	SystemChainKey = "SYSTEM"
)

// Audit action constants recorded across the Arkhos lifecycle.
const (
	AuditActionClientCreated      = "CLIENT_CREATED"
	AuditActionAPIKeyCreated      = "API_KEY_CREATED"
	AuditActionPathPolicyUpserted = "PATH_POLICY_UPSERTED"
	AuditActionFileUploaded       = "FILE_UPLOADED"
	AuditActionFilePresigned      = "FILE_PRESIGNED"
	AuditActionFileConfirmed      = "FILE_CONFIRMED"
	AuditActionFileCorrupted      = "FILE_CORRUPTED"
	AuditActionFileDownloaded     = "FILE_DOWNLOADED"
	AuditActionFileDeleted        = "FILE_DELETED"
	AuditActionFileShredded       = "FILE_SHREDDED"
	AuditActionFileExpired        = "FILE_EXPIRED"
)

// AuditLog represents an immutable hash-chained audit event partitioned by ChainKey.
type AuditLog struct {
	ID         uuid.UUID      `json:"id"`
	ChainKey   string         `json:"chain_key"`
	ClientID   *uuid.UUID     `json:"client_id,omitempty"`
	SeqNum     int64          `json:"seq_num"`
	Actor      string         `json:"actor"`
	Action     string         `json:"action"`
	ResourceID *uuid.UUID     `json:"resource_id,omitempty"`
	Payload    map[string]any `json:"payload"`
	IPAddress  string         `json:"ip_address,omitempty"`
	PrevHash   string         `json:"prev_hash"`
	EntryHash  string         `json:"entry_hash"`
	CreatedAt  time.Time      `json:"created_at"`
}

// AuditVerifyResult describes the cryptographic verification outcome of an audit chain.
type AuditVerifyResult struct {
	ChainKey       string `json:"chain_key"`
	TotalEntries   int    `json:"total_entries"`
	IntegrityValid bool   `json:"integrity_valid"`
	BrokenAtSeqNum *int64 `json:"broken_at_seq_num,omitempty"`
	Reason         string `json:"reason,omitempty"`
}

// CanonicalJSON deterministically serializes payload into compact JSON with sorted keys.
func CanonicalJSON(payload map[string]any) (string, error) {
	if payload == nil {
		return "{}", nil
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("domain: marshal canonical audit payload: %w", err)
	}
	return string(raw), nil
}

// ComputeAuditEntryHash computes the deterministic SHA-256 entry hash linking prevHash and the event fields.
// createdAt is normalized to UTC and truncated to microsecond precision to match PostgreSQL TIMESTAMPTZ storage.
func ComputeAuditEntryHash(
	prevHash string,
	chainKey string,
	seqNum int64,
	createdAt time.Time,
	actor string,
	action string,
	resourceID *uuid.UUID,
	payload map[string]any,
) (string, error) {
	canonical, err := CanonicalJSON(payload)
	if err != nil {
		return "", err
	}

	normalizedTime := createdAt.UTC().Truncate(time.Microsecond)
	resID := ""
	if resourceID != nil && *resourceID != uuid.Nil {
		resID = resourceID.String()
	}

	var sb strings.Builder
	sb.Grow(len(prevHash) + len(chainKey) + len(actor) + len(action) + len(resID) + len(canonical) + 48)
	fmt.Fprintf(
		&sb,
		"%s|%s|%d|%d|%s|%s|%s|%s",
		prevHash,
		chainKey,
		seqNum,
		normalizedTime.UnixNano(),
		actor,
		action,
		resID,
		canonical,
	)

	sum := sha256.Sum256([]byte(sb.String()))
	return hex.EncodeToString(sum[:]), nil
}

// VerifyAuditChain validates that entries form an unbroken, untampered hash chain starting at seq_num = 1
// with GenesisPrevHash. Entries must be provided ordered by seq_num ASC.
func VerifyAuditChain(chainKey string, entries []*AuditLog) AuditVerifyResult {
	res := AuditVerifyResult{
		ChainKey:       chainKey,
		TotalEntries:   len(entries),
		IntegrityValid: true,
	}
	if len(entries) == 0 {
		return res
	}

	expectedPrevHash := GenesisPrevHash
	for i, entry := range entries {
		expectedSeq := int64(i + 1)
		if entry == nil {
			seq := expectedSeq
			res.IntegrityValid = false
			res.BrokenAtSeqNum = &seq
			res.Reason = fmt.Sprintf("nil audit entry at sequence %d", expectedSeq)
			return res
		}
		if entry.ChainKey != chainKey {
			seq := entry.SeqNum
			if seq <= 0 {
				seq = expectedSeq
			}
			res.IntegrityValid = false
			res.BrokenAtSeqNum = &seq
			res.Reason = fmt.Sprintf("chain_key mismatch at sequence %d: got %q, want %q", seq, entry.ChainKey, chainKey)
			return res
		}
		if entry.SeqNum != expectedSeq {
			seq := expectedSeq
			res.IntegrityValid = false
			res.BrokenAtSeqNum = &seq
			res.Reason = fmt.Sprintf("sequence gap or mismatch: expected seq_num %d, got %d", expectedSeq, entry.SeqNum)
			return res
		}
		if entry.PrevHash != expectedPrevHash {
			seq := entry.SeqNum
			res.IntegrityValid = false
			res.BrokenAtSeqNum = &seq
			res.Reason = fmt.Sprintf("prev_hash mismatch at seq_num %d", entry.SeqNum)
			return res
		}

		expectedHash, err := ComputeAuditEntryHash(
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
			seq := entry.SeqNum
			res.IntegrityValid = false
			res.BrokenAtSeqNum = &seq
			res.Reason = fmt.Sprintf("failed to compute hash at seq_num %d: %v", entry.SeqNum, err)
			return res
		}
		if entry.EntryHash != expectedHash {
			seq := entry.SeqNum
			res.IntegrityValid = false
			res.BrokenAtSeqNum = &seq
			res.Reason = fmt.Sprintf("entry_hash mismatch at seq_num %d", entry.SeqNum)
			return res
		}

		expectedPrevHash = entry.EntryHash
	}

	return res
}

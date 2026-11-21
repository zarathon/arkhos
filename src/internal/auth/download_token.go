package auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/hkdf"

	"github.com/zarathon/arkhos/internal/domain"
)

const (
	downloadTokenHKDFInfo = "arkhos-download-token-v1"
	downloadTokenKeySize  = 32

	// DispositionInline indicates the browser should render the file inline.
	DispositionInline = "inline"
	// DispositionAttachment indicates the browser should prompt/download the file as an attachment.
	DispositionAttachment = "attachment"
)

type downloadTokenPayload struct {
	FileID      uuid.UUID `json:"file_id"`
	ClientID    uuid.UUID `json:"client_id"`
	ExpiresAt   int64     `json:"expires_at"`
	Disposition string    `json:"disposition"`
}

// DownloadTokenSigner issues and verifies stateless HMAC-SHA256 temporary download tokens.
type DownloadTokenSigner struct {
	signingKey []byte
}

// NewDownloadTokenSigner derives a dedicated 32-byte HMAC signing key from the 32-byte masterKey
// using HKDF-SHA256 with info = "arkhos-download-token-v1".
func NewDownloadTokenSigner(masterKey []byte) (*DownloadTokenSigner, error) {
	if len(masterKey) != downloadTokenKeySize {
		return nil, fmt.Errorf("auth: master key must be %d bytes: %w", downloadTokenKeySize, domain.ErrInvalidInput)
	}

	reader := hkdf.New(sha256.New, masterKey, nil, []byte(downloadTokenHKDFInfo))
	subkey := make([]byte, downloadTokenKeySize)
	if _, err := io.ReadFull(reader, subkey); err != nil {
		clear(subkey)
		return nil, fmt.Errorf("auth: derive download token signing key: %w", err)
	}

	return &DownloadTokenSigner{
		signingKey: subkey,
	}, nil
}

// Close zeroes the derived signing key in memory.
func (s *DownloadTokenSigner) Close() {
	if s == nil {
		return
	}
	clear(s.signingKey)
	s.signingKey = nil
}

// NormalizeDisposition normalizes and validates a Content-Disposition mode ("inline" or "attachment", defaulting to "inline").
func NormalizeDisposition(raw string) (string, error) {
	disp := strings.ToLower(strings.TrimSpace(raw))
	if disp == "" {
		return DispositionInline, nil
	}
	if disp != DispositionInline && disp != DispositionAttachment {
		return "", fmt.Errorf("auth: unsupported disposition %q: %w", raw, domain.ErrInvalidInput)
	}
	return disp, nil
}

// Sign generates a Base64URL-encoded HMAC-SHA256 signed token binding fileID, clientID, expiresAt, and disposition.
func (s *DownloadTokenSigner) Sign(fileID, clientID uuid.UUID, expiresAt time.Time, disposition string) (string, error) {
	if s == nil || len(s.signingKey) != downloadTokenKeySize {
		return "", fmt.Errorf("auth: download token signer is not initialized: %w", domain.ErrInvalidInput)
	}
	if fileID == uuid.Nil || clientID == uuid.Nil {
		return "", fmt.Errorf("auth: fileID and clientID are required: %w", domain.ErrInvalidInput)
	}
	if expiresAt.IsZero() {
		return "", fmt.Errorf("auth: expiresAt is required: %w", domain.ErrInvalidInput)
	}

	normDisp, err := NormalizeDisposition(disposition)
	if err != nil {
		return "", err
	}

	payload := downloadTokenPayload{
		FileID:      fileID,
		ClientID:    clientID,
		ExpiresAt:   expiresAt.UTC().Unix(),
		Disposition: normDisp,
	}
	rawJSON, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("auth: marshal token payload: %w", err)
	}

	payloadB64 := base64.RawURLEncoding.EncodeToString(rawJSON)
	sig := s.computeMAC(payloadB64)
	sigB64 := base64.RawURLEncoding.EncodeToString(sig)

	return payloadB64 + "." + sigB64, nil
}

// Verify authenticates token in constant time, validates expectedFileID and expiration against now,
// and returns the bound clientID and normalized disposition.
func (s *DownloadTokenSigner) Verify(token string, expectedFileID uuid.UUID, now time.Time) (clientID uuid.UUID, disposition string, err error) {
	if s == nil || len(s.signingKey) != downloadTokenKeySize {
		return uuid.Nil, "", domain.ErrUnauthorized
	}
	if expectedFileID == uuid.Nil {
		return uuid.Nil, "", domain.ErrUnauthorized
	}

	trimmed := strings.TrimSpace(token)
	payloadB64, sigB64, ok := strings.Cut(trimmed, ".")
	if !ok || payloadB64 == "" || sigB64 == "" || strings.Contains(sigB64, ".") {
		return uuid.Nil, "", fmt.Errorf("auth: malformed download token: %w", domain.ErrUnauthorized)
	}

	sig, err := base64.RawURLEncoding.DecodeString(sigB64)
	if err != nil || len(sig) != sha256.Size {
		return uuid.Nil, "", fmt.Errorf("auth: invalid download token signature encoding: %w", domain.ErrUnauthorized)
	}

	expectedSig := s.computeMAC(payloadB64)
	if !hmac.Equal(sig, expectedSig) {
		return uuid.Nil, "", fmt.Errorf("auth: invalid download token signature: %w", domain.ErrUnauthorized)
	}

	rawJSON, err := base64.RawURLEncoding.DecodeString(payloadB64)
	if err != nil {
		return uuid.Nil, "", fmt.Errorf("auth: invalid download token payload encoding: %w", domain.ErrUnauthorized)
	}

	var payload downloadTokenPayload
	if err := json.Unmarshal(rawJSON, &payload); err != nil {
		return uuid.Nil, "", fmt.Errorf("auth: invalid download token payload: %w", domain.ErrUnauthorized)
	}

	if payload.FileID == uuid.Nil || payload.ClientID == uuid.Nil || payload.FileID != expectedFileID {
		return uuid.Nil, "", fmt.Errorf("auth: download token file_id mismatch: %w", domain.ErrUnauthorized)
	}

	normDisp, dispErr := NormalizeDisposition(payload.Disposition)
	if dispErr != nil || normDisp != payload.Disposition {
		return uuid.Nil, "", fmt.Errorf("auth: invalid download token disposition: %w", domain.ErrUnauthorized)
	}

	expTime := time.Unix(payload.ExpiresAt, 0).UTC()
	if !now.UTC().Before(expTime) {
		return uuid.Nil, "", fmt.Errorf("auth: download token has expired: %w", domain.ErrUnauthorized)
	}

	return payload.ClientID, payload.Disposition, nil
}

func (s *DownloadTokenSigner) computeMAC(payloadB64 string) []byte {
	mac := hmac.New(sha256.New, s.signingKey)
	_, _ = mac.Write([]byte(payloadB64))
	return mac.Sum(nil)
}

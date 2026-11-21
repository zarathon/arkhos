package auth_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/zarathon/arkhos/internal/auth"
	"github.com/zarathon/arkhos/internal/domain"
)

func TestDownloadTokenSigner_SignAndVerify(t *testing.T) {
	t.Parallel()

	masterKey := bytes.Repeat([]byte{0x42}, 32)
	signer, err := auth.NewDownloadTokenSigner(masterKey)
	if err != nil {
		t.Fatalf("NewDownloadTokenSigner failed: %v", err)
	}
	defer signer.Close()

	fileID := uuid.MustParse("01933e2b-9a8d-7c00-8000-000000000801")
	clientID := uuid.MustParse("01933e2b-9a8d-7c00-8000-000000000802")
	now := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	expiresAt := now.Add(5 * time.Minute)

	t.Run("default empty disposition normalizes to inline", func(t *testing.T) {
		tok, err := signer.Sign(fileID, clientID, expiresAt, "")
		if err != nil {
			t.Fatalf("Sign failed: %v", err)
		}
		gotClient, gotDisp, err := signer.Verify(tok, fileID, now)
		if err != nil {
			t.Fatalf("Verify failed: %v", err)
		}
		if gotClient != clientID || gotDisp != "inline" {
			t.Fatalf("Verify = (%s, %q), want (%s, \"inline\")", gotClient, gotDisp, clientID)
		}
	})

	t.Run("attachment disposition preserved", func(t *testing.T) {
		tok, err := signer.Sign(fileID, clientID, expiresAt, "ATTACHMENT")
		if err != nil {
			t.Fatalf("Sign failed: %v", err)
		}
		gotClient, gotDisp, err := signer.Verify(tok, fileID, now.Add(299*time.Second))
		if err != nil {
			t.Fatalf("Verify failed: %v", err)
		}
		if gotClient != clientID || gotDisp != "attachment" {
			t.Fatalf("Verify = (%s, %q), want (%s, \"attachment\")", gotClient, gotDisp, clientID)
		}
	})

	t.Run("invalid disposition rejected with ErrInvalidInput", func(t *testing.T) {
		if _, err := signer.Sign(fileID, clientID, expiresAt, "form-data"); !errors.Is(err, domain.ErrInvalidInput) {
			t.Fatalf("expected domain.ErrInvalidInput, got %v", err)
		}
	})

	t.Run("expired token rejected with ErrUnauthorized", func(t *testing.T) {
		tok, err := signer.Sign(fileID, clientID, expiresAt, "inline")
		if err != nil {
			t.Fatalf("Sign failed: %v", err)
		}
		// Exact expiration boundary: now == expiresAt -> not before expiresAt -> expired.
		if _, _, err := signer.Verify(tok, fileID, expiresAt); !errors.Is(err, domain.ErrUnauthorized) {
			t.Fatalf("Verify at exact expiresAt: expected ErrUnauthorized, got %v", err)
		}
		// Past expiration.
		if _, _, err := signer.Verify(tok, fileID, expiresAt.Add(1*time.Second)); !errors.Is(err, domain.ErrUnauthorized) {
			t.Fatalf("Verify after expiresAt: expected ErrUnauthorized, got %v", err)
		}
	})

	t.Run("mismatched expectedFileID rejected with ErrUnauthorized", func(t *testing.T) {
		tok, err := signer.Sign(fileID, clientID, expiresAt, "inline")
		if err != nil {
			t.Fatalf("Sign failed: %v", err)
		}
		otherFileID := uuid.MustParse("01933e2b-9a8d-7c00-8000-000000000899")
		if _, _, err := signer.Verify(tok, otherFileID, now); !errors.Is(err, domain.ErrUnauthorized) {
			t.Fatalf("Verify with wrong fileID: expected ErrUnauthorized, got %v", err)
		}
	})

	t.Run("tampered payload or signature rejected with ErrUnauthorized", func(t *testing.T) {
		tok, err := signer.Sign(fileID, clientID, expiresAt, "inline")
		if err != nil {
			t.Fatalf("Sign failed: %v", err)
		}
		parts := strings.Split(tok, ".")
		if len(parts) != 2 {
			t.Fatalf("expected 2 token parts, got %d", len(parts))
		}

		// Tamper signature last char.
		sigBytes := []byte(parts[1])
		if sigBytes[len(sigBytes)-1] == 'A' {
			sigBytes[len(sigBytes)-1] = 'B'
		} else {
			sigBytes[len(sigBytes)-1] = 'A'
		}
		badSigTok := parts[0] + "." + string(sigBytes)
		if _, _, err := signer.Verify(badSigTok, fileID, now); !errors.Is(err, domain.ErrUnauthorized) {
			t.Fatalf("expected ErrUnauthorized on tampered signature, got %v", err)
		}

		// Tamper payload first char.
		payBytes := []byte(parts[0])
		if payBytes[0] == 'e' {
			payBytes[0] = 'f'
		} else {
			payBytes[0] = 'e'
		}
		badPayTok := string(payBytes) + "." + parts[1]
		if _, _, err := signer.Verify(badPayTok, fileID, now); !errors.Is(err, domain.ErrUnauthorized) {
			t.Fatalf("expected ErrUnauthorized on tampered payload, got %v", err)
		}

		// Different master key signer rejects token.
		otherSigner, err := auth.NewDownloadTokenSigner(bytes.Repeat([]byte{0x99}, 32))
		if err != nil {
			t.Fatalf("NewDownloadTokenSigner failed: %v", err)
		}
		defer otherSigner.Close()
		if _, _, err := otherSigner.Verify(tok, fileID, now); !errors.Is(err, domain.ErrUnauthorized) {
			t.Fatalf("expected ErrUnauthorized with different master key, got %v", err)
		}
	})

	t.Run("invalid master key length and malformed token inputs", func(t *testing.T) {
		if _, err := auth.NewDownloadTokenSigner([]byte("short")); !errors.Is(err, domain.ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for short masterKey, got %v", err)
		}
		if _, err := signer.Sign(uuid.Nil, clientID, expiresAt, "inline"); !errors.Is(err, domain.ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for nil fileID, got %v", err)
		}
		if _, err := signer.Sign(fileID, uuid.Nil, expiresAt, "inline"); !errors.Is(err, domain.ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for nil clientID, got %v", err)
		}
		if _, err := signer.Sign(fileID, clientID, time.Time{}, "inline"); !errors.Is(err, domain.ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for zero expiresAt, got %v", err)
		}
		for _, badTok := range []string{"", "no-dot", "a.b.c", ".sig", "pay."} {
			if _, _, err := signer.Verify(badTok, fileID, now); !errors.Is(err, domain.ErrUnauthorized) {
				t.Fatalf("Verify(%q): expected ErrUnauthorized, got %v", badTok, err)
			}
		}
	})
}

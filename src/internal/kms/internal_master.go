package kms

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"io"
	"strings"

	"golang.org/x/crypto/hkdf"

	"github.com/zarathon/arkhos/internal/domain"
)

const (
	// MasterKeySize is the required length in bytes for ARKHOS_MASTER_KEY.
	MasterKeySize         = 32
	internalKMSInfoPrefix = "arkhos-internal-kms-v1:"
)

// InternalMasterProvider derives per-keyRef AES-256-GCM wrapping keys from a 32-byte master key via HKDF-SHA256.
type InternalMasterProvider struct {
	masterKey []byte
}

// NewInternalMasterProvider validates and clones the 32-byte master key.
func NewInternalMasterProvider(masterKey []byte) (*InternalMasterProvider, error) {
	if len(masterKey) != MasterKeySize {
		return nil, fmt.Errorf("kms: master key must be %d bytes: %w", MasterKeySize, domain.ErrInvalidInput)
	}
	return &InternalMasterProvider{
		masterKey: bytes.Clone(masterKey),
	}, nil
}

// Close zeros the retained master key material in memory.
func (p *InternalMasterProvider) Close() {
	if p == nil {
		return
	}
	clear(p.masterKey)
	p.masterKey = nil
}

// Provider returns ProviderInternalMasterKey.
func (p *InternalMasterProvider) Provider() ProviderType {
	return ProviderInternalMasterKey
}

// WrapKEK derives a wrapping key for keyRef and seals plaintextKEK with a fresh 12-byte nonce and aad.
func (p *InternalMasterProvider) WrapKEK(ctx context.Context, keyRef string, plaintextKEK, aad []byte) ([]byte, error) {
	if p == nil || len(p.masterKey) != MasterKeySize {
		return nil, fmt.Errorf("kms: provider is not initialized: %w", domain.ErrInvalidInput)
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	if strings.TrimSpace(keyRef) == "" {
		return nil, fmt.Errorf("kms: key reference must not be empty: %w", domain.ErrInvalidInput)
	}
	if len(plaintextKEK) == 0 {
		return nil, fmt.Errorf("kms: plaintext payload must not be empty: %w", domain.ErrInvalidInput)
	}

	wrappingKey, err := p.deriveWrappingKey(keyRef)
	if err != nil {
		return nil, err
	}
	defer clear(wrappingKey)

	block, err := aes.NewCipher(wrappingKey)
	if err != nil {
		return nil, fmt.Errorf("kms: create aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("kms: create gcm cipher: %w", err)
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("kms: generate random nonce: %w", err)
	}

	out := make([]byte, len(nonce), len(nonce)+len(plaintextKEK)+gcm.Overhead())
	copy(out, nonce)
	return gcm.Seal(out, nonce, plaintextKEK, aad), nil
}

// UnwrapKEK derives a wrapping key for keyRef and authenticates/decrypts encryptedKEK with aad.
func (p *InternalMasterProvider) UnwrapKEK(ctx context.Context, keyRef string, encryptedKEK, aad []byte) ([]byte, error) {
	if p == nil || len(p.masterKey) != MasterKeySize {
		return nil, fmt.Errorf("kms: provider is not initialized: %w", domain.ErrInvalidInput)
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	if strings.TrimSpace(keyRef) == "" {
		return nil, fmt.Errorf("kms: key reference must not be empty: %w", domain.ErrInvalidInput)
	}
	if len(encryptedKEK) == 0 {
		return nil, fmt.Errorf("kms: encrypted payload must not be empty: %w", domain.ErrInvalidInput)
	}

	wrappingKey, err := p.deriveWrappingKey(keyRef)
	if err != nil {
		return nil, err
	}
	defer clear(wrappingKey)

	block, err := aes.NewCipher(wrappingKey)
	if err != nil {
		return nil, fmt.Errorf("kms: create aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("kms: create gcm cipher: %w", err)
	}

	if len(encryptedKEK) < gcm.NonceSize()+gcm.Overhead() {
		return nil, fmt.Errorf("kms: encrypted payload too short: %w", domain.ErrCorrupted)
	}

	nonce := encryptedKEK[:gcm.NonceSize()]
	ciphertext := encryptedKEK[gcm.NonceSize():]

	plaintext, err := gcm.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, fmt.Errorf("kms: failed to unwrap key: %w", domain.ErrCorrupted)
	}
	return plaintext, nil
}

func (p *InternalMasterProvider) deriveWrappingKey(keyRef string) ([]byte, error) {
	reader := hkdf.New(sha256.New, p.masterKey, nil, []byte(internalKMSInfoPrefix+keyRef))
	key := make([]byte, MasterKeySize)
	if _, err := io.ReadFull(reader, key); err != nil {
		clear(key)
		return nil, fmt.Errorf("kms: derive wrapping key: %w", err)
	}
	return key, nil
}

package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"fmt"
	"io"

	"github.com/google/uuid"

	"github.com/zarathon/arkhos/internal/domain"
)

const (
	// DefaultChunkSize is the standard 4 MB plaintext chunk size for STREAM_ENVELOPE.
	DefaultChunkSize = domain.DefaultChunkSizeBytes
	// NoncePrefixSize is the per-file random prefix length (7 bytes) inside each 12-byte chunk nonce.
	NoncePrefixSize = 7
	// NonceSize is the AES-256-GCM nonce length (12 bytes).
	NonceSize = 12
	// GCMTagSize is the AES-256-GCM authentication tag length (16 bytes).
	GCMTagSize = 16
	// DEKSize is the AES-256 key length in bytes (32 bytes).
	DEKSize = 32
	// AADSize is the chunk AAD length: 16B raw file_id + 4B uint32 BE chunk_index + 1B final_flag.
	AADSize = 21
)

// ZeroBytes overwrites b in place with zeros. Safe for nil or empty slices.
func ZeroBytes(b []byte) {
	clear(b)
}

// GenerateRandomBytes returns n cryptographically random bytes.
func GenerateRandomBytes(n int) ([]byte, error) {
	if n <= 0 {
		return nil, fmt.Errorf("crypto: random byte count must be positive: %w", domain.ErrInvalidInput)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return nil, fmt.Errorf("crypto: generate random bytes: %w", err)
	}
	return buf, nil
}

// GenerateDEK generates a random 32-byte AES-256 Data Encryption Key.
func GenerateDEK() ([]byte, error) {
	return GenerateRandomBytes(DEKSize)
}

// GenerateNoncePrefix generates a random 7-byte stream nonce prefix.
func GenerateNoncePrefix() ([]byte, error) {
	return GenerateRandomBytes(NoncePrefixSize)
}

// WrapDEK seals a 32-byte DEK with a 32-byte KEK using AES-256-GCM bound to fileID as AAD.
// Output wire format is 12B random nonce || ciphertext || 16B GCM tag (60 bytes total).
func WrapDEK(kek, dek []byte, fileID uuid.UUID) ([]byte, error) {
	if len(kek) != DEKSize {
		return nil, fmt.Errorf("crypto: KEK must be %d bytes: %w", DEKSize, domain.ErrInvalidInput)
	}
	if len(dek) != DEKSize {
		return nil, fmt.Errorf("crypto: DEK must be %d bytes: %w", DEKSize, domain.ErrInvalidInput)
	}

	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, fmt.Errorf("crypto: create aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("crypto: create gcm cipher: %w", err)
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("crypto: generate DEK nonce: %w", err)
	}

	out := make([]byte, len(nonce), len(nonce)+len(dek)+gcm.Overhead())
	copy(out, nonce)
	return gcm.Seal(out, nonce, dek, fileID[:]), nil
}

// UnwrapDEK authenticates and decrypts a wrapped DEK using kek and fileID as AAD.
func UnwrapDEK(kek, encryptedDEK []byte, fileID uuid.UUID) ([]byte, error) {
	if len(kek) != DEKSize {
		return nil, fmt.Errorf("crypto: KEK must be %d bytes: %w", DEKSize, domain.ErrInvalidInput)
	}

	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, fmt.Errorf("crypto: create aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("crypto: create gcm cipher: %w", err)
	}

	if len(encryptedDEK) < gcm.NonceSize()+gcm.Overhead() {
		return nil, fmt.Errorf("crypto: wrapped DEK too short: %w", domain.ErrCorrupted)
	}

	nonce := encryptedDEK[:gcm.NonceSize()]
	ciphertext := encryptedDEK[gcm.NonceSize():]

	dek, err := gcm.Open(nil, nonce, ciphertext, fileID[:])
	if err != nil {
		return nil, fmt.Errorf("crypto: failed to unwrap DEK: %w", domain.ErrCorrupted)
	}
	if len(dek) != DEKSize {
		ZeroBytes(dek)
		return nil, fmt.Errorf("crypto: unwrapped DEK has invalid length %d: %w", len(dek), domain.ErrCorrupted)
	}
	return dek, nil
}

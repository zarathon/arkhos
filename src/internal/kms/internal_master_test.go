package kms

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"errors"
	"io"
	"testing"

	"github.com/google/uuid"
	"golang.org/x/crypto/hkdf"

	"github.com/zarathon/arkhos/internal/domain"
)

func testMasterKey() []byte {
	key := make([]byte, MasterKeySize)
	for i := range key {
		key[i] = byte(0x10 + i)
	}
	return key
}

func TestNewInternalMasterProviderValidation(t *testing.T) {
	t.Parallel()

	invalidKeys := [][]byte{
		nil,
		{},
		bytes.Repeat([]byte{0xab}, 16),
		bytes.Repeat([]byte{0xab}, 31),
		bytes.Repeat([]byte{0xab}, 33),
		bytes.Repeat([]byte{0xab}, 64),
	}

	for _, key := range invalidKeys {
		p, err := NewInternalMasterProvider(key)
		if !errors.Is(err, domain.ErrInvalidInput) {
			t.Fatalf("NewInternalMasterProvider(len=%d) error = %v, want domain.ErrInvalidInput", len(key), err)
		}
		if p != nil {
			t.Fatalf("NewInternalMasterProvider(len=%d) returned non-nil provider", len(key))
		}
		if len(key) > 0 && bytes.Contains([]byte(err.Error()), key) {
			t.Fatalf("error message leaked master key bytes: %q", err.Error())
		}
	}
}

func TestNewInternalMasterProviderClonesMasterKeyAndClose(t *testing.T) {
	t.Parallel()

	masterKey := testMasterKey()
	p, err := NewInternalMasterProvider(masterKey)
	if err != nil {
		t.Fatalf("NewInternalMasterProvider failed: %v", err)
	}

	// Clearing or mutating caller's slice must not affect the provider.
	clear(masterKey)

	if got := p.Provider(); got != ProviderInternalMasterKey {
		t.Fatalf("Provider() = %q, want %q", got, ProviderInternalMasterKey)
	}

	ctx := context.Background()
	clientID := uuid.New()
	kek := bytes.Repeat([]byte{0x42}, 32)

	wrapped, err := p.WrapKEK(ctx, "v1", kek, clientID[:])
	if err != nil {
		t.Fatalf("WrapKEK failed after caller zeroed masterKey: %v", err)
	}

	unwrapped, err := p.UnwrapKEK(ctx, "v1", wrapped, clientID[:])
	if err != nil {
		t.Fatalf("UnwrapKEK failed after caller zeroed masterKey: %v", err)
	}
	if !bytes.Equal(unwrapped, kek) {
		t.Fatalf("unwrapped KEK mismatch")
	}

	// Close zeros the internal master key copy.
	p.Close()
	if _, err := p.WrapKEK(ctx, "v1", kek, clientID[:]); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("WrapKEK after Close() error = %v, want domain.ErrInvalidInput", err)
	}
	if _, err := p.UnwrapKEK(ctx, "v1", wrapped, clientID[:]); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("UnwrapKEK after Close() error = %v, want domain.ErrInvalidInput", err)
	}
}

func TestInternalMasterProviderWrapUnwrapRoundTripAndWireFormat(t *testing.T) {
	t.Parallel()

	masterKey := testMasterKey()
	p, err := NewInternalMasterProvider(masterKey)
	if err != nil {
		t.Fatalf("NewInternalMasterProvider failed: %v", err)
	}
	t.Cleanup(p.Close)

	ctx := context.Background()
	clientID := uuid.MustParse("01933e2b-9a8d-7c00-8000-000000000001")

	t.Run("32-byte KEK with HKDF and wire-format cross-check", func(t *testing.T) {
		t.Parallel()

		kek := bytes.Repeat([]byte{0x7f}, 32)
		wrapped1, err := p.WrapKEK(ctx, "v1", kek, clientID[:])
		if err != nil {
			t.Fatalf("WrapKEK 1 failed: %v", err)
		}
		wrapped2, err := p.WrapKEK(ctx, "v1", kek, clientID[:])
		if err != nil {
			t.Fatalf("WrapKEK 2 failed: %v", err)
		}

		// 12B nonce + 32B ciphertext + 16B GCM tag = 60 bytes.
		if len(wrapped1) != 60 || len(wrapped2) != 60 {
			t.Fatalf("wrapped lengths = (%d, %d), want 60", len(wrapped1), len(wrapped2))
		}
		if bytes.Equal(wrapped1, wrapped2) {
			t.Fatalf("two WrapKEK calls produced identical ciphertexts; expected fresh random nonces")
		}

		unwrapped1, err := p.UnwrapKEK(ctx, "v1", wrapped1, clientID[:])
		if err != nil {
			t.Fatalf("UnwrapKEK 1 failed: %v", err)
		}
		unwrapped2, err := p.UnwrapKEK(ctx, "v1", wrapped2, clientID[:])
		if err != nil {
			t.Fatalf("UnwrapKEK 2 failed: %v", err)
		}
		if !bytes.Equal(unwrapped1, kek) || !bytes.Equal(unwrapped2, kek) {
			t.Fatalf("unwrapped KEK mismatch")
		}

		// Cross-check exact HKDF-SHA256 derivation and 12B nonce || AES-256-GCM wire format.
		hkdfReader := hkdf.New(sha256.New, testMasterKey(), nil, []byte("arkhos-internal-kms-v1:v1"))
		derivedKey := make([]byte, 32)
		if _, err := io.ReadFull(hkdfReader, derivedKey); err != nil {
			t.Fatalf("hkdf ReadFull failed: %v", err)
		}
		block, err := aes.NewCipher(derivedKey)
		if err != nil {
			t.Fatalf("aes.NewCipher failed: %v", err)
		}
		gcm, err := cipher.NewGCM(block)
		if err != nil {
			t.Fatalf("cipher.NewGCM failed: %v", err)
		}
		manualPlain, err := gcm.Open(nil, wrapped1[:12], wrapped1[12:], clientID[:])
		if err != nil {
			t.Fatalf("manual HKDF+GCM decryption failed: %v", err)
		}
		if !bytes.Equal(manualPlain, kek) {
			t.Fatalf("manual HKDF+GCM plaintext mismatch")
		}
	})

	t.Run("arbitrary-length cloud_credentials_enc JSON", func(t *testing.T) {
		t.Parallel()

		credsJSON := []byte(`{"access_key_id":"AKIA123456","secret_access_key":"super-secret-value","endpoint_url":"http://localhost:9000","use_path_style":true}`)
		wrapped, err := p.WrapKEK(ctx, "cloud-credentials-v1", credsJSON, clientID[:])
		if err != nil {
			t.Fatalf("WrapKEK for cloud credentials failed: %v", err)
		}
		if len(wrapped) != 12+len(credsJSON)+16 {
			t.Fatalf("wrapped length = %d, want %d", len(wrapped), 12+len(credsJSON)+16)
		}

		unwrapped, err := p.UnwrapKEK(ctx, "cloud-credentials-v1", wrapped, clientID[:])
		if err != nil {
			t.Fatalf("UnwrapKEK for cloud credentials failed: %v", err)
		}
		if !bytes.Equal(unwrapped, credsJSON) {
			t.Fatalf("unwrapped cloud credentials mismatch")
		}
	})

	t.Run("nil and empty AAD equivalence", func(t *testing.T) {
		t.Parallel()

		kek := bytes.Repeat([]byte{0x33}, 32)
		wrappedNil, err := p.WrapKEK(ctx, "v1", kek, nil)
		if err != nil {
			t.Fatalf("WrapKEK with nil AAD failed: %v", err)
		}
		unwrappedEmpty, err := p.UnwrapKEK(ctx, "v1", wrappedNil, []byte{})
		if err != nil {
			t.Fatalf("UnwrapKEK with empty AAD failed: %v", err)
		}
		if !bytes.Equal(unwrappedEmpty, kek) {
			t.Fatalf("unwrapped KEK mismatch for nil/empty AAD")
		}
	})
}

func TestInternalMasterProviderInputValidation(t *testing.T) {
	t.Parallel()

	p, err := NewInternalMasterProvider(testMasterKey())
	if err != nil {
		t.Fatalf("NewInternalMasterProvider failed: %v", err)
	}
	defer p.Close()

	ctx := context.Background()
	kek := bytes.Repeat([]byte{0x11}, 32)
	wrapped, err := p.WrapKEK(ctx, "v1", kek, nil)
	if err != nil {
		t.Fatalf("WrapKEK failed: %v", err)
	}

	if _, err := p.WrapKEK(ctx, "", kek, nil); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("WrapKEK empty keyRef error = %v, want domain.ErrInvalidInput", err)
	}
	if _, err := p.WrapKEK(ctx, "   ", kek, nil); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("WrapKEK whitespace keyRef error = %v, want domain.ErrInvalidInput", err)
	}
	if _, err := p.WrapKEK(ctx, "v1", nil, nil); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("WrapKEK nil plaintext error = %v, want domain.ErrInvalidInput", err)
	}
	if _, err := p.WrapKEK(ctx, "v1", []byte{}, nil); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("WrapKEK empty plaintext error = %v, want domain.ErrInvalidInput", err)
	}

	if _, err := p.UnwrapKEK(ctx, "", wrapped, nil); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("UnwrapKEK empty keyRef error = %v, want domain.ErrInvalidInput", err)
	}
	if _, err := p.UnwrapKEK(ctx, " \t ", wrapped, nil); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("UnwrapKEK whitespace keyRef error = %v, want domain.ErrInvalidInput", err)
	}
	if _, err := p.UnwrapKEK(ctx, "v1", nil, nil); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("UnwrapKEK nil ciphertext error = %v, want domain.ErrInvalidInput", err)
	}
	if _, err := p.UnwrapKEK(ctx, "v1", []byte{}, nil); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("UnwrapKEK empty ciphertext error = %v, want domain.ErrInvalidInput", err)
	}

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := p.WrapKEK(canceledCtx, "v1", kek, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("WrapKEK canceled ctx error = %v, want context.Canceled", err)
	}
	if _, err := p.UnwrapKEK(canceledCtx, "v1", wrapped, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("UnwrapKEK canceled ctx error = %v, want context.Canceled", err)
	}

	var nilProvider *InternalMasterProvider
	if _, err := nilProvider.WrapKEK(ctx, "v1", kek, nil); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("nil provider WrapKEK error = %v, want domain.ErrInvalidInput", err)
	}
	if _, err := nilProvider.UnwrapKEK(ctx, "v1", wrapped, nil); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("nil provider UnwrapKEK error = %v, want domain.ErrInvalidInput", err)
	}
}

func TestInternalMasterProviderFailures(t *testing.T) {
	t.Parallel()

	masterKey := testMasterKey()
	p, err := NewInternalMasterProvider(masterKey)
	if err != nil {
		t.Fatalf("NewInternalMasterProvider failed: %v", err)
	}
	t.Cleanup(p.Close)

	ctx := context.Background()
	clientA := uuid.MustParse("01933e2b-9a8d-7c00-8000-00000000000a")
	clientB := uuid.MustParse("01933e2b-9a8d-7c00-8000-00000000000b")
	kek := bytes.Repeat([]byte{0x5a}, 32)

	wrapped, err := p.WrapKEK(ctx, "v1", kek, clientA[:])
	if err != nil {
		t.Fatalf("WrapKEK failed: %v", err)
	}

	t.Run("mismatched keyRef", func(t *testing.T) {
		t.Parallel()
		for _, wrongRef := range []string{"v2", "cloud-credentials-v1"} {
			if _, err := p.UnwrapKEK(ctx, wrongRef, wrapped, clientA[:]); !errors.Is(err, domain.ErrCorrupted) {
				t.Fatalf("UnwrapKEK(keyRef=%q) error = %v, want domain.ErrCorrupted", wrongRef, err)
			}
		}
	})

	t.Run("mismatched AAD client_id", func(t *testing.T) {
		t.Parallel()
		if _, err := p.UnwrapKEK(ctx, "v1", wrapped, clientB[:]); !errors.Is(err, domain.ErrCorrupted) {
			t.Fatalf("UnwrapKEK(wrong clientID) error = %v, want domain.ErrCorrupted", err)
		}
		if _, err := p.UnwrapKEK(ctx, "v1", wrapped, nil); !errors.Is(err, domain.ErrCorrupted) {
			t.Fatalf("UnwrapKEK(nil AAD) error = %v, want domain.ErrCorrupted", err)
		}
	})

	t.Run("wrong master key", func(t *testing.T) {
		t.Parallel()
		wrongMaster := testMasterKey()
		wrongMaster[0] ^= 0x01
		wrongProvider, err := NewInternalMasterProvider(wrongMaster)
		if err != nil {
			t.Fatalf("NewInternalMasterProvider failed: %v", err)
		}
		defer wrongProvider.Close()

		if _, err := wrongProvider.UnwrapKEK(ctx, "v1", wrapped, clientA[:]); !errors.Is(err, domain.ErrCorrupted) {
			t.Fatalf("UnwrapKEK(wrong master key) error = %v, want domain.ErrCorrupted", err)
		}
	})

	t.Run("tampered nonce, body, and tag", func(t *testing.T) {
		t.Parallel()
		for _, idx := range []int{0, 12, len(wrapped) - 1} {
			tampered := bytes.Clone(wrapped)
			tampered[idx] ^= 0x01
			if _, err := p.UnwrapKEK(ctx, "v1", tampered, clientA[:]); !errors.Is(err, domain.ErrCorrupted) {
				t.Fatalf("UnwrapKEK(tampered byte %d) error = %v, want domain.ErrCorrupted", idx, err)
			}
		}
	})

	t.Run("truncated payloads under 28 bytes", func(t *testing.T) {
		t.Parallel()
		for _, length := range []int{1, 12, 27} {
			if _, err := p.UnwrapKEK(ctx, "v1", wrapped[:length], clientA[:]); !errors.Is(err, domain.ErrCorrupted) {
				t.Fatalf("UnwrapKEK(len=%d) error = %v, want domain.ErrCorrupted", length, err)
			}
		}
	})
}

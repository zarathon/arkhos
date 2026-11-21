package crypto

import (
	"bytes"
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/zarathon/arkhos/internal/domain"
)

func TestZeroBytes(t *testing.T) {
	t.Parallel()

	// Must safely handle nil and empty slices.
	ZeroBytes(nil)
	ZeroBytes([]byte{})

	buf := []byte{0x01, 0xaa, 0xff, 0x42, 0x99}
	ZeroBytes(buf)
	for i, b := range buf {
		if b != 0 {
			t.Fatalf("ZeroBytes left non-zero byte at index %d: %#x", i, b)
		}
	}
}

func TestGenerateRandomHelpers(t *testing.T) {
	t.Parallel()

	for _, n := range []int{0, -1, -32} {
		if _, err := GenerateRandomBytes(n); !errors.Is(err, domain.ErrInvalidInput) {
			t.Fatalf("GenerateRandomBytes(%d) error = %v, want domain.ErrInvalidInput", n, err)
		}
	}

	b, err := GenerateRandomBytes(16)
	if err != nil {
		t.Fatalf("GenerateRandomBytes(16) failed: %v", err)
	}
	if len(b) != 16 {
		t.Fatalf("GenerateRandomBytes(16) len = %d, want 16", len(b))
	}

	dek1, err := GenerateDEK()
	if err != nil {
		t.Fatalf("GenerateDEK 1 failed: %v", err)
	}
	dek2, err := GenerateDEK()
	if err != nil {
		t.Fatalf("GenerateDEK 2 failed: %v", err)
	}
	if len(dek1) != DEKSize || len(dek2) != DEKSize {
		t.Fatalf("DEK lengths = (%d, %d), want %d", len(dek1), len(dek2), DEKSize)
	}
	if bytes.Equal(dek1, dek2) {
		t.Fatalf("two GenerateDEK calls returned identical bytes")
	}

	np1, err := GenerateNoncePrefix()
	if err != nil {
		t.Fatalf("GenerateNoncePrefix 1 failed: %v", err)
	}
	np2, err := GenerateNoncePrefix()
	if err != nil {
		t.Fatalf("GenerateNoncePrefix 2 failed: %v", err)
	}
	if len(np1) != NoncePrefixSize || len(np2) != NoncePrefixSize {
		t.Fatalf("NoncePrefix lengths = (%d, %d), want %d", len(np1), len(np2), NoncePrefixSize)
	}
	if bytes.Equal(np1, np2) {
		t.Fatalf("two GenerateNoncePrefix calls returned identical bytes")
	}
}

func TestWrapAndUnwrapDEKRoundTrip(t *testing.T) {
	t.Parallel()

	kek := bytes.Repeat([]byte{0x1a}, DEKSize)
	dek := bytes.Repeat([]byte{0x2b}, DEKSize)
	kekOrig := bytes.Clone(kek)
	dekOrig := bytes.Clone(dek)
	fileID := uuid.MustParse("01933e2b-9a8d-7c00-8000-000000000101")

	enc1, err := WrapDEK(kek, dek, fileID)
	if err != nil {
		t.Fatalf("WrapDEK 1 failed: %v", err)
	}
	enc2, err := WrapDEK(kek, dek, fileID)
	if err != nil {
		t.Fatalf("WrapDEK 2 failed: %v", err)
	}

	// 12B nonce + 32B ciphertext + 16B tag = 60B.
	if len(enc1) != 60 || len(enc2) != 60 {
		t.Fatalf("wrapped DEK lengths = (%d, %d), want 60", len(enc1), len(enc2))
	}
	if bytes.Equal(enc1, enc2) {
		t.Fatalf("two WrapDEK calls produced identical outputs; expected random nonces")
	}

	// Caller-owned slices must remain untouched.
	if !bytes.Equal(kek, kekOrig) || !bytes.Equal(dek, dekOrig) {
		t.Fatalf("WrapDEK mutated caller-owned kek or dek")
	}

	got, err := UnwrapDEK(kek, enc1, fileID)
	if err != nil {
		t.Fatalf("UnwrapDEK failed: %v", err)
	}
	if !bytes.Equal(got, dek) {
		t.Fatalf("unwrapped DEK mismatch")
	}
	if !bytes.Equal(kek, kekOrig) {
		t.Fatalf("UnwrapDEK mutated caller-owned kek")
	}
}

func TestWrapAndUnwrapDEKErrors(t *testing.T) {
	t.Parallel()

	kek := bytes.Repeat([]byte{0x3c}, DEKSize)
	dek := bytes.Repeat([]byte{0x4d}, DEKSize)
	fileID := uuid.MustParse("01933e2b-9a8d-7c00-8000-000000000201")
	otherFileID := uuid.MustParse("01933e2b-9a8d-7c00-8000-000000000202")

	for _, badLen := range []int{0, 16, 31, 33} {
		bad := bytes.Repeat([]byte{0x01}, badLen)
		if _, err := WrapDEK(bad, dek, fileID); !errors.Is(err, domain.ErrInvalidInput) {
			t.Fatalf("WrapDEK(kek len=%d) error = %v, want domain.ErrInvalidInput", badLen, err)
		}
		if _, err := WrapDEK(kek, bad, fileID); !errors.Is(err, domain.ErrInvalidInput) {
			t.Fatalf("WrapDEK(dek len=%d) error = %v, want domain.ErrInvalidInput", badLen, err)
		}
		if _, err := UnwrapDEK(bad, bytes.Repeat([]byte{0x01}, 60), fileID); !errors.Is(err, domain.ErrInvalidInput) {
			t.Fatalf("UnwrapDEK(kek len=%d) error = %v, want domain.ErrInvalidInput", badLen, err)
		}
	}

	enc, err := WrapDEK(kek, dek, fileID)
	if err != nil {
		t.Fatalf("WrapDEK failed: %v", err)
	}

	// Wrong KEK.
	wrongKEK := bytes.Clone(kek)
	wrongKEK[0] ^= 0x01
	if _, err := UnwrapDEK(wrongKEK, enc, fileID); !errors.Is(err, domain.ErrCorrupted) {
		t.Fatalf("UnwrapDEK(wrong KEK) error = %v, want domain.ErrCorrupted", err)
	}

	// Wrong fileID (AAD mismatch).
	if _, err := UnwrapDEK(kek, enc, otherFileID); !errors.Is(err, domain.ErrCorrupted) {
		t.Fatalf("UnwrapDEK(wrong fileID) error = %v, want domain.ErrCorrupted", err)
	}

	// Bit flip in nonce, body, and tag.
	for _, idx := range []int{0, 12, len(enc) - 1} {
		tampered := bytes.Clone(enc)
		tampered[idx] ^= 0x80
		if _, err := UnwrapDEK(kek, tampered, fileID); !errors.Is(err, domain.ErrCorrupted) {
			t.Fatalf("UnwrapDEK(tampered byte %d) error = %v, want domain.ErrCorrupted", idx, err)
		}
	}

	// Truncated or malformed length wrapped DEK.
	for _, length := range []int{0, 12, 27, 59} {
		if _, err := UnwrapDEK(kek, enc[:length], fileID); !errors.Is(err, domain.ErrCorrupted) {
			t.Fatalf("UnwrapDEK(len=%d) error = %v, want domain.ErrCorrupted", length, err)
		}
	}
	extra := append(bytes.Clone(enc), 0x00)
	if _, err := UnwrapDEK(kek, extra, fileID); !errors.Is(err, domain.ErrCorrupted) {
		t.Fatalf("UnwrapDEK(len=61) error = %v, want domain.ErrCorrupted", err)
	}
}

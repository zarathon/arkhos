package crypto

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/zarathon/arkhos/internal/domain"
)

func TestCalculateChunkRange(t *testing.T) {
	t.Parallel()

	const chunkPlain = DefaultChunkSize // 4,194,304
	const chunkCipher = chunkPlain + GCMTagSize // 4,194,320
	const total10MB = 10 * 1024 * 1024 // 10,485,760 (chunks: 4MB, 4MB, 2MB)

	t.Run("within chunk 0", func(t *testing.T) {
		cr, err := CalculateChunkRange(total10MB, chunkPlain, 100, 500)
		if err != nil {
			t.Fatalf("CalculateChunkRange failed: %v", err)
		}
		if cr.FirstChunk != 0 || cr.LastChunk != 0 || cr.TotalChunks != 3 {
			t.Fatalf("unexpected chunk indices: %+v", cr)
		}
		if cr.CipherOffset != 0 || cr.CipherLength != chunkCipher {
			t.Fatalf("unexpected cipher range: offset=%d len=%d", cr.CipherOffset, cr.CipherLength)
		}
		if cr.FirstChunkSkip != 100 || cr.PlaintextLength != 401 {
			t.Fatalf("unexpected skip/len: skip=%d len=%d", cr.FirstChunkSkip, cr.PlaintextLength)
		}
	})

	t.Run("crossing chunk 0 to chunk 1 boundary", func(t *testing.T) {
		cr, err := CalculateChunkRange(total10MB, chunkPlain, 4194000, 4195000)
		if err != nil {
			t.Fatalf("CalculateChunkRange failed: %v", err)
		}
		if cr.FirstChunk != 0 || cr.LastChunk != 1 || cr.TotalChunks != 3 {
			t.Fatalf("unexpected chunk indices: %+v", cr)
		}
		if cr.CipherOffset != 0 || cr.CipherLength != 2*chunkCipher {
			t.Fatalf("unexpected cipher range: offset=%d len=%d", cr.CipherOffset, cr.CipherLength)
		}
		if cr.FirstChunkSkip != 4194000 || cr.PlaintextLength != 1001 {
			t.Fatalf("unexpected skip/len: skip=%d len=%d", cr.FirstChunkSkip, cr.PlaintextLength)
		}
	})

	t.Run("up to last byte of final partial chunk", func(t *testing.T) {
		cr, err := CalculateChunkRange(total10MB, chunkPlain, 10000000, total10MB-1)
		if err != nil {
			t.Fatalf("CalculateChunkRange failed: %v", err)
		}
		if cr.FirstChunk != 2 || cr.LastChunk != 2 || cr.TotalChunks != 3 {
			t.Fatalf("unexpected chunk indices: %+v", cr)
		}
		wantOffset := int64(2 * chunkCipher)
		wantLen := int64(2*1024*1024 + GCMTagSize)
		if cr.CipherOffset != wantOffset || cr.CipherLength != wantLen {
			t.Fatalf("cipher offset/len = (%d, %d), want (%d, %d)", cr.CipherOffset, cr.CipherLength, wantOffset, wantLen)
		}
		if cr.FirstChunkSkip != 10000000-2*chunkPlain || cr.PlaintextLength != total10MB-10000000 {
			t.Fatalf("unexpected skip/len: %+v", cr)
		}
	})

	t.Run("invalid and out-of-bounds ranges", func(t *testing.T) {
		invalidCases := []struct {
			name      string
			totalSize int64
			chunkSize int
			start     int64
			end       int64
		}{
			{"zero total size", 0, chunkPlain, 0, 0},
			{"negative total size", -10, chunkPlain, 0, 0},
			{"zero chunk size", 100, 0, 0, 10},
			{"negative start", 100, chunkPlain, -1, 10},
			{"start greater than end", 100, chunkPlain, 50, 49},
			{"end equals total size", 100, chunkPlain, 0, 100},
			{"start equals total size", 100, chunkPlain, 100, 100},
		}
		for _, tc := range invalidCases {
			if _, err := CalculateChunkRange(tc.totalSize, tc.chunkSize, tc.start, tc.end); !errors.Is(err, domain.ErrInvalidInput) {
				t.Fatalf("%s: expected domain.ErrInvalidInput, got %v", tc.name, err)
			}
		}
	})
}

func TestDecryptRangeStream_10MB_Scenarios(t *testing.T) {
	t.Parallel()

	const total10MB = 10 * 1024 * 1024 // 10,485,760 bytes (3 chunks: 4MB, 4MB, 2MB)
	payload := deterministicPayload(total10MB)
	dek := bytes.Repeat([]byte{0x33}, DEKSize)
	noncePrefix := bytes.Repeat([]byte{0x44}, NoncePrefixSize)
	fileID := uuid.MustParse("01933e2b-9a8d-7c00-8000-000000000701")

	var cipherBuf bytes.Buffer
	res, err := EncryptStream(context.Background(), bytes.NewReader(payload), &cipherBuf, fileID, dek, noncePrefix, DefaultChunkSize)
	if err != nil {
		t.Fatalf("EncryptStream 10MB failed: %v", err)
	}
	if res.ChunkCount != 3 {
		t.Fatalf("expected 3 chunks, got %d", res.ChunkCount)
	}
	cipherBytes := cipherBuf.Bytes()

	cases := []struct {
		name  string
		start int64
		end   int64
	}{
		{"within chunk 0 (100..500)", 100, 500},
		{"single first byte (0..0)", 0, 0},
		{"exact chunk 0 boundary byte (4194303..4194303)", DefaultChunkSize - 1, DefaultChunkSize - 1},
		{"exact first byte of chunk 1 (4194304..4194304)", DefaultChunkSize, DefaultChunkSize},
		{"crossing chunk 0->1 boundary (4194000..4195000)", 4194000, 4195000},
		{"crossing chunk 0->2 all three chunks (4194300..8388615)", 4194300, 8388615},
		{"up to last byte of final chunk (10000000..10485759)", 10000000, total10MB - 1},
		{"single last byte of file", total10MB - 1, total10MB - 1},
		{"open-equivalent range from chunk 2 start (8388608..end)", 2 * DefaultChunkSize, total10MB - 1},
		{"full-file range (0..end)", 0, total10MB - 1},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			cr, err := CalculateChunkRange(total10MB, DefaultChunkSize, tc.start, tc.end)
			if err != nil {
				t.Fatalf("CalculateChunkRange failed: %v", err)
			}

			slicedCipher := cipherBytes[cr.CipherOffset : cr.CipherOffset+cr.CipherLength]
			var out bytes.Buffer
			err = DecryptRangeStream(
				context.Background(),
				bytes.NewReader(slicedCipher),
				&out,
				fileID,
				dek,
				noncePrefix,
				DefaultChunkSize,
				total10MB,
				tc.start,
				tc.end,
			)
			if err != nil {
				t.Fatalf("DecryptRangeStream failed: %v", err)
			}

			wantSlice := payload[tc.start : tc.end+1]
			if int64(out.Len()) != cr.PlaintextLength || !bytes.Equal(out.Bytes(), wantSlice) {
				t.Fatalf("decrypted slice mismatch: got %d bytes, want %d bytes", out.Len(), len(wantSlice))
			}
		})
	}
}

func TestDecryptRangeStream_TamperedAndTruncatedRejection(t *testing.T) {
	t.Parallel()

	const chunkSize = 64
	const totalSize = chunkSize*2 + 20 // 3 chunks: 64B, 64B, 20B
	payload := deterministicPayload(totalSize)
	dek := bytes.Repeat([]byte{0x71}, DEKSize)
	noncePrefix := bytes.Repeat([]byte{0x72}, NoncePrefixSize)
	fileID := uuid.MustParse("01933e2b-9a8d-7c00-8000-000000000702")

	var cipherBuf bytes.Buffer
	if _, err := EncryptStream(context.Background(), bytes.NewReader(payload), &cipherBuf, fileID, dek, noncePrefix, chunkSize); err != nil {
		t.Fatalf("EncryptStream failed: %v", err)
	}
	cipherBytes := cipherBuf.Bytes()

	cr, err := CalculateChunkRange(totalSize, chunkSize, 70, 120) // inside chunk 1
	if err != nil {
		t.Fatalf("CalculateChunkRange failed: %v", err)
	}
	chunk1Cipher := bytes.Clone(cipherBytes[cr.CipherOffset : cr.CipherOffset+cr.CipherLength])

	t.Run("tampered byte in target chunk", func(t *testing.T) {
		tampered := bytes.Clone(chunk1Cipher)
		tampered[5] ^= 0x01
		var out bytes.Buffer
		err := DecryptRangeStream(context.Background(), bytes.NewReader(tampered), &out, fileID, dek, noncePrefix, chunkSize, totalSize, 70, 120)
		if !errors.Is(err, domain.ErrCorrupted) {
			t.Fatalf("expected domain.ErrCorrupted on tampered chunk, got %v", err)
		}
		if out.Len() != 0 {
			t.Fatalf("expected 0 bytes written on tampered single chunk, got %d", out.Len())
		}
	})

	t.Run("wrong chunk substituted at offset (chunk 0 passed for chunk 1)", func(t *testing.T) {
		chunk0Cipher := cipherBytes[:chunkSize+GCMTagSize]
		var out bytes.Buffer
		err := DecryptRangeStream(context.Background(), bytes.NewReader(chunk0Cipher), &out, fileID, dek, noncePrefix, chunkSize, totalSize, 70, 120)
		if !errors.Is(err, domain.ErrCorrupted) {
			t.Fatalf("expected domain.ErrCorrupted on substituted chunk index, got %v", err)
		}
	})

	t.Run("truncated ciphertext stream", func(t *testing.T) {
		var out bytes.Buffer
		err := DecryptRangeStream(context.Background(), bytes.NewReader(chunk1Cipher[:len(chunk1Cipher)-3]), &out, fileID, dek, noncePrefix, chunkSize, totalSize, 70, 120)
		if !errors.Is(err, domain.ErrCorrupted) {
			t.Fatalf("expected domain.ErrCorrupted on truncated chunk stream, got %v", err)
		}
	})
}

package crypto

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"runtime"
	"testing"

	"github.com/google/uuid"

	"github.com/zarathon/arkhos/internal/domain"
)

type trickleReader struct {
	data    []byte
	offset  int
	maxRead int
}

func (r *trickleReader) Read(p []byte) (int, error) {
	if r.offset >= len(r.data) {
		return 0, io.EOF
	}
	n := len(p)
	if r.maxRead > 0 && n > r.maxRead {
		n = r.maxRead
	}
	rem := len(r.data) - r.offset
	if n > rem {
		n = rem
	}
	copy(p, r.data[r.offset:r.offset+n])
	r.offset += n
	return n, nil
}

type singleReadEOFReader struct {
	data []byte
	done bool
}

func (r *singleReadEOFReader) Read(p []byte) (int, error) {
	if r.done {
		return 0, io.EOF
	}
	n := copy(p, r.data)
	r.data = r.data[n:]
	if len(r.data) == 0 {
		r.done = true
		return n, io.EOF
	}
	return n, nil
}

type noProgressReader struct {
	calls int
}

func (r *noProgressReader) Read(p []byte) (int, error) {
	r.calls++
	return 0, nil
}

type cancelAfterNReadsReader struct {
	data       []byte
	offset     int
	reads      int
	cancelAt   int
	cancelFunc context.CancelFunc
}

func (r *cancelAfterNReadsReader) Read(p []byte) (int, error) {
	r.reads++
	if r.reads == r.cancelAt {
		r.cancelFunc()
	}
	if r.offset >= len(r.data) {
		return 0, io.EOF
	}
	n := copy(p, r.data[r.offset:])
	if n > 16 {
		n = 16
		copy(p, r.data[r.offset:r.offset+n])
	}
	r.offset += n
	return n, nil
}

type errWriter struct {
	failAfter int
	written   int
	err       error
}

func (w *errWriter) Write(p []byte) (int, error) {
	if w.written >= w.failAfter {
		return 0, w.err
	}
	w.written += len(p)
	return len(p), nil
}

func deterministicPayload(size int) []byte {
	buf := make([]byte, size)
	for i := range buf {
		buf[i] = byte((i*31 + 7) % 251)
	}
	return buf
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func TestStreamEncryptDecryptMatrix(t *testing.T) {
	t.Parallel()

	dek := bytes.Repeat([]byte{0x55}, DEKSize)
	noncePrefix := bytes.Repeat([]byte{0x77}, NoncePrefixSize)
	fileID := uuid.MustParse("01933e2b-9a8d-7c00-8000-000000000301")

	cases := []struct {
		name           string
		payload        []byte
		chunkSize      int
		wantChunks     int64
		wantStoredSize int64
		wantMIME       string
	}{
		{
			name:           "0B empty payload",
			payload:        nil,
			chunkSize:      DefaultChunkSize,
			wantChunks:     1,
			wantStoredSize: 16,
			wantMIME:       "application/octet-stream",
		},
		{
			name:           "1B payload",
			payload:        []byte{0x00},
			chunkSize:      DefaultChunkSize,
			wantChunks:     1,
			wantStoredSize: 1 + 16,
			wantMIME:       "application/octet-stream",
		},
		{
			name:           "1KB payload",
			payload:        deterministicPayload(1024),
			chunkSize:      DefaultChunkSize,
			wantChunks:     1,
			wantStoredSize: 1024 + 16,
			wantMIME:       "application/octet-stream",
		},
		{
			name:           "exact 4MB single chunk",
			payload:        deterministicPayload(DefaultChunkSize),
			chunkSize:      DefaultChunkSize,
			wantChunks:     1,
			wantStoredSize: DefaultChunkSize + 16,
			wantMIME:       "application/octet-stream",
		},
		{
			name:           "4MB + 1B two chunks",
			payload:        deterministicPayload(DefaultChunkSize + 1),
			chunkSize:      DefaultChunkSize,
			wantChunks:     2,
			wantStoredSize: int64(DefaultChunkSize+1) + 2*16,
			wantMIME:       "application/octet-stream",
		},
		{
			name:           "10.5MB three chunks",
			payload:        deterministicPayload(10*1024*1024 + 512*1024),
			chunkSize:      DefaultChunkSize,
			wantChunks:     3,
			wantStoredSize: int64(10*1024*1024+512*1024) + 3*16,
			wantMIME:       "application/octet-stream",
		},
		{
			name:           "exact small chunk multiple (2 * 64B)",
			payload:        deterministicPayload(128),
			chunkSize:      64,
			wantChunks:     2,
			wantStoredSize: 128 + 2*16,
			wantMIME:       "application/octet-stream",
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			dekCopy := bytes.Clone(dek)
			npCopy := bytes.Clone(noncePrefix)
			var cipherBuf bytes.Buffer

			res, err := EncryptStream(context.Background(), bytes.NewReader(tc.payload), &cipherBuf, fileID, dekCopy, npCopy, tc.chunkSize)
			if err != nil {
				t.Fatalf("EncryptStream failed: %v", err)
			}

			// Caller-owned keys must not be mutated.
			if !bytes.Equal(dekCopy, dek) || !bytes.Equal(npCopy, noncePrefix) {
				t.Fatalf("EncryptStream mutated caller dek or noncePrefix")
			}

			if res.PlaintextSize != int64(len(tc.payload)) {
				t.Fatalf("PlaintextSize = %d, want %d", res.PlaintextSize, len(tc.payload))
			}
			if res.EncryptedSize != tc.wantStoredSize || int64(cipherBuf.Len()) != tc.wantStoredSize {
				t.Fatalf("EncryptedSize = %d (buf %d), want %d", res.EncryptedSize, cipherBuf.Len(), tc.wantStoredSize)
			}
			if res.ChunkCount != tc.wantChunks {
				t.Fatalf("ChunkCount = %d, want %d", res.ChunkCount, tc.wantChunks)
			}
			if res.SHA256Hex != sha256Hex(tc.payload) {
				t.Fatalf("SHA256Hex = %q, want %q", res.SHA256Hex, sha256Hex(tc.payload))
			}
			if res.MIMEType != tc.wantMIME {
				t.Fatalf("MIMEType = %q, want %q", res.MIMEType, tc.wantMIME)
			}

			var plainOut bytes.Buffer
			if err := DecryptStream(context.Background(), bytes.NewReader(cipherBuf.Bytes()), &plainOut, fileID, dekCopy, npCopy, tc.chunkSize); err != nil {
				t.Fatalf("DecryptStream failed: %v", err)
			}
			if !bytes.Equal(dekCopy, dek) || !bytes.Equal(npCopy, noncePrefix) {
				t.Fatalf("DecryptStream mutated caller dek or noncePrefix")
			}
			if !bytes.Equal(plainOut.Bytes(), tc.payload) {
				t.Fatalf("decrypted payload mismatch (got %d bytes, want %d bytes)", plainOut.Len(), len(tc.payload))
			}
		})
	}
}

func TestStreamFragmentedAndPipeReaders(t *testing.T) {
	t.Parallel()

	dek := bytes.Repeat([]byte{0x61}, DEKSize)
	noncePrefix := bytes.Repeat([]byte{0x62}, NoncePrefixSize)
	fileID := uuid.New()
	chunkSize := 64

	t.Run("trickle 1-byte reads produce chunk-aligned output", func(t *testing.T) {
		t.Parallel()

		payload := deterministicPayload(chunkSize*2 + 7)
		var cipherBuf bytes.Buffer
		res, err := EncryptStream(context.Background(), &trickleReader{data: payload, maxRead: 1}, &cipherBuf, fileID, dek, noncePrefix, chunkSize)
		if err != nil {
			t.Fatalf("EncryptStream trickle failed: %v", err)
		}
		if res.ChunkCount != 3 || res.EncryptedSize != int64(len(payload)+3*GCMTagSize) {
			t.Fatalf("unexpected chunk alignment: ChunkCount=%d EncryptedSize=%d", res.ChunkCount, res.EncryptedSize)
		}

		var plainOut bytes.Buffer
		if err := DecryptStream(context.Background(), &trickleReader{data: cipherBuf.Bytes(), maxRead: 3}, &plainOut, fileID, dek, noncePrefix, chunkSize); err != nil {
			t.Fatalf("DecryptStream trickle failed: %v", err)
		}
		if !bytes.Equal(plainOut.Bytes(), payload) {
			t.Fatalf("trickle round-trip payload mismatch")
		}
	})

	t.Run("single-read returning (chunkSize, io.EOF)", func(t *testing.T) {
		t.Parallel()

		payload := deterministicPayload(chunkSize)
		var cipherBuf bytes.Buffer
		res, err := EncryptStream(context.Background(), &singleReadEOFReader{data: payload}, &cipherBuf, fileID, dek, noncePrefix, chunkSize)
		if err != nil {
			t.Fatalf("EncryptStream singleReadEOF failed: %v", err)
		}
		if res.ChunkCount != 1 || res.EncryptedSize != int64(chunkSize+GCMTagSize) {
			t.Fatalf("unexpected result: %+v", res)
		}

		var plainOut bytes.Buffer
		if err := DecryptStream(context.Background(), &singleReadEOFReader{data: cipherBuf.Bytes()}, &plainOut, fileID, dek, noncePrefix, chunkSize); err != nil {
			t.Fatalf("DecryptStream singleReadEOF failed: %v", err)
		}
		if !bytes.Equal(plainOut.Bytes(), payload) {
			t.Fatalf("singleReadEOF round-trip mismatch")
		}
	})

	t.Run("io.Pipe unknown-length streaming", func(t *testing.T) {
		t.Parallel()

		payload := deterministicPayload(chunkSize*3 + 19)
		pr, pw := io.Pipe()
		go func() {
			defer pw.Close()
			for off := 0; off < len(payload); off += 11 {
				end := off + 11
				if end > len(payload) {
					end = len(payload)
				}
				if _, err := pw.Write(payload[off:end]); err != nil {
					return
				}
			}
		}()

		var cipherBuf bytes.Buffer
		res, err := EncryptStream(context.Background(), pr, &cipherBuf, fileID, dek, noncePrefix, chunkSize)
		if err != nil {
			t.Fatalf("EncryptStream io.Pipe failed: %v", err)
		}
		if res.ChunkCount != 4 {
			t.Fatalf("ChunkCount = %d, want 4", res.ChunkCount)
		}

		dpr, dpw := io.Pipe()
		go func() {
			defer dpw.Close()
			raw := cipherBuf.Bytes()
			for off := 0; off < len(raw); off += 13 {
				end := off + 13
				if end > len(raw) {
					end = len(raw)
				}
				if _, err := dpw.Write(raw[off:end]); err != nil {
					return
				}
			}
		}()

		var plainOut bytes.Buffer
		if err := DecryptStream(context.Background(), dpr, &plainOut, fileID, dek, noncePrefix, chunkSize); err != nil {
			t.Fatalf("DecryptStream io.Pipe failed: %v", err)
		}
		if !bytes.Equal(plainOut.Bytes(), payload) {
			t.Fatalf("io.Pipe round-trip mismatch")
		}
	})
}

func TestStreamMIMEDetection(t *testing.T) {
	t.Parallel()

	dek := bytes.Repeat([]byte{0x81}, DEKSize)
	noncePrefix := bytes.Repeat([]byte{0x82}, NoncePrefixSize)
	fileID := uuid.New()

	pngHeader := []byte{0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D}
	pdfHeader := []byte("%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
	plainText := []byte("hello arkhos plaintext document\n")
	// Text after 512 bytes must not affect detection of first 512 bytes (binary zeros first).
	binaryPrefixLong := append(make([]byte, 512), []byte("<html><body>later</body></html>")...)

	cases := []struct {
		name      string
		payload   []byte
		chunkSize int
		wantMIME  string
	}{
		{name: "0B override", payload: nil, chunkSize: 64, wantMIME: "application/octet-stream"},
		{name: "PNG magic bytes", payload: pngHeader, chunkSize: 64, wantMIME: "image/png"},
		{name: "PDF magic bytes", payload: pdfHeader, chunkSize: 64, wantMIME: "application/pdf"},
		{name: "UTF-8 text", payload: plainText, chunkSize: 16, wantMIME: "text/plain; charset=utf-8"},
		{name: "512-byte sniff cap", payload: binaryPrefixLong, chunkSize: 64, wantMIME: "application/octet-stream"},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var cipherBuf bytes.Buffer
			res, err := EncryptStream(context.Background(), bytes.NewReader(tc.payload), &cipherBuf, fileID, dek, noncePrefix, tc.chunkSize)
			if err != nil {
				t.Fatalf("EncryptStream failed: %v", err)
			}
			if res.MIMEType != tc.wantMIME {
				t.Fatalf("MIMEType = %q, want %q", res.MIMEType, tc.wantMIME)
			}
		})
	}
}

func TestDecryptStreamSecurityRejections(t *testing.T) {
	t.Parallel()

	dek := bytes.Repeat([]byte{0x91}, DEKSize)
	noncePrefix := bytes.Repeat([]byte{0x92}, NoncePrefixSize)
	fileID := uuid.MustParse("01933e2b-9a8d-7c00-8000-000000000401")
	otherFileID := uuid.MustParse("01933e2b-9a8d-7c00-8000-000000000402")
	chunkSize := 64
	cipherChunkSize := chunkSize + GCMTagSize

	// 3-chunk payload (exact 2 full chunks + 10B final chunk).
	payload := deterministicPayload(chunkSize*2 + 10)
	var cipherBuf bytes.Buffer
	if _, err := EncryptStream(context.Background(), bytes.NewReader(payload), &cipherBuf, fileID, dek, noncePrefix, chunkSize); err != nil {
		t.Fatalf("EncryptStream failed: %v", err)
	}
	validCipher := cipherBuf.Bytes()

	t.Run("0B ciphertext", func(t *testing.T) {
		t.Parallel()
		var out bytes.Buffer
		err := DecryptStream(context.Background(), bytes.NewReader(nil), &out, fileID, dek, noncePrefix, chunkSize)
		if !errors.Is(err, domain.ErrCorrupted) {
			t.Fatalf("DecryptStream(0B) error = %v, want domain.ErrCorrupted", err)
		}
	})

	t.Run("sub-16B ciphertext", func(t *testing.T) {
		t.Parallel()
		var out bytes.Buffer
		err := DecryptStream(context.Background(), bytes.NewReader(validCipher[:15]), &out, fileID, dek, noncePrefix, chunkSize)
		if !errors.Is(err, domain.ErrCorrupted) {
			t.Fatalf("DecryptStream(15B) error = %v, want domain.ErrCorrupted", err)
		}
	})

	t.Run("bit flips in chunk 0, 1, and 2", func(t *testing.T) {
		t.Parallel()
		for _, pos := range []int{0, cipherChunkSize + 5, len(validCipher) - 1} {
			tampered := bytes.Clone(validCipher)
			tampered[pos] ^= 0x01
			var out bytes.Buffer
			err := DecryptStream(context.Background(), bytes.NewReader(tampered), &out, fileID, dek, noncePrefix, chunkSize)
			if !errors.Is(err, domain.ErrCorrupted) {
				t.Fatalf("DecryptStream(bit flip at %d) error = %v, want domain.ErrCorrupted", pos, err)
			}
		}
	})

	t.Run("reordered chunks 0 and 1", func(t *testing.T) {
		t.Parallel()
		reordered := bytes.Clone(validCipher)
		copy(reordered[:cipherChunkSize], validCipher[cipherChunkSize:2*cipherChunkSize])
		copy(reordered[cipherChunkSize:2*cipherChunkSize], validCipher[:cipherChunkSize])
		var out bytes.Buffer
		err := DecryptStream(context.Background(), bytes.NewReader(reordered), &out, fileID, dek, noncePrefix, chunkSize)
		if !errors.Is(err, domain.ErrCorrupted) {
			t.Fatalf("DecryptStream(reordered) error = %v, want domain.ErrCorrupted", err)
		}
		if out.Len() != 0 {
			t.Fatalf("reordered chunk 0 leaked %d plaintext bytes", out.Len())
		}
	})

	t.Run("boundary truncation missing final_flag 0x01", func(t *testing.T) {
		t.Parallel()
		truncated := validCipher[:2*cipherChunkSize]
		var out bytes.Buffer
		err := DecryptStream(context.Background(), bytes.NewReader(truncated), &out, fileID, dek, noncePrefix, chunkSize)
		if !errors.Is(err, domain.ErrCorrupted) {
			t.Fatalf("DecryptStream(boundary truncated) error = %v, want domain.ErrCorrupted", err)
		}
		// Chunk 0 succeeded, chunk 1 failed before writing its plaintext.
		if out.Len() > chunkSize {
			t.Fatalf("truncated chunk 1 leaked plaintext: wrote %d bytes", out.Len())
		}
	})

	t.Run("mid-chunk truncation", func(t *testing.T) {
		t.Parallel()
		truncated := validCipher[:len(validCipher)-5]
		var out bytes.Buffer
		err := DecryptStream(context.Background(), bytes.NewReader(truncated), &out, fileID, dek, noncePrefix, chunkSize)
		if !errors.Is(err, domain.ErrCorrupted) {
			t.Fatalf("DecryptStream(mid-chunk truncated) error = %v, want domain.ErrCorrupted", err)
		}
	})

	t.Run("trailing garbage after partial final chunk", func(t *testing.T) {
		t.Parallel()
		withTrailing := append(bytes.Clone(validCipher), 0xde, 0xad, 0xbe, 0xef)
		var out bytes.Buffer
		err := DecryptStream(context.Background(), bytes.NewReader(withTrailing), &out, fileID, dek, noncePrefix, chunkSize)
		if !errors.Is(err, domain.ErrCorrupted) {
			t.Fatalf("DecryptStream(trailing bytes partial) error = %v, want domain.ErrCorrupted", err)
		}
	})

	t.Run("trailing garbage after full-chunk final chunk", func(t *testing.T) {
		t.Parallel()
		exactPayload := deterministicPayload(chunkSize)
		var exactCipher bytes.Buffer
		if _, err := EncryptStream(context.Background(), bytes.NewReader(exactPayload), &exactCipher, fileID, dek, noncePrefix, chunkSize); err != nil {
			t.Fatalf("EncryptStream exact failed: %v", err)
		}
		withTrailing := append(bytes.Clone(exactCipher.Bytes()), 0x01)
		var out bytes.Buffer
		err := DecryptStream(context.Background(), bytes.NewReader(withTrailing), &out, fileID, dek, noncePrefix, chunkSize)
		if !errors.Is(err, domain.ErrCorrupted) {
			t.Fatalf("DecryptStream(trailing byte after full chunk) error = %v, want domain.ErrCorrupted", err)
		}
		if out.Len() != 0 {
			t.Fatalf("trailing byte leaked %d bytes of plaintext", out.Len())
		}
	})

	t.Run("wrong fileID, dek, noncePrefix, chunkSize", func(t *testing.T) {
		t.Parallel()
		var out bytes.Buffer
		if err := DecryptStream(context.Background(), bytes.NewReader(validCipher), &out, otherFileID, dek, noncePrefix, chunkSize); !errors.Is(err, domain.ErrCorrupted) {
			t.Fatalf("wrong fileID error = %v, want domain.ErrCorrupted", err)
		}

		wrongDEK := bytes.Clone(dek)
		wrongDEK[0] ^= 0x01
		out.Reset()
		if err := DecryptStream(context.Background(), bytes.NewReader(validCipher), &out, fileID, wrongDEK, noncePrefix, chunkSize); !errors.Is(err, domain.ErrCorrupted) {
			t.Fatalf("wrong DEK error = %v, want domain.ErrCorrupted", err)
		}

		wrongNP := bytes.Clone(noncePrefix)
		wrongNP[0] ^= 0x01
		out.Reset()
		if err := DecryptStream(context.Background(), bytes.NewReader(validCipher), &out, fileID, dek, wrongNP, chunkSize); !errors.Is(err, domain.ErrCorrupted) {
			t.Fatalf("wrong noncePrefix error = %v, want domain.ErrCorrupted", err)
		}

		out.Reset()
		if err := DecryptStream(context.Background(), bytes.NewReader(validCipher), &out, fileID, dek, noncePrefix, chunkSize/2); !errors.Is(err, domain.ErrCorrupted) {
			t.Fatalf("wrong chunkSize error = %v, want domain.ErrCorrupted", err)
		}
	})
}

func TestStreamInputValidationAndCancellation(t *testing.T) {
	t.Parallel()

	dek := bytes.Repeat([]byte{0x44}, DEKSize)
	noncePrefix := bytes.Repeat([]byte{0x45}, NoncePrefixSize)
	fileID := uuid.New()
	var dst bytes.Buffer

	// Invalid inputs for EncryptStream and DecryptStream.
	if _, err := EncryptStream(nil, bytes.NewReader(nil), &dst, fileID, dek, noncePrefix, 64); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("EncryptStream(nil ctx) = %v, want ErrInvalidInput", err)
	}
	if _, err := EncryptStream(context.Background(), nil, &dst, fileID, dek, noncePrefix, 64); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("EncryptStream(nil src) = %v, want ErrInvalidInput", err)
	}
	if _, err := EncryptStream(context.Background(), bytes.NewReader(nil), nil, fileID, dek, noncePrefix, 64); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("EncryptStream(nil dst) = %v, want ErrInvalidInput", err)
	}
	if _, err := EncryptStream(context.Background(), bytes.NewReader(nil), &dst, fileID, dek[:16], noncePrefix, 64); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("EncryptStream(short dek) = %v, want ErrInvalidInput", err)
	}
	if _, err := EncryptStream(context.Background(), bytes.NewReader(nil), &dst, fileID, dek, noncePrefix[:6], 64); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("EncryptStream(short noncePrefix) = %v, want ErrInvalidInput", err)
	}
	if _, err := EncryptStream(context.Background(), bytes.NewReader(nil), &dst, fileID, dek, noncePrefix, 0); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("EncryptStream(chunkSize=0) = %v, want ErrInvalidInput", err)
	}

	if err := DecryptStream(nil, bytes.NewReader(nil), &dst, fileID, dek, noncePrefix, 64); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("DecryptStream(nil ctx) = %v, want ErrInvalidInput", err)
	}
	if err := DecryptStream(context.Background(), nil, &dst, fileID, dek, noncePrefix, 64); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("DecryptStream(nil src) = %v, want ErrInvalidInput", err)
	}
	if err := DecryptStream(context.Background(), bytes.NewReader(nil), nil, fileID, dek, noncePrefix, 64); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("DecryptStream(nil dst) = %v, want ErrInvalidInput", err)
	}
	if err := DecryptStream(context.Background(), bytes.NewReader(nil), &dst, fileID, dek[:31], noncePrefix, 64); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("DecryptStream(short dek) = %v, want ErrInvalidInput", err)
	}
	if err := DecryptStream(context.Background(), bytes.NewReader(nil), &dst, fileID, dek, noncePrefix[:8-2], 64); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("DecryptStream(short noncePrefix) = %v, want ErrInvalidInput", err)
	}
	if err := DecryptStream(context.Background(), bytes.NewReader(nil), &dst, fileID, dek, noncePrefix, -1); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("DecryptStream(chunkSize=-1) = %v, want ErrInvalidInput", err)
	}

	// Pre-canceled context.
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := EncryptStream(canceledCtx, bytes.NewReader([]byte("abc")), &dst, fileID, dek, noncePrefix, 64); !errors.Is(err, context.Canceled) {
		t.Fatalf("EncryptStream(canceled ctx) = %v, want context.Canceled", err)
	}
	if err := DecryptStream(canceledCtx, bytes.NewReader([]byte("abc")), &dst, fileID, dek, noncePrefix, 64); !errors.Is(err, context.Canceled) {
		t.Fatalf("DecryptStream(canceled ctx) = %v, want context.Canceled", err)
	}

	// Mid-stream context cancellation.
	midCtx, midCancel := context.WithCancel(context.Background())
	r := &cancelAfterNReadsReader{data: deterministicPayload(256), cancelAt: 3, cancelFunc: midCancel}
	if _, err := EncryptStream(midCtx, r, &dst, fileID, dek, noncePrefix, 32); !errors.Is(err, context.Canceled) {
		t.Fatalf("EncryptStream(mid-stream cancel) = %v, want context.Canceled", err)
	}

	// ErrNoProgress on stuck reader returning (0, nil).
	if _, err := EncryptStream(context.Background(), &noProgressReader{}, &dst, fileID, dek, noncePrefix, 64); !errors.Is(err, io.ErrNoProgress) {
		t.Fatalf("EncryptStream(noProgressReader) = %v, want io.ErrNoProgress", err)
	}

	// Writer error propagation.
	sentinelWriteErr := errors.New("disk full")
	if _, err := EncryptStream(context.Background(), bytes.NewReader(deterministicPayload(64)), &errWriter{failAfter: 0, err: sentinelWriteErr}, fileID, dek, noncePrefix, 64); !errors.Is(err, sentinelWriteErr) {
		t.Fatalf("EncryptStream(errWriter) = %v, want sentinelWriteErr", err)
	}
}

type repeatingByteReader struct {
	remaining int64
	pattern   byte
}

func (r *repeatingByteReader) Read(p []byte) (int, error) {
	if r.remaining <= 0 {
		return 0, io.EOF
	}
	n := len(p)
	if int64(n) > r.remaining {
		n = int(r.remaining)
	}
	for i := 0; i < n; i++ {
		p[i] = r.pattern
	}
	r.remaining -= int64(n)
	return n, nil
}

type countingDiscardWriter struct {
	written int64
}

func (w *countingDiscardWriter) Write(p []byte) (int, error) {
	w.written += int64(len(p))
	return len(p), nil
}

func TestStreamConstantMemoryO1(t *testing.T) {
	const totalPlainBytes = int64(16 * DefaultChunkSize) // 64 MB

	dek := bytes.Repeat([]byte{0xa5}, DEKSize)
	noncePrefix := bytes.Repeat([]byte{0x5a}, NoncePrefixSize)
	fileID := uuid.New()

	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)

	pr, pw := io.Pipe()
	encErrCh := make(chan error, 1)
	var encRes *EncryptResult
	go func() {
		defer pw.Close()
		var err error
		encRes, err = EncryptStream(
			context.Background(),
			&repeatingByteReader{remaining: totalPlainBytes, pattern: 0x37},
			pw,
			fileID,
			dek,
			noncePrefix,
			DefaultChunkSize,
		)
		encErrCh <- err
	}()

	var plainOut countingDiscardWriter
	if err := DecryptStream(context.Background(), pr, &plainOut, fileID, dek, noncePrefix, DefaultChunkSize); err != nil {
		t.Fatalf("DecryptStream 64MB O(1) failed: %v", err)
	}
	if err := <-encErrCh; err != nil {
		t.Fatalf("EncryptStream 64MB O(1) failed: %v", err)
	}

	runtime.ReadMemStats(&after)

	if encRes.PlaintextSize != totalPlainBytes || encRes.ChunkCount != 16 {
		t.Fatalf("unexpected EncryptResult: %+v", encRes)
	}
	if plainOut.written != totalPlainBytes {
		t.Fatalf("decrypted byte count = %d, want %d", plainOut.written, totalPlainBytes)
	}

	// Both EncryptStream and DecryptStream reuse fixed ~4 MB buffers; total heap allocations
	// across the 64 MB round-trip must stay well below the payload size.
	totalAllocated := after.TotalAlloc - before.TotalAlloc
	const maxAllowedAlloc = uint64(6 * DefaultChunkSize) // 24 MB
	if totalAllocated > maxAllowedAlloc {
		t.Fatalf("O(1) RAM invariant violated: TotalAlloc=%d bytes for %d-byte stream (max %d)", totalAllocated, totalPlainBytes, maxAllowedAlloc)
	}
}

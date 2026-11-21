package crypto

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"

	"github.com/google/uuid"

	"github.com/zarathon/arkhos/internal/domain"
)

// ChunkRange holds calculated chunk indices and byte offsets for an HTTP Range request
// over a chunked AES-256-GCM encrypted object.
type ChunkRange struct {
	FirstChunk      uint32
	LastChunk       uint32
	TotalChunks     uint32
	CipherOffset    int64
	CipherLength    int64
	FirstChunkSkip  int64
	PlaintextLength int64
}

// CalculateChunkRange computes the encrypted chunk span and ciphertext byte range
// covering the inclusive plaintext byte interval [start, end].
func CalculateChunkRange(totalPlaintextSize int64, chunkSize int, start, end int64) (ChunkRange, error) {
	if chunkSize <= 0 || chunkSize > math.MaxInt-GCMTagSize {
		return ChunkRange{}, fmt.Errorf("crypto: chunk size %d out of range: %w", chunkSize, domain.ErrInvalidInput)
	}
	if totalPlaintextSize <= 0 {
		return ChunkRange{}, fmt.Errorf("crypto: total plaintext size must be positive: %w", domain.ErrInvalidInput)
	}
	if start < 0 || end < start || end >= totalPlaintextSize {
		return ChunkRange{}, fmt.Errorf("crypto: invalid byte range [%d-%d] for size %d: %w", start, end, totalPlaintextSize, domain.ErrInvalidInput)
	}

	chunkPlain := int64(chunkSize)
	chunkCipher := chunkPlain + GCMTagSize

	totalChunks64 := (totalPlaintextSize + chunkPlain - 1) / chunkPlain
	if totalChunks64 > math.MaxUint32 {
		return ChunkRange{}, fmt.Errorf("crypto: total chunk count overflow: %w", domain.ErrInvalidInput)
	}

	firstChunk := uint32(start / chunkPlain)
	lastChunk := uint32(end / chunkPlain)
	totalChunks := uint32(totalChunks64)

	cipherOffset := int64(firstChunk) * chunkCipher

	var cipherEndExclusive int64
	if lastChunk == totalChunks-1 {
		finalChunkPlain := totalPlaintextSize - int64(lastChunk)*chunkPlain
		cipherEndExclusive = int64(lastChunk)*chunkCipher + finalChunkPlain + GCMTagSize
	} else {
		cipherEndExclusive = int64(lastChunk+1) * chunkCipher
	}

	cipherLength := cipherEndExclusive - cipherOffset
	firstChunkSkip := start % chunkPlain
	plaintextLength := end - start + 1

	return ChunkRange{
		FirstChunk:      firstChunk,
		LastChunk:       lastChunk,
		TotalChunks:     totalChunks,
		CipherOffset:    cipherOffset,
		CipherLength:    cipherLength,
		FirstChunkSkip:  firstChunkSkip,
		PlaintextLength: plaintextLength,
	}, nil
}

// DecryptRangeStream authenticates and decrypts only the encrypted chunks covering [start, end]
// from src (positioned atChunkRange.CipherOffset) in O(1) RAM and writes the exact plaintext slice to dst.
func DecryptRangeStream(
	ctx context.Context,
	src io.Reader,
	dst io.Writer,
	fileID uuid.UUID,
	dek, noncePrefix []byte,
	chunkSize int,
	totalPlaintextSize, start, end int64,
) error {
	if err := validateStreamParams(ctx, src, dst, dek, noncePrefix, chunkSize); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	cr, err := CalculateChunkRange(totalPlaintextSize, chunkSize, start, end)
	if err != nil {
		return err
	}

	gcm, err := newGCM(dek)
	if err != nil {
		return err
	}

	chunkPlain := int64(chunkSize)
	cipherBuf := make([]byte, chunkSize+GCMTagSize)
	plainBuf := make([]byte, 0, chunkSize)
	defer func() {
		ZeroBytes(plainBuf[:cap(plainBuf)])
	}()

	var nonce [NonceSize]byte
	copy(nonce[:NoncePrefixSize], noncePrefix)

	var aad [AADSize]byte
	copy(aad[:16], fileID[:])

	for chunkIdx := cr.FirstChunk; ; chunkIdx++ {
		if err := ctx.Err(); err != nil {
			return err
		}

		expectedPlainLen := chunkSize
		flag := flagContinue
		if chunkIdx == cr.TotalChunks-1 {
			expectedPlainLen = int(totalPlaintextSize - int64(chunkIdx)*chunkPlain)
			flag = flagFinal
		}
		expectedCipherLen := expectedPlainLen + GCMTagSize

		if err := readExactChunk(src, cipherBuf[:expectedCipherLen]); err != nil {
			return err
		}

		populateChunkAuth(chunkIdx, flag, &nonce, &aad)
		decrypted, err := gcm.Open(plainBuf[:0], nonce[:], cipherBuf[:expectedCipherLen], aad[:])
		if err != nil {
			return fmt.Errorf("crypto: chunk %d authentication failed: %w", chunkIdx, domain.ErrCorrupted)
		}
		plainBuf = decrypted

		if len(plainBuf) != expectedPlainLen {
			return fmt.Errorf("crypto: chunk %d unexpected plaintext length %d: %w", chunkIdx, len(plainBuf), domain.ErrCorrupted)
		}

		sliceStart := 0
		sliceEnd := len(plainBuf)
		if chunkIdx == cr.FirstChunk {
			sliceStart = int(cr.FirstChunkSkip)
		}
		if chunkIdx == cr.LastChunk {
			sliceEnd = int(end-int64(chunkIdx)*chunkPlain) + 1
		}

		if sliceEnd > sliceStart {
			if err := writeFull(dst, plainBuf[sliceStart:sliceEnd]); err != nil {
				return err
			}
		}

		if chunkIdx == cr.LastChunk {
			break
		}
	}

	return nil
}

func readExactChunk(src io.Reader, buf []byte) error {
	filled := 0
	emptyReads := 0
	for filled < len(buf) {
		n, err := src.Read(buf[filled:])
		if n > 0 {
			filled += n
			emptyReads = 0
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				if filled == len(buf) {
					return nil
				}
				return fmt.Errorf("crypto: truncated encrypted chunk stream: %w", domain.ErrCorrupted)
			}
			return err
		}
		if n == 0 {
			emptyReads++
			if emptyReads >= maxEmptyReads {
				return io.ErrNoProgress
			}
		}
	}
	return nil
}

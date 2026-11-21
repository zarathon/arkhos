package crypto

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"math"
	"net/http"

	"github.com/google/uuid"

	"github.com/zarathon/arkhos/internal/domain"
)

const (
	sniffMaxBytes = 512
	maxEmptyReads = 100
	flagContinue  = byte(0x00)
	flagFinal     = byte(0x01)
)

// EncryptResult summarizes stream encryption metrics and plaintext metadata.
type EncryptResult struct {
	PlaintextSize int64
	EncryptedSize int64
	SHA256Hex     string
	MIMEType      string
	ChunkCount    int64
}

// EncryptStream encrypts src into dst using O(1) RAM chunked AES-256-GCM without modifying caller keys.
func EncryptStream(
	ctx context.Context,
	src io.Reader,
	dst io.Writer,
	fileID uuid.UUID,
	dek, noncePrefix []byte,
	chunkSize int,
) (*EncryptResult, error) {
	if err := validateStreamParams(ctx, src, dst, dek, noncePrefix, chunkSize); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	gcm, err := newGCM(dek)
	if err != nil {
		return nil, err
	}

	plainBuf := make([]byte, chunkSize)
	defer ZeroBytes(plainBuf)

	cipherBuf := make([]byte, 0, chunkSize+GCMTagSize)

	var lookahead [1]byte
	defer ZeroBytes(lookahead[:])
	hasLookahead := false

	var sniffBuf [sniffMaxBytes]byte
	defer ZeroBytes(sniffBuf[:])
	sniffLen := 0

	hasher := sha256.New()

	var nonce [NonceSize]byte
	copy(nonce[:NoncePrefixSize], noncePrefix)

	var aad [AADSize]byte
	copy(aad[:16], fileID[:])

	var plaintextSize int64
	var encryptedSize int64
	var chunkIndex uint64

	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if chunkIndex > math.MaxUint32 {
			return nil, fmt.Errorf("crypto: chunk index overflow: %w", domain.ErrInvalidInput)
		}

		filled, isFinal, err := fillChunkWithLookahead(src, plainBuf, &lookahead, &hasLookahead)
		if err != nil {
			return nil, err
		}

		plainChunk := plainBuf[:filled]
		if filled > 0 {
			if _, err := hasher.Write(plainChunk); err != nil {
				return nil, fmt.Errorf("crypto: hash plaintext chunk: %w", err)
			}
			if sniffLen < sniffMaxBytes {
				copied := copy(sniffBuf[sniffLen:], plainChunk)
				sniffLen += copied
			}
		}

		flag := flagContinue
		if isFinal {
			flag = flagFinal
		}

		populateChunkAuth(uint32(chunkIndex), flag, &nonce, &aad)
		sealed := gcm.Seal(cipherBuf[:0], nonce[:], plainChunk, aad[:])
		if err := writeFull(dst, sealed); err != nil {
			return nil, err
		}

		plaintextSize += int64(filled)
		encryptedSize += int64(len(sealed))
		chunkIndex++

		if isFinal {
			break
		}
	}

	mimeType := "application/octet-stream"
	if plaintextSize > 0 {
		mimeType = http.DetectContentType(sniffBuf[:sniffLen])
	}

	return &EncryptResult{
		PlaintextSize: plaintextSize,
		EncryptedSize: encryptedSize,
		SHA256Hex:     hex.EncodeToString(hasher.Sum(nil)),
		MIMEType:      mimeType,
		ChunkCount:    int64(chunkIndex),
	}, nil
}

// DecryptStream verifies and decrypts src into dst using O(1) RAM chunked AES-256-GCM without modifying caller keys.
func DecryptStream(
	ctx context.Context,
	src io.Reader,
	dst io.Writer,
	fileID uuid.UUID,
	dek, noncePrefix []byte,
	chunkSize int,
) error {
	if err := validateStreamParams(ctx, src, dst, dek, noncePrefix, chunkSize); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	gcm, err := newGCM(dek)
	if err != nil {
		return err
	}

	cipherBuf := make([]byte, chunkSize+GCMTagSize)
	plainBuf := make([]byte, 0, chunkSize)
	defer func() {
		ZeroBytes(plainBuf[:cap(plainBuf)])
	}()

	var lookahead [1]byte
	hasLookahead := false

	var nonce [NonceSize]byte
	copy(nonce[:NoncePrefixSize], noncePrefix)

	var aad [AADSize]byte
	copy(aad[:16], fileID[:])

	var chunkIndex uint64

	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if chunkIndex > math.MaxUint32 {
			return fmt.Errorf("crypto: chunk index overflow: %w", domain.ErrCorrupted)
		}

		filled, isFinal, err := fillChunkWithLookahead(src, cipherBuf, &lookahead, &hasLookahead)
		if err != nil {
			return err
		}

		if filled == 0 {
			return fmt.Errorf("crypto: empty ciphertext stream: %w", domain.ErrCorrupted)
		}
		if filled < GCMTagSize {
			return fmt.Errorf("crypto: truncated encrypted chunk: %w", domain.ErrCorrupted)
		}

		flag := flagContinue
		if isFinal {
			flag = flagFinal
		}

		populateChunkAuth(uint32(chunkIndex), flag, &nonce, &aad)
		decrypted, err := gcm.Open(plainBuf[:0], nonce[:], cipherBuf[:filled], aad[:])
		if err != nil {
			return fmt.Errorf("crypto: chunk %d authentication failed: %w", chunkIndex, domain.ErrCorrupted)
		}
		plainBuf = decrypted

		if chunkIndex > 0 && len(plainBuf) == 0 {
			return fmt.Errorf("crypto: unexpected empty non-initial chunk %d: %w", chunkIndex, domain.ErrCorrupted)
		}

		if len(plainBuf) > 0 {
			if err := writeFull(dst, plainBuf); err != nil {
				return err
			}
		}

		chunkIndex++
		if isFinal {
			break
		}
	}

	return nil
}

func validateStreamParams(
	ctx context.Context,
	src io.Reader,
	dst io.Writer,
	dek, noncePrefix []byte,
	chunkSize int,
) error {
	if ctx == nil {
		return fmt.Errorf("crypto: context is required: %w", domain.ErrInvalidInput)
	}
	if src == nil {
		return fmt.Errorf("crypto: source reader is required: %w", domain.ErrInvalidInput)
	}
	if dst == nil {
		return fmt.Errorf("crypto: destination writer is required: %w", domain.ErrInvalidInput)
	}
	if len(dek) != DEKSize {
		return fmt.Errorf("crypto: DEK must be %d bytes: %w", DEKSize, domain.ErrInvalidInput)
	}
	if len(noncePrefix) != NoncePrefixSize {
		return fmt.Errorf("crypto: nonce prefix must be %d bytes: %w", NoncePrefixSize, domain.ErrInvalidInput)
	}
	if chunkSize <= 0 || chunkSize > math.MaxInt-GCMTagSize {
		return fmt.Errorf("crypto: chunk size %d out of range: %w", chunkSize, domain.ErrInvalidInput)
	}
	return nil
}

func newGCM(dek []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(dek)
	if err != nil {
		return nil, fmt.Errorf("crypto: create aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("crypto: create gcm cipher: %w", err)
	}
	return gcm, nil
}

func populateChunkAuth(chunkIdx uint32, finalFlag byte, nonce *[NonceSize]byte, aad *[AADSize]byte) {
	binary.BigEndian.PutUint32(nonce[NoncePrefixSize:NoncePrefixSize+4], chunkIdx)
	nonce[NonceSize-1] = finalFlag

	binary.BigEndian.PutUint32(aad[16:20], chunkIdx)
	aad[AADSize-1] = finalFlag
}

func fillChunkWithLookahead(src io.Reader, buf []byte, lookahead *[1]byte, hasLookahead *bool) (int, bool, error) {
	filled := 0
	if *hasLookahead {
		buf[0] = lookahead[0]
		filled = 1
		*hasLookahead = false
	}

	emptyReads := 0
	eofReached := false
	for filled < len(buf) {
		n, err := src.Read(buf[filled:])
		if n > 0 {
			filled += n
			emptyReads = 0
		}
		if err != nil {
			if err == io.EOF {
				eofReached = true
				break
			}
			return filled, false, err
		}
		if n == 0 {
			emptyReads++
			if emptyReads >= maxEmptyReads {
				return filled, false, io.ErrNoProgress
			}
		}
	}

	if eofReached {
		return filled, true, nil
	}

	emptyReads = 0
	for {
		n, err := src.Read(lookahead[:])
		if n == 1 {
			if err != nil && err != io.EOF {
				return filled, false, err
			}
			*hasLookahead = true
			return filled, false, nil
		}
		if err == io.EOF {
			return filled, true, nil
		}
		if err != nil {
			return filled, false, err
		}
		emptyReads++
		if emptyReads >= maxEmptyReads {
			return filled, false, io.ErrNoProgress
		}
	}
}

func writeFull(dst io.Writer, data []byte) error {
	written := 0
	for written < len(data) {
		n, err := dst.Write(data[written:])
		written += n
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

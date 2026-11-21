package kms

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"sync"
	"time"

	"github.com/zarathon/arkhos/internal/domain"
)

// DefaultCacheTTL is the default in-memory TTL for unwrapped client KEKs.
const DefaultCacheTTL = 5 * time.Minute

// ProviderType aliases domain.KMSProviderType for direct compatibility with domain.Client.
type ProviderType = domain.KMSProviderType

const (
	ProviderInternalMasterKey ProviderType = domain.KMSProviderInternalMasterKey
	ProviderAWSKMS            ProviderType = domain.KMSProviderAWSKMS
	ProviderGCPKMS            ProviderType = domain.KMSProviderGCPKMS
	ProviderAzureKeyVault     ProviderType = domain.KMSProviderAzureKeyVault
)

// KMSProvider wraps and unwraps tenant Key Encryption Keys (KEKs) and encrypted credentials.
type KMSProvider interface {
	Provider() ProviderType
	WrapKEK(ctx context.Context, keyRef string, plaintextKEK, aad []byte) (encryptedKEK []byte, err error)
	UnwrapKEK(ctx context.Context, keyRef string, encryptedKEK, aad []byte) (plaintextKEK []byte, err error)
}

type cacheKey struct {
	provider     ProviderType
	keyRef       string
	encryptedSHA [sha256.Size]byte
	aadSHA       [sha256.Size]byte
}

type cacheEntry struct {
	plaintextKEK []byte
	expiresAt    time.Time
}

// CachedProvider wraps a KMSProvider with a thread-safe TTL cache for UnwrapKEK.
// Returned plaintext slices are always cloned so caller zeroing never mutates cached keys.
type CachedProvider struct {
	inner   KMSProvider
	ttl     time.Duration
	now     func() time.Time
	mu      sync.RWMutex
	entries map[cacheKey]cacheEntry
}

// NewCachedProvider returns a CachedProvider using time.Now. A ttl <= 0 disables caching.
func NewCachedProvider(inner KMSProvider, ttl time.Duration) (*CachedProvider, error) {
	return newCachedProviderWithClock(inner, ttl, time.Now)
}

func newCachedProviderWithClock(inner KMSProvider, ttl time.Duration, now func() time.Time) (*CachedProvider, error) {
	if inner == nil {
		return nil, fmt.Errorf("kms: inner provider is required: %w", domain.ErrInvalidInput)
	}
	if now == nil {
		now = time.Now
	}
	if ttl < 0 {
		ttl = 0
	}
	return &CachedProvider{
		inner:   inner,
		ttl:     ttl,
		now:     now,
		entries: make(map[cacheKey]cacheEntry),
	}, nil
}

// Provider returns the underlying KMSProvider type.
func (c *CachedProvider) Provider() ProviderType {
	return c.inner.Provider()
}

// WrapKEK delegates directly to the inner provider so every wrap uses a fresh random nonce.
func (c *CachedProvider) WrapKEK(ctx context.Context, keyRef string, plaintextKEK, aad []byte) ([]byte, error) {
	return c.inner.WrapKEK(ctx, keyRef, plaintextKEK, aad)
}

// UnwrapKEK returns a cloned plaintext KEK from cache when valid, or delegates on miss/expiry.
func (c *CachedProvider) UnwrapKEK(ctx context.Context, keyRef string, encryptedKEK, aad []byte) ([]byte, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	if c.ttl <= 0 {
		return c.inner.UnwrapKEK(ctx, keyRef, encryptedKEK, aad)
	}

	key := cacheKey{
		provider:     c.inner.Provider(),
		keyRef:       keyRef,
		encryptedSHA: sha256.Sum256(encryptedKEK),
		aadSHA:       sha256.Sum256(aad),
	}

	now := c.now()
	c.mu.RLock()
	entry, ok := c.entries[key]
	if ok && now.Before(entry.expiresAt) {
		cloned := bytes.Clone(entry.plaintextKEK)
		c.mu.RUnlock()
		return cloned, nil
	}
	c.mu.RUnlock()

	plaintext, err := c.inner.UnwrapKEK(ctx, keyRef, encryptedKEK, aad)
	if err != nil {
		c.mu.Lock()
		if existing, exists := c.entries[key]; exists && !c.now().Before(existing.expiresAt) {
			clear(existing.plaintextKEK)
			delete(c.entries, key)
		}
		c.mu.Unlock()
		return nil, err
	}

	c.mu.Lock()
	if existing, exists := c.entries[key]; exists {
		clear(existing.plaintextKEK)
	}
	c.entries[key] = cacheEntry{
		plaintextKEK: bytes.Clone(plaintext),
		expiresAt:    c.now().Add(c.ttl),
	}
	c.mu.Unlock()

	return bytes.Clone(plaintext), nil
}

// Clear zeros and evicts all cached plaintext keys.
func (c *CachedProvider) Clear() {
	c.mu.Lock()
	defer c.mu.Unlock()

	for k, entry := range c.entries {
		clear(entry.plaintextKEK)
		delete(c.entries, k)
	}
}

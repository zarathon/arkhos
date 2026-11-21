package kms

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/zarathon/arkhos/internal/domain"
)

type spyKMSProvider struct {
	inner       KMSProvider
	wrapCalls   atomic.Int64
	unwrapCalls atomic.Int64
}

func (s *spyKMSProvider) Provider() ProviderType {
	return s.inner.Provider()
}

func (s *spyKMSProvider) WrapKEK(ctx context.Context, keyRef string, plaintextKEK, aad []byte) ([]byte, error) {
	s.wrapCalls.Add(1)
	return s.inner.WrapKEK(ctx, keyRef, plaintextKEK, aad)
}

func (s *spyKMSProvider) UnwrapKEK(ctx context.Context, keyRef string, encryptedKEK, aad []byte) ([]byte, error) {
	s.unwrapCalls.Add(1)
	return s.inner.UnwrapKEK(ctx, keyRef, encryptedKEK, aad)
}

func TestNewCachedProviderNilInner(t *testing.T) {
	t.Parallel()

	p, err := NewCachedProvider(nil, DefaultCacheTTL)
	if !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("NewCachedProvider(nil) error = %v, want domain.ErrInvalidInput", err)
	}
	if p != nil {
		t.Fatalf("NewCachedProvider(nil) returned non-nil provider")
	}
}

func TestCachedProviderHitMissKeyIsolationAndWrapPassthrough(t *testing.T) {
	t.Parallel()

	internal, err := NewInternalMasterProvider(testMasterKey())
	if err != nil {
		t.Fatalf("NewInternalMasterProvider failed: %v", err)
	}
	defer internal.Close()

	spy := &spyKMSProvider{inner: internal}
	cached, err := NewCachedProvider(spy, DefaultCacheTTL)
	if err != nil {
		t.Fatalf("NewCachedProvider failed: %v", err)
	}

	if cached.Provider() != ProviderInternalMasterKey {
		t.Fatalf("Provider() = %q, want %q", cached.Provider(), ProviderInternalMasterKey)
	}

	ctx := context.Background()
	clientA := uuid.MustParse("01933e2b-9a8d-7c00-8000-00000000000a")
	clientB := uuid.MustParse("01933e2b-9a8d-7c00-8000-00000000000b")
	kekA := bytes.Repeat([]byte{0xaa}, 32)

	// WrapKEK must always pass through and produce distinct ciphertexts.
	enc1, err := cached.WrapKEK(ctx, "v1", kekA, clientA[:])
	if err != nil {
		t.Fatalf("WrapKEK 1 failed: %v", err)
	}
	enc2, err := cached.WrapKEK(ctx, "v1", kekA, clientA[:])
	if err != nil {
		t.Fatalf("WrapKEK 2 failed: %v", err)
	}
	if spy.wrapCalls.Load() != 2 {
		t.Fatalf("wrapCalls = %d, want 2", spy.wrapCalls.Load())
	}
	if bytes.Equal(enc1, enc2) {
		t.Fatalf("WrapKEK returned identical ciphertexts")
	}

	// First UnwrapKEK misses cache.
	got1, err := cached.UnwrapKEK(ctx, "v1", enc1, clientA[:])
	if err != nil {
		t.Fatalf("UnwrapKEK 1 failed: %v", err)
	}
	if !bytes.Equal(got1, kekA) {
		t.Fatalf("UnwrapKEK 1 mismatch")
	}
	if spy.unwrapCalls.Load() != 1 {
		t.Fatalf("unwrapCalls = %d, want 1", spy.unwrapCalls.Load())
	}

	// Second UnwrapKEK with same (keyRef, enc1, clientA) hits cache.
	got2, err := cached.UnwrapKEK(ctx, "v1", enc1, clientA[:])
	if err != nil {
		t.Fatalf("UnwrapKEK 2 failed: %v", err)
	}
	if !bytes.Equal(got2, kekA) {
		t.Fatalf("UnwrapKEK 2 mismatch")
	}
	if spy.unwrapCalls.Load() != 1 {
		t.Fatalf("unwrapCalls = %d after cache hit, want 1", spy.unwrapCalls.Load())
	}

	// Different encryptedKEK misses cache.
	if _, err := cached.UnwrapKEK(ctx, "v1", enc2, clientA[:]); err != nil {
		t.Fatalf("UnwrapKEK enc2 failed: %v", err)
	}
	if spy.unwrapCalls.Load() != 2 {
		t.Fatalf("unwrapCalls = %d after enc2 miss, want 2", spy.unwrapCalls.Load())
	}

	// Different keyRef must NOT hit cache and must fail authentication (never cached).
	if _, err := cached.UnwrapKEK(ctx, "v2", enc1, clientA[:]); !errors.Is(err, domain.ErrCorrupted) {
		t.Fatalf("UnwrapKEK wrong keyRef error = %v, want domain.ErrCorrupted", err)
	}
	if spy.unwrapCalls.Load() != 3 {
		t.Fatalf("unwrapCalls = %d after keyRef miss, want 3", spy.unwrapCalls.Load())
	}

	// Different AAD must NOT hit cache and must fail authentication (never cached).
	if _, err := cached.UnwrapKEK(ctx, "v1", enc1, clientB[:]); !errors.Is(err, domain.ErrCorrupted) {
		t.Fatalf("UnwrapKEK wrong AAD error = %v, want domain.ErrCorrupted", err)
	}
	if spy.unwrapCalls.Load() != 4 {
		t.Fatalf("unwrapCalls = %d after AAD miss, want 4", spy.unwrapCalls.Load())
	}

	// Repeat failed AAD call should still miss (failures are never cached).
	if _, err := cached.UnwrapKEK(ctx, "v1", enc1, clientB[:]); !errors.Is(err, domain.ErrCorrupted) {
		t.Fatalf("UnwrapKEK repeated wrong AAD error = %v, want domain.ErrCorrupted", err)
	}
	if spy.unwrapCalls.Load() != 5 {
		t.Fatalf("unwrapCalls = %d after repeated failure, want 5", spy.unwrapCalls.Load())
	}

	// nil vs empty slice AAD share identical digest safely.
	encNilAAD, err := cached.WrapKEK(ctx, "v1", kekA, nil)
	if err != nil {
		t.Fatalf("WrapKEK nil AAD failed: %v", err)
	}
	if _, err := cached.UnwrapKEK(ctx, "v1", encNilAAD, nil); err != nil {
		t.Fatalf("UnwrapKEK nil AAD failed: %v", err)
	}
	if _, err := cached.UnwrapKEK(ctx, "v1", encNilAAD, []byte{}); err != nil {
		t.Fatalf("UnwrapKEK empty AAD failed: %v", err)
	}
	if spy.unwrapCalls.Load() != 6 {
		t.Fatalf("unwrapCalls = %d for nil/empty AAD equivalence, want 6", spy.unwrapCalls.Load())
	}
}

func TestCachedProviderTTLExpirationAndClear(t *testing.T) {
	t.Parallel()

	internal, err := NewInternalMasterProvider(testMasterKey())
	if err != nil {
		t.Fatalf("NewInternalMasterProvider failed: %v", err)
	}
	defer internal.Close()

	spy := &spyKMSProvider{inner: internal}
	current := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	nowFn := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return current
	}

	ttl := 5 * time.Minute
	cached, err := newCachedProviderWithClock(spy, ttl, nowFn)
	if err != nil {
		t.Fatalf("newCachedProviderWithClock failed: %v", err)
	}

	ctx := context.Background()
	clientID := uuid.New()
	kek := bytes.Repeat([]byte{0xbb}, 32)
	wrapped, err := cached.WrapKEK(ctx, "v1", kek, clientID[:])
	if err != nil {
		t.Fatalf("WrapKEK failed: %v", err)
	}

	// Initial miss.
	if _, err := cached.UnwrapKEK(ctx, "v1", wrapped, clientID[:]); err != nil {
		t.Fatalf("UnwrapKEK 1 failed: %v", err)
	}
	if spy.unwrapCalls.Load() != 1 {
		t.Fatalf("unwrapCalls = %d, want 1", spy.unwrapCalls.Load())
	}

	// At ttl - 1ns: still valid hit.
	mu.Lock()
	current = current.Add(ttl - time.Nanosecond)
	mu.Unlock()
	if _, err := cached.UnwrapKEK(ctx, "v1", wrapped, clientID[:]); err != nil {
		t.Fatalf("UnwrapKEK before expiry failed: %v", err)
	}
	if spy.unwrapCalls.Load() != 1 {
		t.Fatalf("unwrapCalls = %d before expiry, want 1", spy.unwrapCalls.Load())
	}

	// At exact ttl boundary: expired -> miss.
	mu.Lock()
	current = current.Add(time.Nanosecond)
	mu.Unlock()
	if _, err := cached.UnwrapKEK(ctx, "v1", wrapped, clientID[:]); err != nil {
		t.Fatalf("UnwrapKEK at expiry failed: %v", err)
	}
	if spy.unwrapCalls.Load() != 2 {
		t.Fatalf("unwrapCalls = %d at expiry, want 2", spy.unwrapCalls.Load())
	}

	// Clear() invalidates cached entry.
	cached.Clear()
	if _, err := cached.UnwrapKEK(ctx, "v1", wrapped, clientID[:]); err != nil {
		t.Fatalf("UnwrapKEK after Clear failed: %v", err)
	}
	if spy.unwrapCalls.Load() != 3 {
		t.Fatalf("unwrapCalls = %d after Clear, want 3", spy.unwrapCalls.Load())
	}
}

func TestCachedProviderZeroOrNegativeTTLDisablesCache(t *testing.T) {
	t.Parallel()

	internal, err := NewInternalMasterProvider(testMasterKey())
	if err != nil {
		t.Fatalf("NewInternalMasterProvider failed: %v", err)
	}
	defer internal.Close()

	ctx := context.Background()
	clientID := uuid.New()
	kek := bytes.Repeat([]byte{0xcc}, 32)
	wrapped, err := internal.WrapKEK(ctx, "v1", kek, clientID[:])
	if err != nil {
		t.Fatalf("WrapKEK failed: %v", err)
	}

	for _, ttl := range []time.Duration{0, -time.Second} {
		spy := &spyKMSProvider{inner: internal}
		cached, err := NewCachedProvider(spy, ttl)
		if err != nil {
			t.Fatalf("NewCachedProvider(%v) failed: %v", ttl, err)
		}
		if _, err := cached.UnwrapKEK(ctx, "v1", wrapped, clientID[:]); err != nil {
			t.Fatalf("UnwrapKEK 1 failed: %v", err)
		}
		if _, err := cached.UnwrapKEK(ctx, "v1", wrapped, clientID[:]); err != nil {
			t.Fatalf("UnwrapKEK 2 failed: %v", err)
		}
		if spy.unwrapCalls.Load() != 2 {
			t.Fatalf("ttl=%v unwrapCalls = %d, want 2 (cache disabled)", ttl, spy.unwrapCalls.Load())
		}
	}
}

func TestCachedProviderZeroOutIsolation(t *testing.T) {
	t.Parallel()

	internal, err := NewInternalMasterProvider(testMasterKey())
	if err != nil {
		t.Fatalf("NewInternalMasterProvider failed: %v", err)
	}
	defer internal.Close()

	cached, err := NewCachedProvider(internal, DefaultCacheTTL)
	if err != nil {
		t.Fatalf("NewCachedProvider failed: %v", err)
	}

	ctx := context.Background()
	clientID := uuid.New()
	kek := bytes.Repeat([]byte{0xde}, 32)
	wrapped, err := cached.WrapKEK(ctx, "v1", kek, clientID[:])
	if err != nil {
		t.Fatalf("WrapKEK failed: %v", err)
	}

	// Miss: caller zeroes and mutates returned slice.
	gotMiss, err := cached.UnwrapKEK(ctx, "v1", wrapped, clientID[:])
	if err != nil {
		t.Fatalf("UnwrapKEK miss failed: %v", err)
	}
	gotMiss[0] ^= 0xff
	clear(gotMiss)

	// Hit 1: must still equal original KEK; caller zeroes it again.
	gotHit1, err := cached.UnwrapKEK(ctx, "v1", wrapped, clientID[:])
	if err != nil {
		t.Fatalf("UnwrapKEK hit 1 failed: %v", err)
	}
	if !bytes.Equal(gotHit1, kek) {
		t.Fatalf("cached KEK corrupted after caller zeroed miss slice")
	}
	clear(gotHit1)

	// Hit 2: must still equal original KEK.
	gotHit2, err := cached.UnwrapKEK(ctx, "v1", wrapped, clientID[:])
	if err != nil {
		t.Fatalf("UnwrapKEK hit 2 failed: %v", err)
	}
	if !bytes.Equal(gotHit2, kek) {
		t.Fatalf("cached KEK corrupted after caller zeroed hit slice")
	}
}

func TestCachedProviderCanceledContext(t *testing.T) {
	t.Parallel()

	internal, err := NewInternalMasterProvider(testMasterKey())
	if err != nil {
		t.Fatalf("NewInternalMasterProvider failed: %v", err)
	}
	defer internal.Close()

	cached, err := NewCachedProvider(internal, DefaultCacheTTL)
	if err != nil {
		t.Fatalf("NewCachedProvider failed: %v", err)
	}

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err := cached.UnwrapKEK(canceledCtx, "v1", bytes.Repeat([]byte{1}, 60), nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("UnwrapKEK canceled ctx error = %v, want context.Canceled", err)
	}
}

func TestCachedProviderConcurrentRace(t *testing.T) {
	t.Parallel()

	internal, err := NewInternalMasterProvider(testMasterKey())
	if err != nil {
		t.Fatalf("NewInternalMasterProvider failed: %v", err)
	}
	defer internal.Close()

	cached, err := NewCachedProvider(internal, DefaultCacheTTL)
	if err != nil {
		t.Fatalf("NewCachedProvider failed: %v", err)
	}

	ctx := context.Background()
	type fixture struct {
		clientID uuid.UUID
		kek      []byte
		wrapped  []byte
	}
	fixtures := make([]fixture, 4)
	for i := range fixtures {
		id := uuid.New()
		kek := bytes.Repeat([]byte{byte(0x20 + i)}, 32)
		wrapped, err := cached.WrapKEK(ctx, "v1", kek, id[:])
		if err != nil {
			t.Fatalf("WrapKEK fixture %d failed: %v", i, err)
		}
		fixtures[i] = fixture{clientID: id, kek: kek, wrapped: wrapped}
	}

	var wg sync.WaitGroup
	for g := 0; g < 32; g++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			f := fixtures[worker%len(fixtures)]
			for iter := 0; iter < 50; iter++ {
				got, err := cached.UnwrapKEK(ctx, "v1", f.wrapped, f.clientID[:])
				if err != nil {
					t.Errorf("worker %d UnwrapKEK failed: %v", worker, err)
					return
				}
				if !bytes.Equal(got, f.kek) {
					t.Errorf("worker %d UnwrapKEK mismatch", worker)
					return
				}
				clear(got)

				if iter%20 == 0 {
					if _, err := cached.WrapKEK(ctx, "v1", f.kek, f.clientID[:]); err != nil {
						t.Errorf("worker %d WrapKEK failed: %v", worker, err)
						return
					}
				}
				if worker == 0 && iter%25 == 0 {
					cached.Clear()
				}
			}
		}(g)
	}
	wg.Wait()
}

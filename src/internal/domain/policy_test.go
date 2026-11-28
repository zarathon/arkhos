package domain_test

import (
	"errors"
	"testing"
	"time"

	"github.com/zarathon/arkhos/internal/domain"
)

func TestNormalizePolicyPrefix(t *testing.T) {
	t.Parallel()

	valid := []struct {
		raw  string
		want string
	}{
		{"", ""},
		{"/", ""},
		{"*", "*"},
		{"financeiro", "financeiro/"},
		{"financeiro/", "financeiro/"},
		{"/financeiro/critico", "financeiro/critico/"},
		{"/financeiro/critico/", "financeiro/critico/"},
		{"rh/2026/holerites", "rh/2026/holerites/"},
	}

	for _, tc := range valid {
		got, err := domain.NormalizePolicyPrefix(tc.raw)
		if err != nil {
			t.Fatalf("NormalizePolicyPrefix(%q) unexpected error: %v", tc.raw, err)
		}
		if got != tc.want {
			t.Errorf("NormalizePolicyPrefix(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}

	invalid := []string{
		"..",
		"../secret/",
		"financeiro/../rh/",
		"./financeiro/",
		"financeiro//critico/",
		"financeiro\\critico/",
		"financeiro/\x00bad/",
		" financeiro/",
		"financeiro/ ",
		"financeiro/ bad/",
	}

	for _, raw := range invalid {
		if got, err := domain.NormalizePolicyPrefix(raw); err == nil {
			t.Errorf("NormalizePolicyPrefix(%q) = %q, want error", raw, got)
		} else if !errors.Is(err, domain.ErrInvalidPath) && !errors.Is(err, domain.ErrInvalidInput) {
			t.Errorf("NormalizePolicyPrefix(%q) err = %v, want ErrInvalidPath or ErrInvalidInput", raw, err)
		}
	}
}

func TestResolveLongestPrefixPolicy(t *testing.T) {
	t.Parallel()

	rootPolicy := &domain.PathPolicy{PathPrefix: "*"}
	finPolicy := &domain.PathPolicy{PathPrefix: "financeiro/"}
	finCritPolicy := &domain.PathPolicy{PathPrefix: "financeiro/critico/"}
	finOtherPolicy := &domain.PathPolicy{PathPrefix: "financeiro-extra/"}

	policies := []*domain.PathPolicy{rootPolicy, finPolicy, finCritPolicy, finOtherPolicy}

	tests := []struct {
		name string
		path string
		want *domain.PathPolicy
	}{
		{
			name: "deep nested critical file picks longest matching prefix",
			path: "financeiro/critico/2026/contrato.pdf",
			want: finCritPolicy,
		},
		{
			name: "standard finance file picks financeiro policy",
			path: "financeiro/2026/nf.pdf",
			want: finPolicy,
		},
		{
			name: "directory boundary prevents prefix bleed between financeiro and financeiro-extra",
			path: "financeiro-extra/report.pdf",
			want: finOtherPolicy,
		},
		{
			name: "directory boundary falls back to root when sibling folder has no policy",
			path: "financeiro2/report.pdf",
			want: rootPolicy,
		},
		{
			name: "unrelated path falls back to root policy",
			path: "rh/holerite.pdf",
			want: rootPolicy,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := domain.ResolveLongestPrefixPolicy(policies, tc.path)
			if got != tc.want {
				t.Fatalf("ResolveLongestPrefixPolicy(%q) = %v, want %v", tc.path, got, tc.want)
			}
		})
	}

	// Without a root policy, unmatched path returns nil.
	if got := domain.ResolveLongestPrefixPolicy([]*domain.PathPolicy{finPolicy}, "rh/holerite.pdf"); got != nil {
		t.Fatalf("expected nil policy for unmatched path, got %+v", got)
	}
}

func TestValidateAgainstPolicy(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	streamMode := domain.UploadModeStreamEnvelope
	maxSize := int64(1024)
	retainDays := 30
	ttlSec := 3600

	policy := &domain.PathPolicy{
		PathPrefix:        "financeiro/critico/",
		UploadMode:        &streamMode,
		MaxFileSizeBytes:  &maxSize,
		AllowedMimeTypes:  []string{"application/pdf", "text/plain"},
		RetentionDays:     &retainDays,
		DefaultTTLSeconds: &ttlSec,
	}

	// 1. Valid upload matching all constraints, with MIME parameters stripped.
	retainUntil, expiresAt, err := domain.ValidateAgainstPolicy(
		policy,
		domain.UploadModeStreamEnvelope,
		512,
		"text/plain; charset=utf-8",
		now,
	)
	if err != nil {
		t.Fatalf("ValidateAgainstPolicy(valid) unexpected error: %v", err)
	}
	wantRetain := now.AddDate(0, 0, 30)
	wantExpires := now.Add(3600 * time.Second)
	if retainUntil == nil || !retainUntil.Equal(wantRetain) {
		t.Fatalf("retainUntil = %v, want %v", retainUntil, wantRetain)
	}
	if expiresAt == nil || !expiresAt.Equal(wantExpires) {
		t.Fatalf("expiresAt = %v, want %v", expiresAt, wantExpires)
	}

	// 2. Wrong upload mode rejected.
	if _, _, err := domain.ValidateAgainstPolicy(policy, domain.UploadModePresignedCloud, 512, "application/pdf", now); err == nil {
		t.Fatal("expected error for disallowed upload_mode")
	}

	// 3. Size exceeding max_file_size_bytes rejected.
	if _, _, err := domain.ValidateAgainstPolicy(policy, domain.UploadModeStreamEnvelope, 2048, "application/pdf", now); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("oversized file err = %v, want ErrInvalidInput", err)
	}

	// 4. Disallowed MIME type rejected.
	if _, _, err := domain.ValidateAgainstPolicy(policy, domain.UploadModeStreamEnvelope, 512, "application/x-executable", now); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("disallowed mime err = %v, want ErrInvalidInput", err)
	}

	// 5. Nil policy always succeeds with nil retainUntil and expiresAt.
	rt, exp, err := domain.ValidateAgainstPolicy(nil, domain.UploadModeStreamEnvelope, 999999, "application/octet-stream", now)
	if err != nil || rt != nil || exp != nil {
		t.Fatalf("nil policy = (%v, %v, %v), want (nil, nil, nil)", rt, exp, err)
	}
}

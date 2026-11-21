package domain_test

import (
	"testing"
	"time"

	"github.com/zarathon/arkhos/internal/domain"
)

func TestPrincipalHasScope(t *testing.T) {
	p := domain.Principal{
		Scopes: []string{domain.ScopeFilesRead, domain.ScopeFilesWrite, ""},
	}
	if !p.HasScope(domain.ScopeFilesWrite) {
		t.Errorf("expected HasScope(%q) = true", domain.ScopeFilesWrite)
	}
	if p.HasScope(domain.ScopeFilesDelete) {
		t.Errorf("expected HasScope(%q) = false", domain.ScopeFilesDelete)
	}
	if p.HasScope("") {
		t.Errorf("expected HasScope(\"\") = false")
	}
	if p.HasScope("Files:Read") {
		t.Errorf("expected case-sensitive HasScope = false")
	}
	var empty domain.Principal
	if empty.HasScope(domain.ScopeFilesRead) {
		t.Errorf("expected empty Principal HasScope = false")
	}
}

func TestPrincipalAllowsPath(t *testing.T) {
	cases := []struct {
		name     string
		prefixes []string
		path     string
		want     bool
	}{
		{name: "wildcard nested", prefixes: []string{"*"}, path: "a/b.pdf", want: true},
		{name: "wildcard root", prefixes: []string{"*"}, path: "root.pdf", want: true},
		{name: "wildcard rejects empty", prefixes: []string{"*"}, path: "", want: false},
		{name: "trailing slash dir match", prefixes: []string{"fin/"}, path: "fin/2026/a.pdf", want: true},
		{name: "trailing slash rejects sibling prefix", prefixes: []string{"fin/"}, path: "finance/a.pdf", want: false},
		{name: "trailing slash rejects file with prefix", prefixes: []string{"fin/"}, path: "fin.pdf", want: false},
		{name: "trailing slash rejects bare dir name", prefixes: []string{"fin/"}, path: "fin", want: false},
		{name: "trailing slash rejects nested segment", prefixes: []string{"fin/"}, path: "other/fin/a.pdf", want: false},
		{name: "no trailing slash exact", prefixes: []string{"fin"}, path: "fin", want: true},
		{name: "no trailing slash subpath", prefixes: []string{"fin"}, path: "fin/a.pdf", want: true},
		{name: "no trailing slash deep subpath", prefixes: []string{"fin"}, path: "fin/sub/b.pdf", want: true},
		{name: "no trailing slash rejects sibling", prefixes: []string{"fin"}, path: "finance/a.pdf", want: false},
		{name: "no trailing slash rejects extension", prefixes: []string{"fin"}, path: "fin.pdf", want: false},
		{name: "exact file match", prefixes: []string{"fin/nf.pdf"}, path: "fin/nf.pdf", want: true},
		{name: "exact file rejects suffix", prefixes: []string{"fin/nf.pdf"}, path: "fin/nf.pdf.bak", want: false},
		{name: "leading slash prefix normalized", prefixes: []string{"/fin/"}, path: "fin/a.pdf", want: true},
		{name: "leading slash prefix boundary", prefixes: []string{"/fin/"}, path: "finance/a.pdf", want: false},
		{name: "empty prefix rejected", prefixes: []string{""}, path: "a.pdf", want: false},
		{name: "bare slash prefix rejected", prefixes: []string{"/"}, path: "a.pdf", want: false},
		{name: "multi prefix OR match", prefixes: []string{"rh/", "fin/"}, path: "fin/a.pdf", want: true},
		{name: "multi prefix OR miss", prefixes: []string{"rh/", "fin/"}, path: "legal/a.pdf", want: false},
		{name: "adversarial traversal path", prefixes: []string{"fin/"}, path: "fin/../finance/a.pdf", want: false},
		{name: "adversarial double slash", prefixes: []string{"fin/"}, path: "fin//a.pdf", want: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := domain.Principal{AllowedPathPrefixes: tc.prefixes}
			if got := p.AllowsPath(tc.path); got != tc.want {
				t.Errorf("AllowsPath(%q) with %v = %v, want %v", tc.path, tc.prefixes, got, tc.want)
			}
		})
	}
}

func TestAPIKeyIsActive(t *testing.T) {
	now := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	future := now.Add(time.Hour)
	past := now.Add(-time.Second)

	activeNoExp := &domain.APIKey{}
	if !activeNoExp.IsActive(now) {
		t.Errorf("expected key without expiry/revocation to be active")
	}

	activeFuture := &domain.APIKey{ExpiresAt: &future}
	if !activeFuture.IsActive(now) {
		t.Errorf("expected key with future expiry to be active")
	}

	equalExp := &domain.APIKey{ExpiresAt: &now}
	if equalExp.IsActive(now) {
		t.Errorf("expected key with ExpiresAt == now to be inactive")
	}

	pastExp := &domain.APIKey{ExpiresAt: &past}
	if pastExp.IsActive(now) {
		t.Errorf("expected expired key to be inactive")
	}

	revoked := &domain.APIKey{RevokedAt: &past, ExpiresAt: &future}
	if revoked.IsActive(now) {
		t.Errorf("expected revoked key to be inactive")
	}

	var nilKey *domain.APIKey
	if nilKey.IsActive(now) {
		t.Errorf("expected nil key to be inactive")
	}
}

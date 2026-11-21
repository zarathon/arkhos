package domain_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/zarathon/arkhos/internal/domain"
)

func TestClientEnumsIsValid(t *testing.T) {
	for _, s := range []domain.ClientStatus{domain.ClientStatusActive, domain.ClientStatusSuspended, domain.ClientStatusRevoked} {
		if !s.IsValid() {
			t.Errorf("ClientStatus %q should be valid", s)
		}
	}
	for _, s := range []domain.ClientStatus{"", "active", "DELETED"} {
		if s.IsValid() {
			t.Errorf("ClientStatus %q should be invalid", s)
		}
	}

	for _, p := range []domain.CloudProvider{domain.CloudProviderAWSS3, domain.CloudProviderGCPGCS, domain.CloudProviderAzureBlob, domain.CloudProviderLocalDisk} {
		if !p.IsValid() {
			t.Errorf("CloudProvider %q should be valid", p)
		}
	}
	for _, p := range []domain.CloudProvider{"", "S3"} {
		if p.IsValid() {
			t.Errorf("CloudProvider %q should be invalid", p)
		}
	}

	for _, m := range []domain.UploadMode{domain.UploadModeStreamEnvelope, domain.UploadModePresignedCloud} {
		if !m.IsValid() {
			t.Errorf("UploadMode %q should be valid", m)
		}
	}
	for _, m := range []domain.UploadMode{"", "DIRECT"} {
		if m.IsValid() {
			t.Errorf("UploadMode %q should be invalid", m)
		}
	}

	for _, k := range []domain.KMSProviderType{domain.KMSProviderInternalMasterKey, domain.KMSProviderAWSKMS, domain.KMSProviderGCPKMS, domain.KMSProviderAzureKeyVault} {
		if !k.IsValid() {
			t.Errorf("KMSProviderType %q should be valid", k)
		}
	}
	for _, k := range []domain.KMSProviderType{"", "VAULT"} {
		if k.IsValid() {
			t.Errorf("KMSProviderType %q should be invalid", k)
		}
	}
}

func TestValidateSlug(t *testing.T) {
	for _, slug := range []string{"acme", "acme-corp", "a1", strings.Repeat("a", 64)} {
		if err := domain.ValidateSlug(slug); err != nil {
			t.Errorf("ValidateSlug(%q) unexpected error: %v", slug, err)
		}
	}

	for _, slug := range []string{"", "-acme", "acme-", "Acme", "acme_1", "a/b", strings.Repeat("a", 65)} {
		err := domain.ValidateSlug(slug)
		if !errors.Is(err, domain.ErrInvalidInput) {
			t.Errorf("ValidateSlug(%q) err = %v, want ErrInvalidInput", slug, err)
		}
	}
}

func TestClientIsActive(t *testing.T) {
	if !(&domain.Client{Status: domain.ClientStatusActive}).IsActive() {
		t.Errorf("ACTIVE client should be active")
	}
	if (&domain.Client{Status: domain.ClientStatusSuspended}).IsActive() {
		t.Errorf("SUSPENDED client should not be active")
	}
	if (&domain.Client{Status: domain.ClientStatusRevoked}).IsActive() {
		t.Errorf("REVOKED client should not be active")
	}
	var nilClient *domain.Client
	if nilClient.IsActive() {
		t.Errorf("nil client should not be active")
	}
}

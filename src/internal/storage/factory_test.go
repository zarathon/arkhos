package storage_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zarathon/arkhos/internal/domain"
	"github.com/zarathon/arkhos/internal/storage"
)

func TestFactoryValidationAndProviderDispatch(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	factory := storage.NewFactory(t.TempDir())

	if _, err := factory.ProviderForClient(ctx, nil, nil); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("ProviderForClient(nil) = %v, want ErrInvalidInput", err)
	}

	if _, err := factory.ProviderForClient(ctx, &domain.Client{CloudProvider: domain.CloudProvider("UNKNOWN")}, nil); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("ProviderForClient(UNKNOWN) = %v, want ErrInvalidInput", err)
	}

	gcsProv, err := factory.ProviderForClient(ctx, &domain.Client{
		CloudProvider: domain.CloudProviderGCPGCS,
		BucketName:    "gcs-bucket",
	}, []byte(`{"endpoint_url":"http://127.0.0.1:4443","project_id":"demo"}`))
	if err != nil || gcsProv == nil {
		t.Fatalf("ProviderForClient(GCP_GCS): %v", err)
	}

	azProv, err := factory.ProviderForClient(ctx, &domain.Client{
		CloudProvider: domain.CloudProviderAzureBlob,
		BucketName:    "az-container",
	}, []byte(`{"endpoint_url":"http://127.0.0.1:10000"}`))
	if err != nil || azProv == nil {
		t.Fatalf("ProviderForClient(AZURE_BLOB): %v", err)
	}

	localProv, err := factory.ProviderForClient(ctx, &domain.Client{
		CloudProvider: domain.CloudProviderLocalDisk,
		BucketName:    "local-bucket",
	}, nil)
	if err != nil {
		t.Fatalf("ProviderForClient(LOCAL_DISK): %v", err)
	}
	if err := localProv.EnsureBucket(ctx, "local-bucket"); err != nil {
		t.Fatalf("localProv.EnsureBucket: %v", err)
	}
}

func TestFactoryS3ExplicitCredentialsAndSecretRedaction(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	factory := storage.NewFactory(t.TempDir())

	var gotPath string
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	creds := `{"access_key_id":"explicit-key","secret_access_key":"explicit-secret","region":"sa-east-1","endpoint_url":"` + srv.URL + `","use_path_style":true}`
	prov, err := factory.ProviderForClient(ctx, &domain.Client{
		CloudProvider: domain.CloudProviderAWSS3,
		BucketName:    "acme-bucket",
		CloudRegion:   "us-west-2", // creds.region must take precedence
	}, []byte(creds))
	if err != nil {
		t.Fatalf("ProviderForClient(AWS_S3 explicit): %v", err)
	}

	if err := prov.EnsureBucket(ctx, "acme-bucket"); err != nil {
		t.Fatalf("EnsureBucket via explicit S3 creds: %v", err)
	}
	if gotPath != "/acme-bucket" {
		t.Fatalf("request path = %q, want %q (path-style expected)", gotPath, "/acme-bucket")
	}
	if !strings.Contains(gotAuth, "/sa-east-1/s3/aws4_request") {
		t.Fatalf("Authorization header = %q, want credential scope with sa-east-1", gotAuth)
	}

	// Half-specified credentials must be rejected without leaking secrets.
	_, err = factory.ProviderForClient(ctx, &domain.Client{
		CloudProvider: domain.CloudProviderAWSS3,
		BucketName:    "acme-bucket",
	}, []byte(`{"access_key_id":"only-id","secret_access_key":""}`))
	if !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("half-specified creds = %v, want ErrInvalidInput", err)
	}

	// Malformed JSON must not leak credential payload in error message.
	secretNeedle := "super-secret-value-12345"
	_, err = factory.ProviderForClient(ctx, &domain.Client{
		CloudProvider: domain.CloudProviderAWSS3,
		BucketName:    "acme-bucket",
	}, []byte(`{"secret_access_key":"`+secretNeedle+`"`))
	if !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("malformed JSON = %v, want ErrInvalidInput", err)
	}
	if strings.Contains(err.Error(), secretNeedle) {
		t.Fatalf("error message leaked secret: %v", err)
	}
}

func TestFactoryS3EnvFallbackIncludesAWSUsePathStyle(t *testing.T) {
	var gotPath string
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	t.Setenv("AWS_ACCESS_KEY_ID", "env-key")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "env-secret")
	t.Setenv("AWS_ENDPOINT_URL", srv.URL)
	t.Setenv("AWS_REGION", "eu-central-1")
	t.Setenv("AWS_USE_PATH_STYLE", "true")

	factory := storage.NewFactory(t.TempDir())
	prov, err := factory.ProviderForClient(context.Background(), &domain.Client{
		CloudProvider: domain.CloudProviderAWSS3,
		BucketName:    "env-bucket",
	}, nil)
	if err != nil {
		t.Fatalf("ProviderForClient(env fallback): %v", err)
	}

	if err := prov.EnsureBucket(context.Background(), "env-bucket"); err != nil {
		t.Fatalf("EnsureBucket via env fallback: %v", err)
	}
	if gotPath != "/env-bucket" {
		t.Fatalf("request path = %q, want %q (AWS_USE_PATH_STYLE=true)", gotPath, "/env-bucket")
	}
	if !strings.Contains(gotAuth, "/eu-central-1/s3/aws4_request") {
		t.Fatalf("Authorization header = %q, want eu-central-1 region from AWS_REGION", gotAuth)
	}

	// Invalid AWS_USE_PATH_STYLE bool must return ErrInvalidInput.
	t.Setenv("AWS_USE_PATH_STYLE", "not-a-bool")
	if _, err := factory.ProviderForClient(context.Background(), &domain.Client{
		CloudProvider: domain.CloudProviderAWSS3,
		BucketName:    "env-bucket",
	}, nil); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("invalid AWS_USE_PATH_STYLE = %v, want ErrInvalidInput", err)
	}
}

//go:build e2e

package e2e_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

const (
	chunkPlainSize  = 4 * 1024 * 1024 // 4,194,304 bytes
	gcmTagSize      = 16
	chunkCipherSize = chunkPlainSize + gcmTagSize // 4,194,320 bytes
	emptySHA256     = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	defaultTimeout  = 30 * time.Second
)

var uniqueCounter atomic.Uint64

func uniqueSuffix() string {
	n := uniqueCounter.Add(1)
	return fmt.Sprintf("%d-%d", time.Now().UnixNano(), n)
}

func uniqueSlug(prefix string) string {
	s := fmt.Sprintf("%s-%s", prefix, uniqueSuffix())
	if len(s) > 60 {
		s = s[:60]
	}
	return strings.TrimRight(s, "-")
}

func uniqueBucket(prefix string) string {
	// S3 bucket names must be lowercase, 3..63 chars, alphanumeric and hyphens.
	s := strings.ToLower(fmt.Sprintf("%s-%s", prefix, uniqueSuffix()))
	if len(s) > 60 {
		s = s[:60]
	}
	return strings.TrimRight(s, "-")
}

func expectedStoredSize(plaintextLen int64) int64 {
	if plaintextLen == 0 {
		return gcmTagSize
	}
	chunks := (plaintextLen + chunkPlainSize - 1) / chunkPlainSize
	return plaintextLen + chunks*gcmTagSize
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func randomHexBytes(t *testing.T, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("failed to generate %d random bytes: %v", n, err)
	}
	return hex.EncodeToString(b)
}

func randomMasterKeyHex(t *testing.T) string {
	t.Helper()
	return randomHexBytes(t, 32)
}

func randomMasterKeyBase64(t *testing.T) string {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("failed to generate master key: %v", err)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func assertUUIDv7(t *testing.T, raw string) uuid.UUID {
	t.Helper()
	u, err := uuid.Parse(raw)
	if err != nil {
		t.Fatalf("expected valid UUID, got %q: %v", raw, err)
	}
	if u.Version() != 7 {
		t.Fatalf("expected UUIDv7 (version 7), got version %d for %s", u.Version(), raw)
	}
	if (u[8] >> 6) != 2 {
		t.Fatalf("expected RFC 9562 variant bits (10xxxxxx), got %08b for %s", u[8], raw)
	}
	return u
}

type E2EConfig struct {
	BaseURL         string
	BinaryPath      string
	DatabaseURL     string
	AdminToken      string
	MasterKey       string
	LocalStorageDir string
	MinIOEndpoint   string
	MinIOAccessKey  string
	MinIOSecretKey  string
	MinIORegion     string
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func resolveBinaryPath(t *testing.T) string {
	t.Helper()
	candidates := []string{}
	if v := strings.TrimSpace(os.Getenv("ARKHOS_BIN")); v != "" {
		candidates = append(candidates, v)
	}
	if v := strings.TrimSpace(os.Getenv("ARKHOS_BIN_PATH")); v != "" {
		candidates = append(candidates, v)
	}
	candidates = append(candidates,
		filepath.FromSlash("../../dist/arkhos"),
		filepath.FromSlash("dist/arkhos"),
		"/Users/zarathon/Devel/arkhos/dist/arkhos",
	)
	for _, c := range candidates {
		abs, err := filepath.Abs(c)
		if err != nil {
			continue
		}
		info, err := os.Stat(abs)
		if err == nil && !info.IsDir() {
			return abs
		}
	}
	t.Fatalf("compiled arkhos binary not found; checked candidates %v (set ARKHOS_BIN or build dist/arkhos)", candidates)
	return ""
}

func resolveRepoRoot(t *testing.T) string {
	t.Helper()
	candidates := []string{
		filepath.FromSlash("../../.."),
		filepath.FromSlash("."),
		"/Users/zarathon/Devel/arkhos",
	}
	for _, c := range candidates {
		abs, err := filepath.Abs(c)
		if err != nil {
			continue
		}
		if _, err := os.Stat(filepath.Join(abs, "AGENTS.md")); err == nil {
			return abs
		}
	}
	t.Fatalf("could not locate arkhos repository root")
	return ""
}

func loadE2EConfig(t *testing.T) E2EConfig {
	t.Helper()
	dbURL := strings.TrimSpace(os.Getenv("ARKHOS_DATABASE_URL"))
	if dbURL == "" {
		pgPort := firstNonEmpty(os.Getenv("ARKHOS_POSTGRES_PORT"), "5433")
		pgUser := firstNonEmpty(os.Getenv("ARKHOS_POSTGRES_USER"), os.Getenv("POSTGRES_USER"), "arkhos")
		pgPass := firstNonEmpty(os.Getenv("ARKHOS_POSTGRES_PASSWORD"), os.Getenv("POSTGRES_PASSWORD"), "arkhos")
		pgDB := firstNonEmpty(os.Getenv("ARKHOS_POSTGRES_DB"), os.Getenv("POSTGRES_DB"), "arkhos")
		dbURL = (&url.URL{
			Scheme:   "postgres",
			User:     url.UserPassword(pgUser, pgPass),
			Host:     net.JoinHostPort("127.0.0.1", pgPort),
			Path:     "/" + pgDB,
			RawQuery: "sslmode=disable",
		}).String()
	}

	minioPort := firstNonEmpty(os.Getenv("ARKHOS_MINIO_API_PORT"), "9000")
	minioEndpoint := firstNonEmpty(
		os.Getenv("ARKHOS_E2E_S3_ENDPOINT"),
		os.Getenv("ARKHOS_S3_ENDPOINT"),
		os.Getenv("ARKHOS_MINIO_ENDPOINT"),
		os.Getenv("AWS_ENDPOINT_URL"),
		fmt.Sprintf("http://127.0.0.1:%s", minioPort),
	)
	minioAccess := firstNonEmpty(
		os.Getenv("ARKHOS_E2E_S3_ACCESS_KEY"),
		os.Getenv("AWS_ACCESS_KEY_ID"),
		os.Getenv("ARKHOS_MINIO_ROOT_USER"),
		os.Getenv("MINIO_ROOT_USER"),
		"arkhosminio",
	)
	minioSecret := firstNonEmpty(
		os.Getenv("ARKHOS_E2E_S3_SECRET_KEY"),
		os.Getenv("AWS_SECRET_ACCESS_KEY"),
		os.Getenv("ARKHOS_MINIO_ROOT_PASSWORD"),
		os.Getenv("MINIO_ROOT_PASSWORD"),
		"arkhosminiosecret",
	)
	minioRegion := firstNonEmpty(
		os.Getenv("ARKHOS_E2E_S3_REGION"),
		os.Getenv("AWS_REGION"),
		"us-east-1",
	)

	cfg := E2EConfig{
		BaseURL:         strings.TrimRight(strings.TrimSpace(os.Getenv("ARKHOS_BASE_URL")), "/"),
		DatabaseURL:     dbURL,
		AdminToken:      strings.TrimSpace(os.Getenv("ARKHOS_ADMIN_TOKEN")),
		MasterKey:       strings.TrimSpace(os.Getenv("ARKHOS_MASTER_KEY")),
		LocalStorageDir: strings.TrimSpace(os.Getenv("ARKHOS_LOCAL_STORAGE_DIR")),
		MinIOEndpoint:   minioEndpoint,
		MinIOAccessKey:  minioAccess,
		MinIOSecretKey:  minioSecret,
		MinIORegion:     minioRegion,
	}

	if cfg.BaseURL != "" {
		if cfg.AdminToken == "" {
			t.Fatalf("ARKHOS_ADMIN_TOKEN must be set when ARKHOS_BASE_URL is provided")
		}
		if cfg.LocalStorageDir == "" {
			t.Fatalf("ARKHOS_LOCAL_STORAGE_DIR must be set when ARKHOS_BASE_URL is provided")
		}
	} else {
		cfg.BinaryPath = resolveBinaryPath(t)
		if cfg.AdminToken == "" {
			cfg.AdminToken = "e2e-admin-" + randomHexBytes(t, 16)
		}
		if cfg.MasterKey == "" {
			cfg.MasterKey = randomMasterKeyHex(t)
		}
	}

	return cfg
}

// syncBuffer is a goroutine-safe buffer for capturing subprocess stdout/stderr.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

type ServerProcess struct {
	BaseURL         string
	Port            int
	AdminToken      string
	MasterKey       string
	LocalStorageDir string
	DatabaseURL     string

	cmd     *exec.Cmd
	output  *syncBuffer
	doneCh  chan error
	stopped atomic.Bool
}

func allocateFreePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to allocate free TCP port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	if err := ln.Close(); err != nil {
		t.Fatalf("failed to release probe listener: %v", err)
	}
	return port
}

type ServerEnvOptions struct {
	BinaryPath      string
	Port            int
	DatabaseURL     string
	MasterKey       string
	AdminToken      string
	LocalStorageDir string
	ExtraEnv        map[string]string
}

func buildProcessEnv(opts ServerEnvOptions) []string {
	envMap := map[string]string{}
	for _, entry := range os.Environ() {
		k, v, ok := strings.Cut(entry, "=")
		if ok {
			envMap[k] = v
		}
	}
	// Ensure ambient shell overrides cannot disable auto-migration or alter log level
	// unless explicitly requested via opts.ExtraEnv.
	delete(envMap, "ARKHOS_AUTO_MIGRATE")
	delete(envMap, "ARKHOS_LOG_LEVEL")
	envMap["ARKHOS_PORT"] = fmt.Sprintf("%d", opts.Port)
	envMap["ARKHOS_DATABASE_URL"] = opts.DatabaseURL
	envMap["ARKHOS_MASTER_KEY"] = opts.MasterKey
	envMap["ARKHOS_ADMIN_TOKEN"] = opts.AdminToken
	envMap["ARKHOS_LOCAL_STORAGE_DIR"] = opts.LocalStorageDir
	for k, v := range opts.ExtraEnv {
		if v == "" {
			delete(envMap, k)
		} else {
			envMap[k] = v
		}
	}
	out := make([]string, 0, len(envMap))
	for k, v := range envMap {
		out = append(out, k+"="+v)
	}
	return out
}

func spawnServerProcess(t *testing.T, opts ServerEnvOptions) *ServerProcess {
	t.Helper()
	if opts.BinaryPath == "" {
		opts.BinaryPath = resolveBinaryPath(t)
	}
	if opts.Port == 0 {
		opts.Port = allocateFreePort(t)
	}
	if opts.LocalStorageDir == "" {
		opts.LocalStorageDir = t.TempDir()
	}

	cmd := exec.Command(opts.BinaryPath)
	cmd.Env = buildProcessEnv(opts)

	buf := &syncBuffer{}
	cmd.Stdout = buf
	cmd.Stderr = buf

	if err := cmd.Start(); err != nil {
		t.Fatalf("failed to start %s: %v", opts.BinaryPath, err)
	}

	sp := &ServerProcess{
		BaseURL:         fmt.Sprintf("http://127.0.0.1:%d", opts.Port),
		Port:            opts.Port,
		AdminToken:      opts.AdminToken,
		MasterKey:       opts.MasterKey,
		LocalStorageDir: opts.LocalStorageDir,
		DatabaseURL:     opts.DatabaseURL,
		cmd:             cmd,
		output:          buf,
		doneCh:          make(chan error, 1),
	}

	go func() {
		sp.doneCh <- cmd.Wait()
	}()

	t.Cleanup(func() {
		if !sp.stopped.Load() {
			_ = sp.stopInternal(5 * time.Second)
		}
	})

	sp.waitReady(t, 15*time.Second)
	return sp
}

func (sp *ServerProcess) waitReady(t *testing.T, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	addr := fmt.Sprintf("127.0.0.1:%d", sp.Port)
	client := &http.Client{Timeout: 500 * time.Millisecond}

	for time.Now().Before(deadline) {
		select {
		case err := <-sp.doneCh:
			sp.stopped.Store(true)
			t.Fatalf("arkhos server exited prematurely during startup (%v):\n%s", err, sp.output.String())
		default:
		}

		conn, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			req, reqErr := http.NewRequest(http.MethodPost, sp.BaseURL+"/v1/admin/clients", bytes.NewReader([]byte(`{}`)))
			if reqErr == nil {
				req.Header.Set("Content-Type", "application/json")
				resp, respErr := client.Do(req)
				if respErr == nil {
					_ = resp.Body.Close()
					if resp.StatusCode == http.StatusUnauthorized {
						return
					}
				}
			}
		}
		time.Sleep(50 * time.Millisecond)
	}

	_ = sp.stopInternal(2 * time.Second)
	t.Fatalf("timed out waiting for arkhos server at %s to become ready; logs:\n%s", sp.BaseURL, sp.output.String())
}

func (sp *ServerProcess) stopInternal(timeout time.Duration) error {
	if !sp.stopped.CompareAndSwap(false, true) {
		return nil
	}
	if sp.cmd.Process == nil {
		return nil
	}
	_ = sp.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case err := <-sp.doneCh:
		return err
	case <-time.After(timeout):
		_ = sp.cmd.Process.Kill()
		err := <-sp.doneCh
		return fmt.Errorf("process did not exit on SIGTERM within %s (killed): %w", timeout, err)
	}
}

func (sp *ServerProcess) StopGraceful(t *testing.T, timeout time.Duration) {
	t.Helper()
	if err := sp.stopInternal(timeout); err != nil {
		t.Fatalf("expected clean exit code 0 on SIGTERM, got %v; logs:\n%s", err, sp.output.String())
	}
}

func (sp *ServerProcess) Logs() string {
	return sp.output.String()
}

func (sp *ServerProcess) LogLines() []string {
	raw := strings.TrimSpace(sp.output.String())
	if raw == "" {
		return nil
	}
	var lines []string
	scanner := bufio.NewScanner(strings.NewReader(raw))
	// Allow long log lines during testing.
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line != "" {
			lines = append(lines, line)
		}
	}
	return lines
}

func runServerExpectFailure(t *testing.T, opts ServerEnvOptions, timeout time.Duration) (int, string) {
	t.Helper()
	if opts.BinaryPath == "" {
		opts.BinaryPath = resolveBinaryPath(t)
	}
	if opts.Port == 0 {
		opts.Port = allocateFreePort(t)
	}
	if opts.LocalStorageDir == "" {
		opts.LocalStorageDir = t.TempDir()
	}

	cmd := exec.Command(opts.BinaryPath)
	cmd.Env = buildProcessEnv(opts)

	buf := &syncBuffer{}
	cmd.Stdout = buf
	cmd.Stderr = buf

	if err := cmd.Start(); err != nil {
		t.Fatalf("failed to start %s: %v", opts.BinaryPath, err)
	}

	done := make(chan error, 1)
	go func() {
		done <- cmd.Wait()
	}()

	select {
	case err := <-done:
		if err == nil {
			t.Fatalf("expected arkhos to fail startup and exit non-zero, but exited 0; logs:\n%s", buf.String())
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitCode(), buf.String()
		}
		return -1, buf.String()
	case <-time.After(timeout):
		_ = cmd.Process.Kill()
		<-done
		t.Fatalf("expected arkhos to exit non-zero within %s, but remained running; logs:\n%s", timeout, buf.String())
		return -1, ""
	}
}

type PGClient struct {
	mu   sync.Mutex
	dsn  string
	conn *pgx.Conn
}

func (p *PGClient) QueryRowScan(ctx context.Context, dest []any, sql string, args ...any) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.conn == nil {
		return errors.New("PGClient connection is closed")
	}
	return p.conn.QueryRow(ctx, sql, args...).Scan(dest...)
}

func (p *PGClient) Exec(ctx context.Context, sql string, args ...any) (struct{}, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.conn == nil {
		return struct{}{}, errors.New("PGClient connection is closed")
	}
	_, err := p.conn.Exec(ctx, sql, args...)
	return struct{}{}, err
}

type TargetEnv struct {
	Config          E2EConfig
	BaseURL         string
	AdminToken      string
	LocalStorageDir string
	DB              *PGClient
	S3              *s3.Client
	HTTP            *http.Client
	Server          *ServerProcess // nil when ARKHOS_BASE_URL is external
}

func setupSharedTarget(t *testing.T) *TargetEnv {
	t.Helper()
	cfg := loadE2EConfig(t)
	pool := openPGPool(t, cfg.DatabaseURL)
	s3Client := newMinIOClient(t, cfg)

	env := &TargetEnv{
		Config:     cfg,
		AdminToken: cfg.AdminToken,
		DB:         pool,
		S3:         s3Client,
		HTTP:       &http.Client{Timeout: 60 * time.Second},
	}

	if cfg.BaseURL != "" {
		env.BaseURL = cfg.BaseURL
		env.LocalStorageDir = cfg.LocalStorageDir
		verifyExternalServerReachable(t, env.BaseURL)
	} else {
		storageDir := cfg.LocalStorageDir
		if storageDir == "" {
			storageDir = t.TempDir()
		}
		sp := spawnServerProcess(t, ServerEnvOptions{
			BinaryPath:      cfg.BinaryPath,
			DatabaseURL:     cfg.DatabaseURL,
			MasterKey:       cfg.MasterKey,
			AdminToken:      cfg.AdminToken,
			LocalStorageDir: storageDir,
		})
		env.Server = sp
		env.BaseURL = sp.BaseURL
		env.LocalStorageDir = sp.LocalStorageDir
	}

	return env
}

func verifyExternalServerReachable(t *testing.T, baseURL string) {
	t.Helper()
	client := &http.Client{Timeout: 3 * time.Second}
	req, err := http.NewRequest(http.MethodPost, baseURL+"/v1/admin/clients", bytes.NewReader([]byte(`{}`)))
	if err != nil {
		t.Fatalf("failed building reachability probe for %s: %v", baseURL, err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("ARKHOS_BASE_URL (%s) is unreachable: %v", baseURL, err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 from unauthenticated probe to %s/v1/admin/clients, got %d", baseURL, resp.StatusCode)
	}
}

func openPGPool(t *testing.T, dsn string) *PGClient {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatalf("failed to connect to PostgreSQL at ARKHOS_DATABASE_URL: %v", err)
	}
	if err := conn.Ping(ctx); err != nil {
		_ = conn.Close(context.Background())
		t.Fatalf("failed to ping PostgreSQL at ARKHOS_DATABASE_URL: %v", err)
	}
	c := &PGClient{dsn: dsn, conn: conn}
	t.Cleanup(func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.conn != nil {
			_ = c.conn.Close(context.Background())
			c.conn = nil
		}
	})
	return c
}

// createIsolatedDatabase creates a fresh empty PostgreSQL database on the same server
// so clean-DB migration and lifecycle tests run without touching other tests' state.
func createIsolatedDatabase(t *testing.T, baseDSN string) string {
	t.Helper()
	parsed, err := url.Parse(baseDSN)
	if err != nil {
		t.Fatalf("invalid ARKHOS_DATABASE_URL: %v", err)
	}
	if (parsed.Scheme != "postgres" && parsed.Scheme != "postgresql") || parsed.Host == "" {
		t.Fatalf("ARKHOS_DATABASE_URL must be a postgres:// or postgresql:// URI with host for isolated DB creation, got %q", baseDSN)
	}
	adminURL := *parsed
	adminURL.Path = "/postgres"

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	adminConn, err := pgx.Connect(ctx, adminURL.String())
	if err != nil {
		t.Fatalf("failed connecting to postgres maintenance DB: %v", err)
	}
	defer adminConn.Close(context.Background())

	dbName := fmt.Sprintf("arkhos_e2e_%s", strings.ReplaceAll(uniqueSuffix(), "-", "_"))
	ident := pgx.Identifier{dbName}.Sanitize()

	if _, err := adminConn.Exec(ctx, "CREATE DATABASE "+ident); err != nil {
		t.Fatalf("failed creating isolated E2E database %s: %v", dbName, err)
	}

	t.Cleanup(func() {
		cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cleanCancel()
		c, err := pgx.Connect(cleanCtx, adminURL.String())
		if err != nil {
			return
		}
		defer c.Close(context.Background())
		_, _ = c.Exec(cleanCtx, "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1 AND pid <> pg_backend_pid()", dbName)
		_, _ = c.Exec(cleanCtx, "DROP DATABASE IF EXISTS "+ident)
	})

	isoURL := *parsed
	isoURL.Path = "/" + dbName
	return isoURL.String()
}

func newMinIOClient(t *testing.T, cfg E2EConfig) *s3.Client {
	t.Helper()
	client := s3.New(s3.Options{
		Region:       cfg.MinIORegion,
		BaseEndpoint: aws.String(cfg.MinIOEndpoint),
		UsePathStyle: true,
		Credentials:  credentials.NewStaticCredentialsProvider(cfg.MinIOAccessKey, cfg.MinIOSecretKey, ""),
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := client.ListBuckets(ctx, &s3.ListBucketsInput{}); err != nil {
		t.Fatalf("MinIO at %s is unreachable or credentials rejected: %v", cfg.MinIOEndpoint, err)
	}
	return client
}

func ensureMinIOBucket(t *testing.T, s3c *s3.Client, bucket string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err := s3c.HeadBucket(ctx, &s3.HeadBucketInput{Bucket: aws.String(bucket)})
	if err == nil {
		return
	}
	if _, err := s3c.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: aws.String(bucket)}); err != nil {
		t.Fatalf("failed creating MinIO bucket %q: %v", bucket, err)
	}
}

func registerBucketCleanup(t *testing.T, s3c *s3.Client, bucket string) {
	t.Helper()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		var token *string
		for {
			out, err := s3c.ListObjectsV2(ctx, &s3.ListObjectsV2Input{
				Bucket:            aws.String(bucket),
				ContinuationToken: token,
			})
			if err != nil {
				return
			}
			for _, obj := range out.Contents {
				_, _ = s3c.DeleteObject(ctx, &s3.DeleteObjectInput{
					Bucket: aws.String(bucket),
					Key:    obj.Key,
				})
			}
			if !aws.ToBool(out.IsTruncated) || out.NextContinuationToken == nil {
				break
			}
			token = out.NextContinuationToken
		}
		_, _ = s3c.DeleteBucket(ctx, &s3.DeleteBucketInput{Bucket: aws.String(bucket)})
	})
}

func assertMinIOBucketExists(t *testing.T, s3c *s3.Client, bucket string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := s3c.HeadBucket(ctx, &s3.HeadBucketInput{Bucket: aws.String(bucket)}); err != nil {
		t.Fatalf("expected MinIO bucket %q to exist, HeadBucket failed: %v", bucket, err)
	}
}

func statMinIOObject(t *testing.T, s3c *s3.Client, bucket, key string) *s3.HeadObjectOutput {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := s3c.HeadObject(ctx, &s3.HeadObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String(key),
	})
	if err != nil {
		t.Fatalf("expected MinIO object s3://%s/%s to exist, HeadObject failed: %v", bucket, key, err)
	}
	return out
}

func getMinIOObjectBytes(t *testing.T, s3c *s3.Client, bucket, key string) []byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, err := s3c.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String(key),
	})
	if err != nil {
		t.Fatalf("failed GetObject s3://%s/%s: %v", bucket, key, err)
	}
	defer out.Body.Close()
	data, err := io.ReadAll(out.Body)
	if err != nil {
		t.Fatalf("failed reading MinIO object s3://%s/%s: %v", bucket, key, err)
	}
	return data
}

func putMinIOObjectBytes(t *testing.T, s3c *s3.Client, bucket, key string, data []byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, err := s3c.PutObject(ctx, &s3.PutObjectInput{
		Bucket:        aws.String(bucket),
		Key:           aws.String(key),
		Body:          bytes.NewReader(data),
		ContentLength: aws.Int64(int64(len(data))),
	})
	if err != nil {
		t.Fatalf("failed PutObject s3://%s/%s: %v", bucket, key, err)
	}
}

func deleteMinIOObject(t *testing.T, s3c *s3.Client, bucket, key string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := s3c.DeleteObject(ctx, &s3.DeleteObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String(key),
	}); err != nil {
		t.Fatalf("failed DeleteObject s3://%s/%s: %v", bucket, key, err)
	}
}

func localDiskObjectPath(storageDir, bucket, objectKey string) string {
	return filepath.Join(storageDir, bucket, filepath.FromSlash(objectKey))
}

func assertLocalObjectSize(t *testing.T, storageDir, bucket, objectKey string, expectedSize int64) string {
	t.Helper()
	p := localDiskObjectPath(storageDir, bucket, objectKey)
	info, err := os.Stat(p)
	if err != nil {
		t.Fatalf("expected LOCAL_DISK object at %s: %v", p, err)
	}
	if info.Size() != expectedSize {
		t.Fatalf("expected LOCAL_DISK object %s size %d, got %d", p, expectedSize, info.Size())
	}
	return p
}

// --- DTOs & HTTP Helpers ---

type CreateClientRequest struct {
	Slug              string         `json:"slug"`
	Name              string         `json:"name"`
	CloudProvider     string         `json:"cloud_provider"`
	BucketName        string         `json:"bucket_name"`
	CloudRegion       string         `json:"cloud_region,omitempty"`
	CloudCredentials  map[string]any `json:"cloud_credentials,omitempty"`
	EnsureBucket      bool           `json:"ensure_bucket,omitempty"`
	DefaultUploadMode string         `json:"default_upload_mode,omitempty"`
	KMSProvider       string         `json:"kms_provider,omitempty"`
	KMSKeyRef         string         `json:"kms_key_ref,omitempty"`
}

type ClientResponse struct {
	ID                string    `json:"id"`
	Slug              string    `json:"slug"`
	Name              string    `json:"name"`
	Status            string    `json:"status"`
	CloudProvider     string    `json:"cloud_provider"`
	BucketName        string    `json:"bucket_name"`
	CloudRegion       string    `json:"cloud_region"`
	DefaultUploadMode string    `json:"default_upload_mode"`
	KMSProvider       string    `json:"kms_provider"`
	KMSKeyRef         string    `json:"kms_key_ref"`
	CreatedAt         time.Time `json:"created_at"`
	UpdatedAt         time.Time `json:"updated_at"`
	Raw               map[string]any
}

type CreateAPIKeyRequest struct {
	Name                string     `json:"name"`
	Scopes              []string   `json:"scopes"`
	AllowedPathPrefixes []string   `json:"allowed_path_prefixes"`
	ExpiresAt           *time.Time `json:"expires_at,omitempty"`
}

type APIKeyResponse struct {
	ID                  string     `json:"id"`
	ClientID            string     `json:"client_id"`
	Name                string     `json:"name"`
	KeyPrefix           string     `json:"key_prefix"`
	APIKey              string     `json:"api_key"`
	Scopes              []string   `json:"scopes"`
	AllowedPathPrefixes []string   `json:"allowed_path_prefixes"`
	ExpiresAt           *time.Time `json:"expires_at"`
	CreatedAt           time.Time  `json:"created_at"`
	Raw                 map[string]any
}

type FileResponse struct {
	ID                 string         `json:"id"`
	ClientID           string         `json:"client_id"`
	LogicalPath        string         `json:"logical_path"`
	StorageObjectKey   string         `json:"storage_object_key"`
	Version            int            `json:"version"`
	OriginalFilename   string         `json:"original_filename"`
	MimeType           string         `json:"mime_type"`
	SizePlaintextBytes int64          `json:"size_plaintext_bytes"`
	SizeStoredBytes    int64          `json:"size_stored_bytes"`
	SHA256Plaintext    string         `json:"sha256_plaintext"`
	UploadMode         string         `json:"upload_mode"`
	Status             string         `json:"status"`
	CloudETag          string         `json:"cloud_etag"`
	ChunkSizeBytes     int            `json:"chunk_size_bytes"`
	CustomMetadata     map[string]any `json:"custom_metadata"`
	CreatedAt          time.Time      `json:"created_at"`
	SealedAt           *time.Time     `json:"sealed_at"`
	Raw                map[string]any
}

type ErrorEnvelope struct {
	Error struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func assertNoSecretKeysInJSON(t *testing.T, raw map[string]any, forbiddenKeys ...string) {
	t.Helper()
	for _, k := range forbiddenKeys {
		if _, exists := raw[k]; exists {
			t.Fatalf("JSON response leaked forbidden secret field %q", k)
		}
	}
}

func extractFirstString(raw map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := raw[k]; ok {
			if s, ok := v.(string); ok && s != "" {
				return s
			}
		}
	}
	return ""
}

func parseErrorEnvelope(t *testing.T, body []byte) ErrorEnvelope {
	t.Helper()
	var env ErrorEnvelope
	if err := json.Unmarshal(body, &env); err != nil {
		t.Fatalf("expected valid JSON error envelope, got %q: %v", string(body), err)
	}
	if strings.TrimSpace(env.Error.Code) == "" || strings.TrimSpace(env.Error.Message) == "" {
		t.Fatalf("expected non-empty error.code and error.message in %q", string(body))
	}
	return env
}

func doJSONRequest(t *testing.T, httpClient *http.Client, method, urlStr string, headers map[string]string, body io.Reader) (int, http.Header, []byte) {
	t.Helper()
	req, err := http.NewRequest(method, urlStr, body)
	if err != nil {
		t.Fatalf("failed creating request %s %s: %v", method, urlStr, err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		t.Fatalf("HTTP %s %s failed: %v", method, urlStr, err)
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("failed reading response body for %s %s: %v", method, urlStr, err)
	}
	return resp.StatusCode, resp.Header, respBody
}

func createClientRaw(t *testing.T, httpClient *http.Client, baseURL, adminToken string, payload []byte) (int, []byte) {
	t.Helper()
	headers := map[string]string{"Content-Type": "application/json"}
	if adminToken != "" {
		headers["Authorization"] = "Bearer " + adminToken
	}
	status, _, body := doJSONRequest(t, httpClient, http.MethodPost, baseURL+"/v1/admin/clients", headers, bytes.NewReader(payload))
	return status, body
}

func createClient(t *testing.T, env *TargetEnv, req CreateClientRequest) ClientResponse {
	t.Helper()
	payload, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("failed marshaling CreateClientRequest: %v", err)
	}
	status, body := createClientRaw(t, env.HTTP, env.BaseURL, env.AdminToken, payload)
	if status != http.StatusCreated {
		t.Fatalf("POST /v1/admin/clients returned %d (expected 201): %s", status, string(body))
	}

	var raw map[string]any
	if err := json.Unmarshal(body, &raw); err != nil {
		t.Fatalf("failed unmarshaling client response: %v (%s)", err, string(body))
	}
	assertNoSecretKeysInJSON(t, raw, "encrypted_kek", "cloud_credentials", "cloud_credentials_enc")

	var out ClientResponse
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("failed unmarshaling ClientResponse struct: %v", err)
	}
	if out.ID == "" {
		out.ID = extractFirstString(raw, "client_id")
	}
	out.Raw = raw
	assertUUIDv7(t, out.ID)
	return out
}

func createLocalClient(t *testing.T, env *TargetEnv, slugPrefix string) ClientResponse {
	t.Helper()
	return createClient(t, env, CreateClientRequest{
		Slug:          uniqueSlug(slugPrefix),
		Name:          "Tenant " + slugPrefix,
		CloudProvider: "LOCAL_DISK",
		BucketName:    uniqueBucket(slugPrefix),
		EnsureBucket:  true,
	})
}

func minioCredentialsMap(cfg E2EConfig) map[string]any {
	return map[string]any{
		"access_key_id":     cfg.MinIOAccessKey,
		"secret_access_key": cfg.MinIOSecretKey,
		"endpoint_url":      cfg.MinIOEndpoint,
		"use_path_style":    true,
	}
}

func createMinIOClient(t *testing.T, env *TargetEnv, slugPrefix string) ClientResponse {
	t.Helper()
	bucket := uniqueBucket(slugPrefix)
	registerBucketCleanup(t, env.S3, bucket)
	return createClient(t, env, CreateClientRequest{
		Slug:             uniqueSlug(slugPrefix),
		Name:             "MinIO Tenant " + slugPrefix,
		CloudProvider:    "AWS_S3",
		BucketName:       bucket,
		CloudRegion:      env.Config.MinIORegion,
		CloudCredentials: minioCredentialsMap(env.Config),
		EnsureBucket:     true,
	})
}

func issueAPIKeyRaw(t *testing.T, httpClient *http.Client, baseURL, adminToken, clientID string, payload []byte) (int, []byte) {
	t.Helper()
	headers := map[string]string{"Content-Type": "application/json"}
	if adminToken != "" {
		headers["Authorization"] = "Bearer " + adminToken
	}
	urlStr := fmt.Sprintf("%s/v1/admin/clients/%s/api-keys", baseURL, clientID)
	status, _, body := doJSONRequest(t, httpClient, http.MethodPost, urlStr, headers, bytes.NewReader(payload))
	return status, body
}

func issueAPIKey(t *testing.T, env *TargetEnv, clientID string, req CreateAPIKeyRequest) APIKeyResponse {
	t.Helper()
	payload, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("failed marshaling CreateAPIKeyRequest: %v", err)
	}
	status, body := issueAPIKeyRaw(t, env.HTTP, env.BaseURL, env.AdminToken, clientID, payload)
	if status != http.StatusCreated {
		t.Fatalf("POST /v1/admin/clients/%s/api-keys returned %d (expected 201): %s", clientID, status, string(body))
	}

	var raw map[string]any
	if err := json.Unmarshal(body, &raw); err != nil {
		t.Fatalf("failed unmarshaling API key response: %v (%s)", err, string(body))
	}
	assertNoSecretKeysInJSON(t, raw, "key_hash")

	var out APIKeyResponse
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("failed unmarshaling APIKeyResponse struct: %v", err)
	}
	if out.ID == "" {
		out.ID = extractFirstString(raw, "key_id")
	}
	if out.APIKey == "" {
		out.APIKey = extractFirstString(raw, "key", "secret", "plaintext_key", "token")
	}
	out.Raw = raw
	assertUUIDv7(t, out.ID)
	if out.APIKey == "" {
		t.Fatalf("expected plaintext API key returned on 201 Created, got JSON: %s", string(body))
	}
	return out
}

func issueFullAccessKey(t *testing.T, env *TargetEnv, clientID string) APIKeyResponse {
	t.Helper()
	return issueAPIKey(t, env, clientID, CreateAPIKeyRequest{
		Name:                "full-access-" + uniqueSuffix(),
		Scopes:              []string{"files:read", "files:write"},
		AllowedPathPrefixes: []string{"*"},
	})
}

func doUploadRaw(httpClient *http.Client, baseURL, authHeader, logicalPath, metadataHeader string, body io.Reader, contentLength int64) (int, []byte, error) {
	req, err := http.NewRequest(http.MethodPost, baseURL+"/v1/files/upload", body)
	if err != nil {
		return 0, nil, fmt.Errorf("failed building upload request: %w", err)
	}
	if authHeader != "" {
		req.Header.Set("Authorization", authHeader)
	}
	if logicalPath != "" {
		req.Header.Set("X-Logical-Path", logicalPath)
	}
	if metadataHeader != "" {
		req.Header.Set("X-File-Metadata", metadataHeader)
	}
	if contentLength >= 0 {
		req.ContentLength = contentLength
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("upload request failed: %w", err)
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp.StatusCode, nil, fmt.Errorf("failed reading upload response: %w", err)
	}
	return resp.StatusCode, respBody, nil
}

func uploadFileRaw(t *testing.T, httpClient *http.Client, baseURL, authHeader, logicalPath, metadataHeader string, body io.Reader, contentLength int64) (int, []byte) {
	t.Helper()
	st, respBody, err := doUploadRaw(httpClient, baseURL, authHeader, logicalPath, metadataHeader, body, contentLength)
	if err != nil {
		t.Fatalf("%v", err)
	}
	return st, respBody
}

func decodeFileResponse(body []byte) (FileResponse, error) {
	var raw map[string]any
	if err := json.Unmarshal(body, &raw); err != nil {
		return FileResponse{}, fmt.Errorf("failed unmarshaling file response: %w (%s)", err, string(body))
	}
	for _, k := range []string{"encrypted_dek", "nonce_prefix"} {
		if _, exists := raw[k]; exists {
			return FileResponse{}, fmt.Errorf("JSON response leaked forbidden secret field %q", k)
		}
	}

	var out FileResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return FileResponse{}, fmt.Errorf("failed unmarshaling FileResponse struct: %w", err)
	}
	if out.ID == "" {
		out.ID = extractFirstString(raw, "file_id")
	}
	out.Raw = raw

	u, err := uuid.Parse(out.ID)
	if err != nil {
		return FileResponse{}, fmt.Errorf("expected valid UUID file id, got %q: %w", out.ID, err)
	}
	if u.Version() != 7 || (u[8]>>6) != 2 {
		return FileResponse{}, fmt.Errorf("expected UUIDv7 file id, got %s (version=%d)", out.ID, u.Version())
	}
	return out, nil
}

func parseFileResponse(t *testing.T, body []byte) FileResponse {
	t.Helper()
	out, err := decodeFileResponse(body)
	if err != nil {
		t.Fatalf("%v", err)
	}
	return out
}

func uploadFile(t *testing.T, env *TargetEnv, apiKey, logicalPath string, data []byte, metadataJSON string) FileResponse {
	t.Helper()
	status, body := uploadFileRaw(t, env.HTTP, env.BaseURL, "ApiKey "+apiKey, logicalPath, metadataJSON, bytes.NewReader(data), int64(len(data)))
	if status != http.StatusCreated {
		t.Fatalf("POST /v1/files/upload (%s) returned %d (expected 201): %s", logicalPath, status, string(body))
	}
	return parseFileResponse(t, body)
}

func doDownloadRaw(httpClient *http.Client, baseURL, authHeader, fileID string) (int, http.Header, []byte, error) {
	req, err := http.NewRequest(http.MethodGet, fmt.Sprintf("%s/v1/files/%s/content", baseURL, fileID), nil)
	if err != nil {
		return 0, nil, nil, fmt.Errorf("failed creating download request: %w", err)
	}
	if authHeader != "" {
		req.Header.Set("Authorization", authHeader)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	data, readErr := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, data, readErr
}

func downloadFileRaw(t *testing.T, httpClient *http.Client, baseURL, authHeader, fileID string) (int, http.Header, []byte, error) {
	t.Helper()
	return doDownloadRaw(httpClient, baseURL, authHeader, fileID)
}

func downloadFile(t *testing.T, env *TargetEnv, apiKey, fileID string) (http.Header, []byte) {
	t.Helper()
	status, hdr, data, readErr := downloadFileRaw(t, env.HTTP, env.BaseURL, "ApiKey "+apiKey, fileID)
	if readErr != nil {
		t.Fatalf("GET /v1/files/%s/content read failed: %v", fileID, readErr)
	}
	if status != http.StatusOK {
		t.Fatalf("GET /v1/files/%s/content returned %d (expected 200): %s", fileID, status, string(data))
	}
	return hdr, data
}

// sendRawTCPHTTPRequest sends an unescaped HTTP/1.1 request over raw TCP so tests can
// verify server handling of control characters (e.g., \x00, \x7f, \n) in headers
// without Go's net/http client rejecting the header before transmission.
func sendRawTCPHTTPRequest(t *testing.T, baseURL, rawReq string) (int, string) {
	t.Helper()
	u, err := url.Parse(baseURL)
	if err != nil {
		t.Fatalf("invalid baseURL %q: %v", baseURL, err)
	}
	conn, err := net.DialTimeout("tcp", u.Host, 5*time.Second)
	if err != nil {
		t.Fatalf("raw TCP dial to %s failed: %v", u.Host, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	if _, err := io.WriteString(conn, rawReq); err != nil {
		t.Fatalf("raw TCP write failed: %v", err)
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("failed reading raw HTTP response: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

// --- Payload Generators ---

func makeDeterministicBytes(size int, seed byte) []byte {
	b := make([]byte, size)
	for i := range b {
		b[i] = byte((int(seed) + i*31 + i/251) & 0xff)
	}
	return b
}

func makeRandomBytes(t *testing.T, size int) []byte {
	t.Helper()
	b := make([]byte, size)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("failed generating %d random bytes: %v", size, err)
	}
	return b
}

func makePNGPayload(extraSize int) []byte {
	// Valid 8-byte PNG signature + IHDR chunk header so http.DetectContentType returns image/png.
	header := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 0x00, 0x00, 0x00, 0x0d, 'I', 'H', 'D', 'R'}
	out := make([]byte, len(header)+extraSize)
	copy(out, header)
	copy(out[len(header):], makeDeterministicBytes(extraSize, 0x55))
	return out
}

func makeJPEGPayload(extraSize int) []byte {
	header := []byte{0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 'J', 'F', 'I', 'F', 0x00}
	out := make([]byte, len(header)+extraSize)
	copy(out, header)
	copy(out[len(header):], makeDeterministicBytes(extraSize, 0x33))
	return out
}

func makeGIFPayload(extraSize int) []byte {
	header := []byte("GIF89a\x01\x00\x01\x00\x80\x00\x00\xff\xff\xff\x00\x00\x00!")
	out := make([]byte, len(header)+extraSize)
	copy(out, header)
	copy(out[len(header):], makeDeterministicBytes(extraSize, 0x44))
	return out
}

func makePDFPayload(invoiceID string, size int) []byte {
	prefix := fmt.Sprintf("%%PDF-1.7\n%% Arkhos E2E Invoice %s\n1 0 obj\n<< /Type /Catalog >>\nendobj\n", invoiceID)
	if size <= len(prefix) {
		return []byte(prefix)
	}
	out := make([]byte, size)
	copy(out, prefix)
	// Fill remaining bytes with printable ASCII comment lines so MIME detection stays application/pdf.
	for i := len(prefix); i < size; i++ {
		if i%64 == 0 {
			out[i] = '\n'
		} else {
			out[i] = byte('A' + (i % 26))
		}
	}
	return out
}

var apiKeyFormatRe = regexp.MustCompile(`^ak_live_[a-z0-9-]+_[0-9a-f]{32}$`)

package config_test

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zarathon/arkhos/internal/config"
)

func testEnv(overrides map[string]string) func(string) string {
	base := map[string]string{
		"ARKHOS_DATABASE_URL": "postgres://arkhos:supersecretdbpass@localhost:5433/arkhos?sslmode=disable",
		"ARKHOS_MASTER_KEY":   "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
		"ARKHOS_ADMIN_TOKEN":  "admin-secret-token-123",
	}
	for k, v := range overrides {
		if v == "" {
			delete(base, k)
		} else {
			base[k] = v
		}
	}
	return func(key string) string {
		return base[key]
	}
}

func TestLoadFromEnvValidMinimalHex(t *testing.T) {
	cfg, err := config.LoadFromEnv(testEnv(nil))
	if err != nil {
		t.Fatalf("LoadFromEnv failed: %v", err)
	}
	if cfg.Port != 8080 {
		t.Errorf("Port = %d, want 8080", cfg.Port)
	}
	if cfg.ListenAddr() != ":8080" {
		t.Errorf("ListenAddr() = %q, want :8080", cfg.ListenAddr())
	}
	if len(cfg.MasterKey) != 32 {
		t.Fatalf("len(MasterKey) = %d, want 32", len(cfg.MasterKey))
	}
	if cfg.LocalStorageDir != filepath.Clean("./data/storage") {
		t.Errorf("LocalStorageDir = %q, want %q", cfg.LocalStorageDir, filepath.Clean("./data/storage"))
	}
	if cfg.KMSCacheTTL != 5*time.Minute {
		t.Errorf("KMSCacheTTL = %v, want 5m", cfg.KMSCacheTTL)
	}
	if !cfg.AutoMigrate {
		t.Errorf("AutoMigrate = false, want true")
	}
	if cfg.LogLevel != slog.LevelInfo {
		t.Errorf("LogLevel = %v, want INFO", cfg.LogLevel)
	}
}

func TestLoadFromEnvMasterKeyBase64Variants(t *testing.T) {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = byte(0xA0 + i)
	}

	cases := []struct {
		name    string
		encoded string
	}{
		{name: "std base64 44 chars", encoded: base64.StdEncoding.EncodeToString(raw)},
		{name: "raw std base64 43 chars", encoded: base64.RawStdEncoding.EncodeToString(raw)},
		{name: "url base64", encoded: base64.URLEncoding.EncodeToString(raw)},
		{name: "raw url base64", encoded: base64.RawURLEncoding.EncodeToString(raw)},
		{name: "hex 64 chars", encoded: hex.EncodeToString(raw)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := config.LoadFromEnv(testEnv(map[string]string{
				"ARKHOS_MASTER_KEY": tc.encoded,
			}))
			if err != nil {
				t.Fatalf("LoadFromEnv(%s) failed: %v", tc.name, err)
			}
			if !bytes.Equal(cfg.MasterKey, raw) {
				t.Fatalf("decoded MasterKey mismatch")
			}
		})
	}
}

func TestLoadFromEnvOptionalOverrides(t *testing.T) {
	cfg, err := config.LoadFromEnv(testEnv(map[string]string{
		"ARKHOS_PORT":              "9090",
		"ARKHOS_LOCAL_STORAGE_DIR": "/var/lib/arkhos/",
		"ARKHOS_KMS_CACHE_TTL":     "2m",
		"ARKHOS_AUTO_MIGRATE":      "false",
		"ARKHOS_LOG_LEVEL":         "debug",
	}))
	if err != nil {
		t.Fatalf("LoadFromEnv failed: %v", err)
	}
	if cfg.Port != 9090 || cfg.ListenAddr() != ":9090" {
		t.Errorf("Port/ListenAddr = %d / %s, want 9090 / :9090", cfg.Port, cfg.ListenAddr())
	}
	if cfg.LocalStorageDir != "/var/lib/arkhos" {
		t.Errorf("LocalStorageDir = %q, want /var/lib/arkhos", cfg.LocalStorageDir)
	}
	if cfg.KMSCacheTTL != 2*time.Minute {
		t.Errorf("KMSCacheTTL = %v, want 2m", cfg.KMSCacheTTL)
	}
	if cfg.AutoMigrate {
		t.Errorf("AutoMigrate = true, want false")
	}
	if cfg.LogLevel != slog.LevelDebug {
		t.Errorf("LogLevel = %v, want DEBUG", cfg.LogLevel)
	}
}

func TestLoadFromEnvKMSCacheTTLZeroDisablesCache(t *testing.T) {
	cfg, err := config.LoadFromEnv(testEnv(map[string]string{
		"ARKHOS_KMS_CACHE_TTL": "0s",
	}))
	if err != nil {
		t.Fatalf("LoadFromEnv failed: %v", err)
	}
	if cfg.KMSCacheTTL != 0 {
		t.Errorf("KMSCacheTTL = %v, want 0", cfg.KMSCacheTTL)
	}
}

func TestLoadFromEnvValidationErrors(t *testing.T) {
	shortB64 := base64.StdEncoding.EncodeToString(make([]byte, 16))
	longRaw := make([]byte, 48)
	for i := range longRaw {
		longRaw[i] = byte(i + 1)
	}
	longB64 := base64.StdEncoding.EncodeToString(longRaw)

	cases := []struct {
		name      string
		overrides map[string]string
		wantInErr string
		notInErr  string
	}{
		{
			name:      "missing database url",
			overrides: map[string]string{"ARKHOS_DATABASE_URL": ""},
			wantInErr: "ARKHOS_DATABASE_URL",
		},
		{
			name:      "invalid database url scheme",
			overrides: map[string]string{"ARKHOS_DATABASE_URL": "http://localhost:5432/db"},
			wantInErr: "ARKHOS_DATABASE_URL",
		},
		{
			name:      "missing master key",
			overrides: map[string]string{"ARKHOS_MASTER_KEY": ""},
			wantInErr: "ARKHOS_MASTER_KEY",
		},
		{
			name:      "short hex master key",
			overrides: map[string]string{"ARKHOS_MASTER_KEY": "00112233445566778899aabbccddeeff"},
			wantInErr: "ARKHOS_MASTER_KEY",
			notInErr:  "00112233445566778899aabbccddeeff",
		},
		{
			name:      "short base64 master key",
			overrides: map[string]string{"ARKHOS_MASTER_KEY": shortB64},
			wantInErr: "ARKHOS_MASTER_KEY",
			notInErr:  shortB64,
		},
		{
			name:      "long base64 master key",
			overrides: map[string]string{"ARKHOS_MASTER_KEY": longB64},
			wantInErr: "ARKHOS_MASTER_KEY",
			notInErr:  longB64,
		},
		{
			name:      "malformed master key",
			overrides: map[string]string{"ARKHOS_MASTER_KEY": "not-a-valid-key!!!"},
			wantInErr: "ARKHOS_MASTER_KEY",
			notInErr:  "not-a-valid-key!!!",
		},
		{
			name:      "missing admin token",
			overrides: map[string]string{"ARKHOS_ADMIN_TOKEN": ""},
			wantInErr: "ARKHOS_ADMIN_TOKEN",
		},
		{
			name:      "whitespace admin token",
			overrides: map[string]string{"ARKHOS_ADMIN_TOKEN": "   "},
			wantInErr: "ARKHOS_ADMIN_TOKEN",
		},
		{
			name:      "non-numeric port",
			overrides: map[string]string{"ARKHOS_PORT": "abc"},
			wantInErr: "ARKHOS_PORT",
		},
		{
			name:      "zero port",
			overrides: map[string]string{"ARKHOS_PORT": "0"},
			wantInErr: "ARKHOS_PORT",
		},
		{
			name:      "negative port",
			overrides: map[string]string{"ARKHOS_PORT": "-5"},
			wantInErr: "ARKHOS_PORT",
		},
		{
			name:      "out of range port",
			overrides: map[string]string{"ARKHOS_PORT": "65536"},
			wantInErr: "ARKHOS_PORT",
		},
		{
			name:      "invalid kms cache ttl",
			overrides: map[string]string{"ARKHOS_KMS_CACHE_TTL": "notaduration"},
			wantInErr: "ARKHOS_KMS_CACHE_TTL",
		},
		{
			name:      "negative kms cache ttl",
			overrides: map[string]string{"ARKHOS_KMS_CACHE_TTL": "-1m"},
			wantInErr: "ARKHOS_KMS_CACHE_TTL",
		},
		{
			name:      "invalid auto migrate",
			overrides: map[string]string{"ARKHOS_AUTO_MIGRATE": "maybe"},
			wantInErr: "ARKHOS_AUTO_MIGRATE",
		},
		{
			name:      "invalid log level",
			overrides: map[string]string{"ARKHOS_LOG_LEVEL": "TRACE"},
			wantInErr: "ARKHOS_LOG_LEVEL",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := config.LoadFromEnv(testEnv(tc.overrides))
			if err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
			if !strings.Contains(err.Error(), tc.wantInErr) {
				t.Errorf("error %q should mention %q", err.Error(), tc.wantInErr)
			}
			if tc.notInErr != "" && strings.Contains(err.Error(), tc.notInErr) {
				t.Errorf("error leaked secret input %q: %q", tc.notInErr, err.Error())
			}
		})
	}
}

func TestSecretRedactionAndZeroMasterKeyAndLoad(t *testing.T) {
	const masterHex = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	const adminTok = "admin-secret-token-123"
	const dbPass = "supersecretdbpass"

	t.Setenv("ARKHOS_DATABASE_URL", "postgres://arkhos:"+dbPass+"@localhost:5433/arkhos?sslmode=disable")
	t.Setenv("ARKHOS_MASTER_KEY", masterHex)
	t.Setenv("ARKHOS_ADMIN_TOKEN", adminTok)
	t.Setenv("ARKHOS_LOG_LEVEL", "WARN")

	cfg, err := config.Load()
	if err != nil {
		t.Fatalf("Load() failed: %v", err)
	}
	if cfg.LogLevel != slog.LevelWarn {
		t.Errorf("LogLevel = %v, want WARN", cfg.LogLevel)
	}

	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, nil))
	logger.Info("config loaded", "cfg", cfg)
	logged := buf.String()
	formatted := fmt.Sprint(cfg)

	for _, output := range []string{logged, formatted} {
		if !strings.Contains(output, "[REDACTED]") {
			t.Errorf("output missing [REDACTED]: %s", output)
		}
		for _, secret := range []string{masterHex, adminTok, dbPass} {
			if strings.Contains(output, secret) {
				t.Errorf("secret %q leaked in output: %s", secret, output)
			}
		}
	}

	cfg.ZeroMasterKey()
	for i, b := range cfg.MasterKey {
		if b != 0 {
			t.Fatalf("MasterKey byte %d = %x after ZeroMasterKey, want 0", i, b)
		}
	}
}

func TestNilConfigSafetyAndQueryParamRedaction(t *testing.T) {
	var nilCfg *config.Config
	if got := nilCfg.ListenAddr(); got != "" {
		t.Errorf("(*Config)(nil).ListenAddr() = %q, want empty string", got)
	}
	if got := nilCfg.String(); got != "<nil>" {
		t.Errorf("(*Config)(nil).String() = %q, want <nil>", got)
	}
	if got := nilCfg.LogValue().String(); got != "<nil>" {
		t.Errorf("(*Config)(nil).LogValue() = %q, want <nil>", got)
	}
	nilCfg.ZeroMasterKey()

	cases := []struct {
		name   string
		dbURL  string
		secret string
	}{
		{
			name:   "lowercase password query param",
			dbURL:  "postgres://arkhos@localhost:5433/arkhos?sslmode=disable&password=leakme",
			secret: "leakme",
		},
		{
			name:   "mixed case Password and sslpassword query params",
			dbURL:  "postgres://arkhos@localhost:5433/arkhos?Password=leakpass1&SSLPASSWORD=leakssl2&sslmode=require",
			secret: "leakpass1",
		},
		{
			name:   "sslpassword query param",
			dbURL:  "postgres://arkhos@localhost:5433/arkhos?sslmode=require&sslpassword=leakssl2",
			secret: "leakssl2",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := config.LoadFromEnv(testEnv(map[string]string{
				"ARKHOS_DATABASE_URL": tc.dbURL,
			}))
			if err != nil {
				t.Fatalf("LoadFromEnv failed: %v", err)
			}

			var buf bytes.Buffer
			logger := slog.New(slog.NewJSONHandler(&buf, nil))
			logger.Info("config loaded", "cfg", cfg)
			logged := buf.String()
			formatted := fmt.Sprint(cfg)

			for _, out := range []string{logged, formatted} {
				if strings.Contains(out, tc.secret) {
					t.Errorf("query secret %q leaked in output: %s", tc.secret, out)
				}
				if !strings.Contains(out, "REDACTED") {
					t.Errorf("output missing REDACTED marker: %s", out)
				}
				if !strings.Contains(out, "sslmode=") {
					t.Errorf("non-secret query param sslmode missing in output: %s", out)
				}
			}
		})
	}
}

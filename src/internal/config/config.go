package config

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	defaultPort            = 8080
	defaultLocalStorageDir = "./data/storage"
	defaultKMSCacheTTL     = 5 * time.Minute
	defaultAutoMigrate     = true
	masterKeyByteLen       = 32
	redactedValue          = "[REDACTED]"
)

// Config holds validated runtime configuration loaded from environment variables.
type Config struct {
	Port            int
	DatabaseURL     string
	MasterKey       []byte
	AdminToken      string
	LocalStorageDir string
	KMSCacheTTL     time.Duration
	AutoMigrate     bool
	LogLevel        slog.Level
}

// Load reads and validates configuration from process environment variables.
func Load() (*Config, error) {
	return LoadFromEnv(os.Getenv)
}

// LoadFromEnv reads and validates configuration using the supplied lookup function.
func LoadFromEnv(getenv func(string) string) (*Config, error) {
	if getenv == nil {
		return nil, errors.New("config: getenv lookup function is required")
	}

	port := defaultPort
	if rawPort := strings.TrimSpace(getenv("ARKHOS_PORT")); rawPort != "" {
		parsed, err := strconv.Atoi(rawPort)
		if err != nil || parsed < 1 || parsed > 65535 {
			return nil, errors.New("config: ARKHOS_PORT must be an integer between 1 and 65535")
		}
		port = parsed
	}

	dbURL := strings.TrimSpace(getenv("ARKHOS_DATABASE_URL"))
	if err := validateDatabaseURL(dbURL); err != nil {
		return nil, err
	}

	rawMasterKey := strings.TrimSpace(getenv("ARKHOS_MASTER_KEY"))
	masterKey, err := decodeMasterKey(rawMasterKey)
	if err != nil {
		return nil, err
	}

	adminToken := strings.TrimSpace(getenv("ARKHOS_ADMIN_TOKEN"))
	if adminToken == "" {
		return nil, errors.New("config: ARKHOS_ADMIN_TOKEN is required")
	}

	localStorageDir := strings.TrimSpace(getenv("ARKHOS_LOCAL_STORAGE_DIR"))
	if localStorageDir == "" {
		localStorageDir = defaultLocalStorageDir
	}
	localStorageDir = filepath.Clean(localStorageDir)

	kmsCacheTTL := defaultKMSCacheTTL
	if rawTTL := strings.TrimSpace(getenv("ARKHOS_KMS_CACHE_TTL")); rawTTL != "" {
		parsedTTL, err := time.ParseDuration(rawTTL)
		if err != nil || parsedTTL < 0 {
			return nil, errors.New("config: ARKHOS_KMS_CACHE_TTL must be a non-negative duration")
		}
		kmsCacheTTL = parsedTTL
	}

	autoMigrate := defaultAutoMigrate
	if rawAutoMigrate := strings.TrimSpace(getenv("ARKHOS_AUTO_MIGRATE")); rawAutoMigrate != "" {
		parsedBool, err := strconv.ParseBool(rawAutoMigrate)
		if err != nil {
			return nil, errors.New("config: ARKHOS_AUTO_MIGRATE must be a valid boolean")
		}
		autoMigrate = parsedBool
	}

	logLevel := slog.LevelInfo
	if rawLevel := strings.TrimSpace(getenv("ARKHOS_LOG_LEVEL")); rawLevel != "" {
		parsedLevel, err := parseLogLevel(rawLevel)
		if err != nil {
			return nil, err
		}
		logLevel = parsedLevel
	}

	return &Config{
		Port:            port,
		DatabaseURL:     dbURL,
		MasterKey:       masterKey,
		AdminToken:      adminToken,
		LocalStorageDir: localStorageDir,
		KMSCacheTTL:     kmsCacheTTL,
		AutoMigrate:     autoMigrate,
		LogLevel:        logLevel,
	}, nil
}

// ListenAddr returns the TCP listen address in ":<port>" form.
func (c *Config) ListenAddr() string {
	if c == nil {
		return ""
	}
	return fmt.Sprintf(":%d", c.Port)
}

// LogValue implements slog.LogValuer and redacts all sensitive credentials.
func (c *Config) LogValue() slog.Value {
	if c == nil {
		return slog.StringValue("<nil>")
	}
	return slog.GroupValue(
		slog.Int("port", c.Port),
		slog.String("database_url", redactDatabaseURL(c.DatabaseURL)),
		slog.String("master_key", redactedValue),
		slog.String("admin_token", redactedValue),
		slog.String("local_storage_dir", c.LocalStorageDir),
		slog.Duration("kms_cache_ttl", c.KMSCacheTTL),
		slog.Bool("auto_migrate", c.AutoMigrate),
		slog.String("log_level", c.LogLevel.String()),
	)
}

// String implements fmt.Stringer and redacts all sensitive credentials.
func (c *Config) String() string {
	if c == nil {
		return "<nil>"
	}
	return fmt.Sprintf(
		"Config{Port:%d DatabaseURL:%s MasterKey:%s AdminToken:%s LocalStorageDir:%s KMSCacheTTL:%s AutoMigrate:%t LogLevel:%s}",
		c.Port,
		redactDatabaseURL(c.DatabaseURL),
		redactedValue,
		redactedValue,
		c.LocalStorageDir,
		c.KMSCacheTTL,
		c.AutoMigrate,
		c.LogLevel.String(),
	)
}

// ZeroMasterKey overwrites the in-memory MasterKey slice with zeros.
func (c *Config) ZeroMasterKey() {
	if c == nil {
		return
	}
	clear(c.MasterKey)
}

func validateDatabaseURL(raw string) error {
	if raw == "" {
		return errors.New("config: ARKHOS_DATABASE_URL is required")
	}
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil {
			return errors.New("config: ARKHOS_DATABASE_URL is not a valid PostgreSQL URL")
		}
		if u.Scheme != "postgres" && u.Scheme != "postgresql" {
			return errors.New("config: ARKHOS_DATABASE_URL scheme must be postgres or postgresql")
		}
		if u.Host == "" {
			return errors.New("config: ARKHOS_DATABASE_URL must include a host")
		}
	}
	return nil
}

func decodeMasterKey(raw string) ([]byte, error) {
	if raw == "" {
		return nil, errors.New("config: ARKHOS_MASTER_KEY is required")
	}

	if len(raw) == masterKeyByteLen*2 {
		if decoded, err := hex.DecodeString(raw); err == nil && len(decoded) == masterKeyByteLen {
			return decoded, nil
		}
	}

	encodings := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	}
	for _, enc := range encodings {
		decoded, err := enc.DecodeString(raw)
		if err == nil && len(decoded) == masterKeyByteLen {
			return decoded, nil
		}
	}

	return nil, errors.New("config: ARKHOS_MASTER_KEY must decode to exactly 32 bytes from hex or base64")
}

func parseLogLevel(raw string) (slog.Level, error) {
	switch strings.ToUpper(raw) {
	case "DEBUG":
		return slog.LevelDebug, nil
	case "INFO":
		return slog.LevelInfo, nil
	case "WARN", "WARNING":
		return slog.LevelWarn, nil
	case "ERROR":
		return slog.LevelError, nil
	default:
		return 0, fmt.Errorf("config: ARKHOS_LOG_LEVEL %q is invalid (expected DEBUG, INFO, WARN, or ERROR)", raw)
	}
}

func redactDatabaseURL(raw string) string {
	if raw == "" {
		return ""
	}
	if !strings.Contains(raw, "://") {
		return redactedValue
	}
	u, err := url.Parse(raw)
	if err != nil {
		return redactedValue
	}
	if u.User != nil {
		if _, hasPass := u.User.Password(); hasPass {
			u.User = url.UserPassword(u.User.Username(), redactedValue)
		}
	}
	if u.RawQuery != "" {
		q := u.Query()
		changed := false
		for k, vals := range q {
			if strings.EqualFold(k, "password") || strings.EqualFold(k, "sslpassword") {
				for i := range vals {
					vals[i] = redactedValue
				}
				changed = true
			}
		}
		if changed {
			u.RawQuery = q.Encode()
		}
	}
	return u.String()
}

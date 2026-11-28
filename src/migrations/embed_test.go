package migrations_test

import (
	"io/fs"
	"strings"
	"testing"

	"github.com/zarathon/arkhos/migrations"
)

func TestEmbeddedMigrationsContainCoreSchema(t *testing.T) {
	entries, err := fs.ReadDir(migrations.FS, ".")
	if err != nil {
		t.Fatalf("read embedded migrations dir: %v", err)
	}

	found := make(map[string]bool, len(entries))
	for _, entry := range entries {
		found[entry.Name()] = true
	}

	const upFile = "000001_init_core_schema.up.sql"
	const downFile = "000001_init_core_schema.down.sql"

	if !found[upFile] {
		t.Fatalf("missing embedded migration %s", upFile)
	}
	if !found[downFile] {
		t.Fatalf("missing embedded migration %s", downFile)
	}

	upBytes, err := fs.ReadFile(migrations.FS, upFile)
	if err != nil {
		t.Fatalf("read %s: %v", upFile, err)
	}
	upSQL := string(upBytes)
	for _, want := range []string{
		"CREATE TABLE IF NOT EXISTS clients",
		"CREATE TABLE IF NOT EXISTS client_api_keys",
		"CREATE TABLE IF NOT EXISTS files",
		"uq_files_client_logical_path_version",
	} {
		if !strings.Contains(upSQL, want) {
			t.Errorf("%s missing expected DDL fragment %q", upFile, want)
		}
	}

	downBytes, err := fs.ReadFile(migrations.FS, downFile)
	if err != nil {
		t.Fatalf("read %s: %v", downFile, err)
	}
	downSQL := string(downBytes)
	idxFiles := strings.Index(downSQL, "DROP TABLE IF EXISTS files")
	idxKeys := strings.Index(downSQL, "DROP TABLE IF EXISTS client_api_keys")
	idxClients := strings.Index(downSQL, "DROP TABLE IF EXISTS clients")
	if idxFiles < 0 || idxKeys < 0 || idxClients < 0 {
		t.Fatalf("%s missing expected DROP TABLE statements", downFile)
	}
	if !(idxFiles < idxKeys && idxKeys < idxClients) {
		t.Errorf("%s must drop tables in reverse dependency order (files -> client_api_keys -> clients)", downFile)
	}

	const j2Up = "000002_indexes_versioning_metadata.up.sql"
	const j2Down = "000002_indexes_versioning_metadata.down.sql"
	if !found[j2Up] || !found[j2Down] {
		t.Fatalf("missing Journey 2 migration files (%s / %s)", j2Up, j2Down)
	}
	j2UpBytes, err := fs.ReadFile(migrations.FS, j2Up)
	if err != nil {
		t.Fatalf("read %s: %v", j2Up, err)
	}
	for _, want := range []string{
		"(client_id, logical_path, version DESC)",
		"varchar_pattern_ops",
		"idx_files_custom_metadata_gin",
	} {
		if !strings.Contains(string(j2UpBytes), want) {
			t.Errorf("%s missing expected index DDL fragment %q", j2Up, want)
		}
	}

	const j4Up = "000003_client_path_policies.up.sql"
	const j4Down = "000003_client_path_policies.down.sql"
	if !found[j4Up] || !found[j4Down] {
		t.Fatalf("missing Journey 4 migration files (%s / %s)", j4Up, j4Down)
	}
	j4UpBytes, err := fs.ReadFile(migrations.FS, j4Up)
	if err != nil {
		t.Fatalf("read %s: %v", j4Up, err)
	}
	for _, want := range []string{
		"CREATE TABLE IF NOT EXISTS client_path_policies",
		"uq_client_path_policies_client_prefix",
		"idx_client_path_policies_client_id",
	} {
		if !strings.Contains(string(j4UpBytes), want) {
			t.Errorf("%s missing expected DDL fragment %q", j4Up, want)
		}
	}

	const j5Up = "000004_audit_logs.up.sql"
	const j5Down = "000004_audit_logs.down.sql"
	if !found[j5Up] || !found[j5Down] {
		t.Fatalf("missing Journey 5 migration files (%s / %s)", j5Up, j5Down)
	}
	j5UpBytes, err := fs.ReadFile(migrations.FS, j5Up)
	if err != nil {
		t.Fatalf("read %s: %v", j5Up, err)
	}
	for _, want := range []string{
		"CREATE TABLE IF NOT EXISTS audit_logs",
		"uq_audit_logs_chain_seq",
		"idx_audit_logs_chain_seq",
		"idx_audit_logs_client_id",
	} {
		if !strings.Contains(string(j5UpBytes), want) {
			t.Errorf("%s missing expected DDL fragment %q", j5Up, want)
		}
	}
	j5DownBytes, err := fs.ReadFile(migrations.FS, j5Down)
	if err != nil {
		t.Fatalf("read %s: %v", j5Down, err)
	}
	if !strings.Contains(string(j5DownBytes), "DROP TABLE IF EXISTS audit_logs") {
		t.Errorf("%s missing DROP TABLE IF EXISTS audit_logs", j5Down)
	}
}

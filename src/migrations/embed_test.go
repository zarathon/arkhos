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
}

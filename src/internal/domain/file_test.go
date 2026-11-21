package domain_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/zarathon/arkhos/internal/domain"
)

func TestSanitizeLogicalPathValid(t *testing.T) {
	cases := []struct {
		name     string
		raw      string
		wantPath string
		wantDir  string
		wantFile string
	}{
		{
			name:     "nested path",
			raw:      "financeiro/2026/11/nf-123.pdf",
			wantPath: "financeiro/2026/11/nf-123.pdf",
			wantDir:  "financeiro/2026/11",
			wantFile: "nf-123.pdf",
		},
		{
			name:     "single leading slash",
			raw:      "/financeiro/2026/nf.pdf",
			wantPath: "financeiro/2026/nf.pdf",
			wantDir:  "financeiro/2026",
			wantFile: "nf.pdf",
		},
		{
			name:     "root level file",
			raw:      "report.pdf",
			wantPath: "report.pdf",
			wantDir:  "",
			wantFile: "report.pdf",
		},
		{
			name:     "root level with leading slash",
			raw:      "/report.pdf",
			wantPath: "report.pdf",
			wantDir:  "",
			wantFile: "report.pdf",
		},
		{
			name:     "dotfile",
			raw:      "cfg/.env",
			wantPath: "cfg/.env",
			wantDir:  "cfg",
			wantFile: ".env",
		},
		{
			name:     "double dot inside filename",
			raw:      "docs/v1..2.pdf",
			wantPath: "docs/v1..2.pdf",
			wantDir:  "docs",
			wantFile: "v1..2.pdf",
		},
		{
			name:     "internal spaces",
			raw:      "my folder/invoice 2026.pdf",
			wantPath: "my folder/invoice 2026.pdf",
			wantDir:  "my folder",
			wantFile: "invoice 2026.pdf",
		},
		{
			name:     "exact 987 rune and byte boundary",
			raw:      strings.Repeat("d/", 492) + "abc",
			wantPath: strings.Repeat("d/", 492) + "abc",
			wantDir:  strings.TrimSuffix(strings.Repeat("d/", 492), "/"),
			wantFile: "abc",
		},
		{
			name:     "exact 218 byte ASCII filename boundary",
			raw:      "dir/" + strings.Repeat("a", 218),
			wantPath: "dir/" + strings.Repeat("a", 218),
			wantDir:  "dir",
			wantFile: strings.Repeat("a", 218),
		},
		{
			name:     "exact 218 byte UTF-8 filename boundary",
			raw:      "dir/" + strings.Repeat("é", 109),
			wantPath: "dir/" + strings.Repeat("é", 109),
			wantDir:  "dir",
			wantFile: strings.Repeat("é", 109),
		},
		{
			name:     "exact 987 UTF-8 byte multi-byte path boundary",
			raw:      strings.Repeat("é/", 328) + "abc",
			wantPath: strings.Repeat("é/", 328) + "abc",
			wantDir:  strings.TrimSuffix(strings.Repeat("é/", 328), "/"),
			wantFile: "abc",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cleanPath, dir, filename, err := domain.SanitizeLogicalPath(tc.raw)
			if err != nil {
				t.Fatalf("unexpected error for %q: %v", tc.raw, err)
			}
			if cleanPath != tc.wantPath || dir != tc.wantDir || filename != tc.wantFile {
				t.Errorf("got (%q, %q, %q), want (%q, %q, %q)",
					cleanPath, dir, filename, tc.wantPath, tc.wantDir, tc.wantFile)
			}

			// SanitizeLogicalPath must be strictly idempotent on any accepted cleanPath.
			reClean, reDir, reFile, reErr := domain.SanitizeLogicalPath(cleanPath)
			if reErr != nil {
				t.Fatalf("re-sanitize(%q) failed: %v", cleanPath, reErr)
			}
			if reClean != cleanPath || reDir != dir || reFile != filename {
				t.Errorf("re-sanitize(%q) = (%q, %q, %q), want (%q, %q, %q)",
					cleanPath, reClean, reDir, reFile, cleanPath, dir, filename)
			}
		})
	}
}

func TestSanitizeLogicalPathInvalid(t *testing.T) {
	cases := []struct {
		name string
		raw  string
	}{
		{name: "empty", raw: ""},
		{name: "bare slash", raw: "/"},
		{name: "whitespace only", raw: "   "},
		{name: "leading space", raw: " a/b.pdf"},
		{name: "leading space after slash", raw: "/ a.pdf"},
		{name: "trailing space", raw: "a/b.pdf "},
		{name: "nbsp leading", raw: "\u00a0a.pdf"},
		{name: "nbsp leading after slash", raw: "/\u00a0a.pdf"},
		{name: "slash space tab", raw: "/ \t"},
		{name: "slash spaces only", raw: "/   "},
		{name: "dotdot alone", raw: ".."},
		{name: "dotdot prefix", raw: "../a.pdf"},
		{name: "dotdot after slash", raw: "/../a.pdf"},
		{name: "dotdot middle", raw: "a/../b.pdf"},
		{name: "dotdot end", raw: "a/.."},
		{name: "dotdot multi", raw: "a/b/../../c.pdf"},
		{name: "dot alone", raw: "."},
		{name: "dot prefix", raw: "./a.pdf"},
		{name: "dot after slash", raw: "/./a.pdf"},
		{name: "dot middle", raw: "a/./b.pdf"},
		{name: "dot end", raw: "a/."},
		{name: "double slash alone", raw: "//"},
		{name: "double slash prefix", raw: "//a/b.pdf"},
		{name: "double slash middle", raw: "a//b.pdf"},
		{name: "double slash with leading slash", raw: "/a//b.pdf"},
		{name: "double slash suffix", raw: "a/b//"},
		{name: "trailing slash single", raw: "finance/"},
		{name: "trailing slash nested", raw: "a/b/"},
		{name: "backslash", raw: `a\b.pdf`},
		{name: "backslash traversal", raw: `..\secret.pdf`},
		{name: "backslash nested", raw: `a/b\c.pdf`},
		{name: "null byte", raw: "a/b\x00c.pdf"},
		{name: "newline", raw: "a/\nb.pdf"},
		{name: "carriage return", raw: "a/\rb.pdf"},
		{name: "tab", raw: "a/\tb.pdf"},
		{name: "ctrl 0x01", raw: "a/\x01b.pdf"},
		{name: "ctrl 0x1f", raw: "a/\x1fb.pdf"},
		{name: "del 0x7f", raw: "a/\x7fb.pdf"},
		{name: "c1 ctrl 0x80", raw: "a/\u0080b.pdf"},
		{name: "c1 ctrl 0x85", raw: "a/\u0085b.pdf"},
		{name: "c1 ctrl 0x9f", raw: "a/\u009fb.pdf"},
		{name: "invalid utf8", raw: "\xff\xfe/a.pdf"},
		{name: "filename over 218 ascii bytes", raw: "dir/" + strings.Repeat("a", 219)},
		{name: "filename over 218 utf8 bytes", raw: "dir/" + strings.Repeat("é", 109) + "a"},
		{name: "path over 987 ascii bytes", raw: strings.Repeat("d/", 492) + "abcd"},
		{name: "path over 987 utf8 bytes with fewer than 987 runes", raw: strings.Repeat("é/", 328) + "abcd"},
		{name: "path multi-byte 733 runes over 987 bytes", raw: strings.Repeat("é/", 366) + "a"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, _, err := domain.SanitizeLogicalPath(tc.raw)
			if !errors.Is(err, domain.ErrInvalidPath) {
				t.Fatalf("SanitizeLogicalPath(%q) err = %v, want ErrInvalidPath", tc.raw, err)
			}
		})
	}
}

func TestBuildStorageObjectKey(t *testing.T) {
	id := uuid.MustParse("01934a1b-2c3d-7000-8000-000000000001")

	if got := domain.BuildStorageObjectKey("financeiro/2026", id, "nf.pdf"); got != "financeiro/2026/01934a1b-2c3d-7000-8000-000000000001_nf.pdf" {
		t.Errorf("nested key = %q", got)
	}
	if got := domain.BuildStorageObjectKey("", id, "report.pdf"); got != "01934a1b-2c3d-7000-8000-000000000001_report.pdf" {
		t.Errorf("root key = %q", got)
	}
	if got := domain.BuildStorageObjectKey("/financeiro/", id, "nf.pdf"); got != "financeiro/01934a1b-2c3d-7000-8000-000000000001_nf.pdf" {
		t.Errorf("trimmed dir key = %q", got)
	}

	_, maxDir, maxFile, err := domain.SanitizeLogicalPath(strings.Repeat("é/", 328) + "abc")
	if err != nil {
		t.Fatalf("SanitizeLogicalPath max path failed: %v", err)
	}
	maxKey := domain.BuildStorageObjectKey(maxDir, id, maxFile)
	if len(maxKey) > 1024 {
		t.Errorf("maxKey byte len = %d, want <= 1024", len(maxKey))
	}

	_, leafDir, leafFile, err := domain.SanitizeLogicalPath("dir/" + strings.Repeat("é", 109))
	if err != nil {
		t.Fatalf("SanitizeLogicalPath max filename failed: %v", err)
	}
	leafKey := domain.BuildStorageObjectKey(leafDir, id, leafFile)
	leafName := strings.TrimPrefix(leafKey, "dir/")
	if len(leafName) != 255 {
		t.Errorf("leafName byte len = %d, want 255", len(leafName))
	}
}

func TestFileStatusIsValid(t *testing.T) {
	valid := []domain.FileStatus{
		domain.FileStatusPendingUpload,
		domain.FileStatusSealed,
		domain.FileStatusExpired,
		domain.FileStatusCorrupted,
		domain.FileStatusDeleted,
		domain.FileStatusShredded,
	}
	for _, s := range valid {
		if !s.IsValid() {
			t.Errorf("%q.IsValid() = false, want true", s)
		}
	}
	for _, s := range []domain.FileStatus{"", "ACTIVE", "sealed"} {
		if s.IsValid() {
			t.Errorf("%q.IsValid() = true, want false", s)
		}
	}
}

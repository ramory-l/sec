package store

import (
	"strings"
	"testing"
)

func TestListMasked(t *testing.T) {
	raw := []byte(`env:
    API_KEY: ENC[AES256_GCM,data:abc,type:str]
    OTHER: ENC[AES256_GCM,data:def,type:str]
projects:
    demo:
        DSN: ENC[AES256_GCM,data:ghi,type:str]
files: {}
sops:
    age:
        - recipient: age1test
`)
	out, err := ListMasked(raw)
	if err != nil {
		t.Fatalf("ListMasked failed: %v", err)
	}
	got := string(out)
	if strings.Contains(got, "sops:") || strings.Contains(got, "ENC[") {
		t.Fatalf("output leaked sops block or ciphertext:\n%s", got)
	}
	for _, want := range []string{"API_KEY: <encrypted>", "OTHER: <encrypted>", "DSN: <encrypted>", "files: {}"} {
		if !strings.Contains(got, want) {
			t.Fatalf("expected %q in output:\n%s", want, got)
		}
	}
}

func TestGetAndSectionMap(t *testing.T) {
	plain := []byte(`env:
  FOO: "bar baz"
  QUOTED: "it's $SAFE"
projects:
  app:
    TOKEN: "secret-123"
  empty: {}
files:
  cert: |
    line1
    line2
`)

	v, err := Get(plain, "env.FOO")
	if err != nil || v != "bar baz" {
		t.Fatalf("Get env.FOO = %q, %v", v, err)
	}
	if _, err := Get(plain, "env.MISSING"); err == nil {
		t.Fatal("expected error for missing key")
	}
	if _, err := Get(plain, "projects.app"); err == nil {
		t.Fatal("expected error for non-scalar node")
	}

	entries, err := SectionMap(plain, "env")
	if err != nil || len(entries) != 2 {
		t.Fatalf("SectionMap env = %+v, %v", entries, err)
	}
	exports, err := FormatShellExports(entries)
	if err != nil {
		t.Fatalf("FormatShellExports failed: %v", err)
	}
	want := "export FOO='bar baz'\nexport QUOTED='it'\\''s $SAFE'\n"
	if exports != want {
		t.Fatalf("exports mismatch:\ngot:\n%s\nwant:\n%s", exports, want)
	}

	emptyEntries, err := SectionMap(plain, "projects.empty")
	if err != nil || len(emptyEntries) != 0 {
		t.Fatalf("expected empty slice, got %+v, %v", emptyEntries, err)
	}

	if _, err := FormatShellExports([]Entry{{Key: "BAD-KEY", Value: "x"}}); err == nil {
		t.Fatal("expected error for invalid env key")
	}
}

func TestSetAndUnset(t *testing.T) {
	initial := []byte("env:\n  FOO: old\nprojects: {}\nfiles: {}\n")

	// Update existing key
	updated, err := Set(initial, "env.FOO", "new")
	if err != nil {
		t.Fatalf("Set update failed: %v", err)
	}
	if got, err := Get(updated, "env.FOO"); err != nil || got != "new" {
		t.Fatalf("Get env.FOO = %q, %v", got, err)
	}

	// Create nested project key automatically (converts `{}` flow mapping)
	updated, err = Set(updated, "projects.vpnbot.DB_DSN", "postgres://user:pass@host/db")
	if err != nil {
		t.Fatalf("Set nested failed: %v", err)
	}
	if got, err := Get(updated, "projects.vpnbot.DB_DSN"); err != nil || got != "postgres://user:pass@host/db" {
		t.Fatalf("Get nested = %q, %v", got, err)
	}

	// Multi-line file value
	updated, err = Set(updated, "files.key_json", "{\n  \"a\": 1\n}\n")
	if err != nil {
		t.Fatalf("Set multiline failed: %v", err)
	}
	if got, err := Get(updated, "files.key_json"); err != nil || got != "{\n  \"a\": 1\n}\n" {
		t.Fatalf("Get multiline = %q, %v", got, err)
	}

	// Reject invalid env var name under env/projects
	if _, err := Set(updated, "env.BAD-NAME", "x"); err == nil {
		t.Fatal("expected error for invalid env var name")
	}

	// Unset existing key
	updated, removed, err := Unset(updated, "env.FOO")
	if err != nil || !removed {
		t.Fatalf("Unset env.FOO: removed=%v err=%v", removed, err)
	}
	if _, err := Get(updated, "env.FOO"); err == nil {
		t.Fatal("expected env.FOO to be removed")
	}

	// Unset missing key returns removed=false
	if _, removed, err := Unset(updated, "env.NOPE"); err != nil || removed {
		t.Fatalf("expected removed=false, got removed=%v err=%v", removed, err)
	}
}

func TestParseDotenv(t *testing.T) {
	raw := []byte(`
# comment line
export FOO=bar
QUOTED_SINGLE='hello # not comment'
QUOTED_DOUBLE="line1\nline2 \"ok\""
UNQUOTED_WITH_COMMENT=abc123 # trailing comment
FOO=override
`)
	entries, err := ParseDotenv(raw)
	if err != nil {
		t.Fatalf("ParseDotenv failed: %v", err)
	}
	if len(entries) != 4 {
		t.Fatalf("expected 4 entries, got %d: %+v", len(entries), entries)
	}
	want := []Entry{
		{Key: "FOO", Value: "override"},
		{Key: "QUOTED_SINGLE", Value: "hello # not comment"},
		{Key: "QUOTED_DOUBLE", Value: "line1\nline2 \"ok\""},
		{Key: "UNQUOTED_WITH_COMMENT", Value: "abc123"},
	}
	for i := range want {
		if entries[i] != want[i] {
			t.Fatalf("entry %d = %+v, want %+v", i, entries[i], want[i])
		}
	}
}

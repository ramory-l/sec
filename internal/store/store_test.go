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

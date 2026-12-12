package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ramory-l/sec/internal/config"
)

type fakeKeychain struct{ key string }

func (f fakeKeychain) ResolveAgeKey(string, string) (string, error) { return f.key, nil }

type fakeSops struct {
	plain []byte
}

func (f fakeSops) Decrypt(string, string) ([]byte, error) { return f.plain, nil }
func (f fakeSops) Edit(string, string) error              { return nil }

func TestCLICommands(t *testing.T) {
	tmp := t.TempDir()
	encPath := filepath.Join(tmp, "secrets.enc.yaml")
	rawEncrypted := []byte("env:\n  FOO: ENC[mock]\nprojects:\n  demo:\n    APP_SECRET: ENC[mock]\nfiles:\n  key_json: ENC[mock]\nsops:\n  version: 3.13.3\n")
	if err := os.WriteFile(encPath, rawEncrypted, 0o600); err != nil {
		t.Fatal(err)
	}

	plain := []byte("env:\n  FOO: hello world\nprojects:\n  demo:\n    APP_SECRET: top-secret-val\nfiles:\n  key_json: '{\"ok\":true}'\n")

	newApp := func() (*bytes.Buffer, *bytes.Buffer, App) {
		var out, errBuf bytes.Buffer
		return &out, &errBuf, App{
			Build:    BuildInfo{Version: "0.1.0"},
			Stdout:   &out,
			Stderr:   &errBuf,
			Keychain: fakeKeychain{key: "AGE-SECRET-KEY-TEST"},
			Sops:     fakeSops{plain: plain},
			Config: config.Options{
				FlagFile: encPath,
				HomeDir:  tmp,
				WorkDir:  tmp,
				Getenv:   func(string) string { return "" },
			},
		}
	}

	// 1. list
	out, _, app := newApp()
	if err := app.Run([]string{"list"}); err != nil {
		t.Fatalf("list failed: %v", err)
	}
	if !strings.Contains(out.String(), "FOO: <encrypted>") || strings.Contains(out.String(), "sops:") {
		t.Fatalf("unexpected list output:\n%s", out.String())
	}

	// 2. get
	out, _, app = newApp()
	if err := app.Run([]string{"get", "env.FOO"}); err != nil {
		t.Fatalf("get failed: %v", err)
	}
	if got := strings.TrimSpace(out.String()); got != "hello world" {
		t.Fatalf("get = %q, want %q", got, "hello world")
	}

	// 3. env
	out, _, app = newApp()
	if err := app.Run([]string{"env"}); err != nil {
		t.Fatalf("env failed: %v", err)
	}
	if got := out.String(); got != "export FOO='hello world'\n" {
		t.Fatalf("env = %q", got)
	}

	// 4. run: injects project secret and strips SOPS_AGE_KEY
	t.Setenv("SOPS_AGE_KEY", "SHOULD_NOT_LEAK")
	out, _, app = newApp()
	if err := app.Run([]string{"run", "demo", "--", "/bin/sh", "-c", `printf "%s|%s" "$APP_SECRET" "${SOPS_AGE_KEY:-UNSET}"`}); err != nil {
		t.Fatalf("run failed: %v", err)
	}
	if got := out.String(); got != "top-secret-val|UNSET" {
		t.Fatalf("run output = %q, want %q", got, "top-secret-val|UNSET")
	}

	// 5. file: writes temp 0600 file, substitutes {}, cleans up after exit
	out, _, app = newApp()
	if err := app.Run([]string{"file", "key_json", "--", "/bin/sh", "-c", `printf "%s|%s" "$1" "$(cat "$1")"`, "_", "{}"}); err != nil {
		t.Fatalf("file failed: %v", err)
	}
	parts := strings.SplitN(out.String(), "|", 2)
	if len(parts) != 2 || parts[1] != `{"ok":true}` {
		t.Fatalf("unexpected file output: %q", out.String())
	}
	if _, err := os.Stat(parts[0]); !os.IsNotExist(err) {
		t.Fatalf("temp file %q was not cleaned up", parts[0])
	}
}

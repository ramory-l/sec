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
	plain       []byte
	lastWritten *[]byte
	calls       *int
	err         error
}

func (f fakeSops) Decrypt(string, string) ([]byte, error) {
	if f.calls != nil {
		*f.calls++
	}
	if f.err != nil {
		return nil, f.err
	}
	if f.lastWritten != nil && len(*f.lastWritten) > 0 {
		return *f.lastWritten, nil
	}
	return f.plain, nil
}

func (f fakeSops) Encrypt(_ string, _ string, plaintextYAML []byte) ([]byte, error) {
	if f.err != nil {
		return nil, f.err
	}
	cp := append([]byte(nil), plaintextYAML...)
	if f.lastWritten != nil {
		*f.lastWritten = cp
	}
	return cp, nil
}

func (f fakeSops) Edit(string, string) error { return nil }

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

func TestCLIInit(t *testing.T) {
	tmp := t.TempDir()
	encPath := filepath.Join(tmp, "secrets.enc.yaml")
	if err := os.WriteFile(encPath, []byte("env:\n  FOO: ENC[mock]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	plain := []byte("env:\n  FOO: bar baz\n")

	// 1. First init exports env + _SEC_LOADED='1'
	calls := 0
	var out bytes.Buffer
	app := App{
		Stdout:   &out,
		Keychain: fakeKeychain{key: "AGE-SECRET-KEY-TEST"},
		Sops:     fakeSops{plain: plain, calls: &calls},
		Config: config.Options{
			FlagFile: encPath,
			HomeDir:  tmp,
			WorkDir:  tmp,
			Getenv:   func(string) string { return "" },
		},
	}
	if err := app.Run([]string{"init", "zsh"}); err != nil {
		t.Fatalf("init zsh failed: %v", err)
	}
	want := "export FOO='bar baz'\nexport _SEC_LOADED='1'\n"
	if out.String() != want {
		t.Fatalf("init zsh:\ngot:\n%s\nwant:\n%s", out.String(), want)
	}
	if calls != 1 {
		t.Fatalf("expected 1 decrypt call, got %d", calls)
	}

	// 2. When _SEC_LOADED=1, init is a no-op and does NOT call Decrypt
	out.Reset()
	app.Config.Getenv = func(k string) string {
		if k == "_SEC_LOADED" {
			return "1"
		}
		return ""
	}
	if err := app.Run([]string{"init"}); err != nil {
		t.Fatalf("guarded init failed: %v", err)
	}
	if out.Len() != 0 || calls != 1 {
		t.Fatalf("expected no-op, got out=%q calls=%d", out.String(), calls)
	}

	// 3. --force bypasses _SEC_LOADED=1
	if err := app.Run([]string{"init", "--force", "fish"}); err != nil {
		t.Fatalf("init --force fish failed: %v", err)
	}
	wantFish := "set -gx FOO 'bar baz'\nset -gx _SEC_LOADED '1'\n"
	if out.String() != wantFish || calls != 2 {
		t.Fatalf("init --force fish:\ngot:\n%s\nwant:\n%s\ncalls=%d", out.String(), wantFish, calls)
	}

	// 4. Missing file fails silently unless --strict is passed
	out.Reset()
	app.Config.FlagFile = filepath.Join(tmp, "missing.enc.yaml")
	app.Config.Getenv = func(string) string { return "" }
	if err := app.Run([]string{"init"}); err != nil || out.Len() != 0 {
		t.Fatalf("expected silent no-op on missing file, got err=%v out=%q", err, out.String())
	}
	if err := app.Run([]string{"init", "--strict"}); err == nil {
		t.Fatal("expected error with --strict on missing file")
	}
}

func TestCLISetImportUnset(t *testing.T) {
	tmp := t.TempDir()
	encPath := filepath.Join(tmp, "secrets.enc.yaml")
	initial := []byte("env:\n  EXISTING: one\nprojects: {}\nfiles: {}\n")
	if err := os.WriteFile(encPath, initial, 0o600); err != nil {
		t.Fatal(err)
	}

	var state []byte
	newApp := func(stdin string) (*bytes.Buffer, App) {
		var out bytes.Buffer
		return &out, App{
			Stdin:    strings.NewReader(stdin),
			Stdout:   &out,
			Keychain: fakeKeychain{key: "AGE-SECRET-KEY-TEST"},
			Sops:     fakeSops{plain: initial, lastWritten: &state},
			Config: config.Options{
				FlagFile: encPath,
				HomeDir:  tmp,
				WorkDir:  tmp,
				Getenv:   func(string) string { return "" },
			},
		}
	}

	// 1. set env key from stdin (trims trailing newline, never prints secret)
	out, app := newApp("super-secret-value\n")
	if err := app.Run([]string{"set", "env.NEW_TOKEN"}); err != nil {
		t.Fatalf("set failed: %v", err)
	}
	if out.String() != "updated env.NEW_TOKEN\n" || strings.Contains(out.String(), "super-secret-value") {
		t.Fatalf("unexpected set output: %q", out.String())
	}

	out, app = newApp("")
	if err := app.Run([]string{"get", "env.NEW_TOKEN"}); err != nil {
		t.Fatalf("get after set failed: %v", err)
	}
	if got := strings.TrimSpace(out.String()); got != "super-secret-value" {
		t.Fatalf("got %q, want %q", got, "super-secret-value")
	}

	// 2. import dotenv with --rm into projects.vpnbot
	dotenvPath := filepath.Join(tmp, "creds.env")
	if err := os.WriteFile(dotenvPath, []byte("DB_DSN=postgres://x\nAPI_KEY='secret-k'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, app = newApp("")
	if err := app.Run([]string{"import", dotenvPath, "projects.vpnbot", "--rm"}); err != nil {
		t.Fatalf("import failed: %v", err)
	}
	if out.String() != "imported 2 key(s) into projects.vpnbot (DB_DSN, API_KEY)\n" {
		t.Fatalf("unexpected import output: %q", out.String())
	}
	if _, err := os.Stat(dotenvPath); !os.IsNotExist(err) {
		t.Fatalf("source dotenv file was not removed by --rm")
	}

	out, app = newApp("")
	if err := app.Run([]string{"get", "projects.vpnbot.API_KEY"}); err != nil {
		t.Fatalf("get imported failed: %v", err)
	}
	if got := strings.TrimSpace(out.String()); got != "secret-k" {
		t.Fatalf("got %q, want %q", got, "secret-k")
	}

	// 3. unset removes key
	out, app = newApp("")
	if err := app.Run([]string{"unset", "env.NEW_TOKEN"}); err != nil {
		t.Fatalf("unset failed: %v", err)
	}
	if out.String() != "removed env.NEW_TOKEN\n" {
		t.Fatalf("unexpected unset output: %q", out.String())
	}
	out, app = newApp("")
	if err := app.Run([]string{"get", "env.NEW_TOKEN"}); err == nil {
		t.Fatal("expected error after unset")
	}
}

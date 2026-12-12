package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestResolvePriority(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	workParent := filepath.Join(tmp, "repo")
	workSub := filepath.Join(workParent, "nested", "dir")
	if err := os.MkdirAll(workSub, 0o755); err != nil {
		t.Fatal(err)
	}

	walkFile := filepath.Join(workParent, DefaultFileName)
	if err := os.WriteFile(walkFile, []byte("env: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cfgDir := filepath.Join(home, ".config", "sec")
	if err := os.MkdirAll(cfgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cfgYaml := "file: ~/vault/secrets.enc.yaml\nkeychain_service: custom-svc\nkeychain_account: custom-acc\n"
	if err := os.WriteFile(filepath.Join(cfgDir, "config.yaml"), []byte(cfgYaml), 0o600); err != nil {
		t.Fatal(err)
	}

	emptyEnv := func(string) string { return "" }

	// 1. Flag wins over everything
	res, err := Resolve(Options{
		FlagFile: "~/flag.enc.yaml",
		HomeDir:  home,
		WorkDir:  workSub,
		Getenv:   func(k string) string { if k == "SEC_FILE" { return "/env.enc.yaml" }; return "" },
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	wantFlag := filepath.Join(home, "flag.enc.yaml")
	if res.File != wantFlag {
		t.Fatalf("got %q, want %q", res.File, wantFlag)
	}
	if res.KeychainService != "custom-svc" || res.KeychainAccount != "custom-acc" {
		t.Fatalf("unexpected keychain settings: %+v", res)
	}

	// 2. SEC_FILE wins over config.yaml and walk-up
	res, err = Resolve(Options{
		HomeDir: home,
		WorkDir: workSub,
		Getenv:  func(k string) string { if k == "SEC_FILE" { return "~/env.enc.yaml" }; return "" },
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if want := filepath.Join(home, "env.enc.yaml"); res.File != want {
		t.Fatalf("got %q, want %q", res.File, want)
	}

	// 3. config.yaml wins over walk-up
	res, err = Resolve(Options{
		HomeDir: home,
		WorkDir: workSub,
		Getenv:  emptyEnv,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if want := filepath.Join(home, "vault", "secrets.enc.yaml"); res.File != want {
		t.Fatalf("got %q, want %q", res.File, want)
	}

	// 4. Walk-up finds secrets.enc.yaml when config.yaml has no file
	if err := os.Remove(filepath.Join(cfgDir, "config.yaml")); err != nil {
		t.Fatal(err)
	}
	res, err = Resolve(Options{
		HomeDir: home,
		WorkDir: workSub,
		Getenv:  emptyEnv,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.File != walkFile {
		t.Fatalf("got %q, want %q", res.File, walkFile)
	}
	if res.KeychainService != DefaultKeychainService {
		t.Fatalf("got service %q, want %q", res.KeychainService, DefaultKeychainService)
	}

	// 5. Missing everywhere returns error
	emptyDir := t.TempDir()
	if _, err := Resolve(Options{HomeDir: home, WorkDir: emptyDir, Getenv: emptyEnv}); err == nil {
		t.Fatal("expected error when no secrets file found")
	}
}

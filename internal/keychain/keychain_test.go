package keychain

import (
	"errors"
	"testing"
)

func TestResolveAgeKey(t *testing.T) {
	// 1. SOPS_AGE_KEY already set -> returns empty without calling security
	called := false
	r := DefaultResolver{
		Getenv: func(k string) string {
			if k == "SOPS_AGE_KEY" {
				return "AGE-SECRET-KEY-EXISTING"
			}
			return ""
		},
		GOOS: "darwin",
		ExecFunc: func(string, ...string) ([]byte, error) {
			called = true
			return nil, nil
		},
	}
	key, err := r.ResolveAgeKey("sops-age-key", "alice")
	if err != nil || key != "" || called {
		t.Fatalf("unexpected result: key=%q err=%v called=%v", key, err, called)
	}

	// 2. Darwin reads from Keychain
	r = DefaultResolver{
		Getenv: func(string) string { return "" },
		GOOS:   "darwin",
		ExecFunc: func(name string, args ...string) ([]byte, error) {
			if name != "security" {
				t.Fatalf("unexpected bin: %s", name)
			}
			return []byte("AGE-SECRET-KEY-1MOCK\n"), nil
		},
	}
	key, err = r.ResolveAgeKey("sops-age-key", "alice")
	if err != nil || key != "AGE-SECRET-KEY-1MOCK" {
		t.Fatalf("got key=%q err=%v", key, err)
	}

	// 3. Failure returns clean error
	r.ExecFunc = func(string, ...string) ([]byte, error) {
		return nil, errors.New("not found")
	}
	if _, err := r.ResolveAgeKey("sops-age-key", "alice"); err == nil {
		t.Fatal("expected error")
	}
}

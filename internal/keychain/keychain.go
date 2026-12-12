package keychain

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
)

// Resolver retrieves the SOPS age private key if not already provided via env.
type Resolver interface {
	ResolveAgeKey(service, account string) (string, error)
}

// DefaultResolver checks SOPS_AGE_KEY / SOPS_AGE_KEY_FILE first, then falls back
// to macOS Keychain via /usr/bin/security on Darwin.
type DefaultResolver struct {
	Getenv   func(string) string
	GOOS     string
	ExecFunc func(name string, args ...string) ([]byte, error)
}

// ResolveAgeKey returns the private age key to inject into SOPS_AGE_KEY, or ""
// if SOPS_AGE_KEY / SOPS_AGE_KEY_FILE is already configured in the environment.
func (r DefaultResolver) ResolveAgeKey(service, account string) (string, error) {
	getenv := r.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	if getenv("SOPS_AGE_KEY") != "" || getenv("SOPS_AGE_KEY_FILE") != "" {
		return "", nil
	}

	goos := r.GOOS
	if goos == "" {
		goos = runtime.GOOS
	}

	if goos == "darwin" {
		run := r.ExecFunc
		if run == nil {
			run = func(name string, args ...string) ([]byte, error) {
				cmd := exec.Command(name, args...)
				var stdout bytes.Buffer
				cmd.Stdout = &stdout
				if err := cmd.Run(); err != nil {
					return nil, err
				}
				return stdout.Bytes(), nil
			}
		}

		args := []string{"find-generic-password", "-s", service, "-w"}
		if account != "" {
			args = append([]string{"find-generic-password", "-a", account, "-s", service, "-w"}[:0], "find-generic-password", "-a", account, "-s", service, "-w")
		}
		out, err := run("security", args...)
		if err == nil {
			if key := strings.TrimSpace(string(out)); key != "" {
				return key, nil
			}
		}
	}

	return "", fmt.Errorf("age key not configured (set SOPS_AGE_KEY / SOPS_AGE_KEY_FILE, or store %q in macOS Keychain)", service)
}

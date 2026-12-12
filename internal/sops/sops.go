package sops

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// Runner abstracts invoking the sops CLI so higher layers are unit-testable.
type Runner interface {
	Decrypt(filePath, ageKey string) ([]byte, error)
	Encrypt(filePath, ageKey string, plaintextYAML []byte) ([]byte, error)
	Edit(filePath, ageKey string) error
}

// CLIRunner invokes the installed `sops` binary.
type CLIRunner struct {
	Binary string
}

// Decrypt runs `sops -d <filePath>` and returns the decrypted YAML bytes.
func (r CLIRunner) Decrypt(filePath, ageKey string) ([]byte, error) {
	bin, err := r.findBinary()
	if err != nil {
		return nil, err
	}

	cmd := exec.Command(bin, "-d", filePath)
	cmd.Dir = filepath.Dir(filePath)
	cmd.Env = withAgeKey(os.Environ(), ageKey)

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return nil, fmt.Errorf("sops decrypt failed: %s", msg)
		}
		return nil, fmt.Errorf("sops decrypt failed: %w", err)
	}
	return stdout.Bytes(), nil
}

// Encrypt encrypts plaintextYAML in memory using `.sops.yaml` rules in filePath's
// directory and returns the SOPS-encrypted YAML bytes.
func (r CLIRunner) Encrypt(filePath, ageKey string, plaintextYAML []byte) ([]byte, error) {
	bin, err := r.findBinary()
	if err != nil {
		return nil, err
	}

	cmd := exec.Command(
		bin,
		"--encrypt",
		"--filename-override", filepath.Base(filePath),
		"--input-type", "yaml",
		"--output-type", "yaml",
		"/dev/stdin",
	)
	cmd.Dir = filepath.Dir(filePath)
	cmd.Env = withAgeKey(os.Environ(), ageKey)
	cmd.Stdin = bytes.NewReader(plaintextYAML)

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return nil, fmt.Errorf("sops encrypt failed: %s", msg)
		}
		return nil, fmt.Errorf("sops encrypt failed: %w", err)
	}
	return stdout.Bytes(), nil
}

// Edit launches `sops <filePath>` interactively inside the file's directory so
// `.sops.yaml` in the secrets repository is always discovered.
func (r CLIRunner) Edit(filePath, ageKey string) error {
	bin, err := r.findBinary()
	if err != nil {
		return err
	}

	cmd := exec.Command(bin, filePath)
	cmd.Dir = filepath.Dir(filePath)
	env := withAgeKey(os.Environ(), ageKey)
	env = withDefaultEditor(env)
	cmd.Env = env
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	return cmd.Run()
}

func (r CLIRunner) findBinary() (string, error) {
	if r.Binary != "" {
		return r.Binary, nil
	}
	if p, err := exec.LookPath("sops"); err == nil {
		return p, nil
	}
	// Fallback for non-interactive shells (e.g. ~/.zshenv before brew shellenv).
	for _, candidate := range []string{"/opt/homebrew/bin/sops", "/usr/local/bin/sops"} {
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			return candidate, nil
		}
	}
	return "", fmt.Errorf("sops binary not found on PATH (install with: brew install sops)")
}

func withAgeKey(base []string, ageKey string) []string {
	if ageKey == "" {
		return base
	}
	out := make([]string, 0, len(base)+1)
	for _, kv := range base {
		if strings.HasPrefix(kv, "SOPS_AGE_KEY=") {
			continue
		}
		out = append(out, kv)
	}
	return append(out, "SOPS_AGE_KEY="+ageKey)
}

func withDefaultEditor(base []string) []string {
	var visual, editor string
	for _, kv := range base {
		if v, ok := strings.CutPrefix(kv, "VISUAL="); ok && v != "" {
			visual = v
		} else if v, ok := strings.CutPrefix(kv, "EDITOR="); ok && v != "" {
			editor = v
		}
	}
	if editor != "" {
		return base
	}
	chosen := visual
	if chosen == "" {
		chosen = "vi"
	}
	return append(base, "EDITOR="+chosen)
}

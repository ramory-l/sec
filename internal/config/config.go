package config

import (
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	DefaultFileName        = "secrets.enc.yaml"
	DefaultKeychainService = "sops-age-key"
)

// FileConfig represents ~/.config/sec/config.yaml.
type FileConfig struct {
	File            string `yaml:"file"`
	KeychainService string `yaml:"keychain_service"`
	KeychainAccount string `yaml:"keychain_account"`
}

// Options controls resolution inputs (injectable for tests).
type Options struct {
	FlagFile string
	WorkDir  string
	HomeDir  string
	Getenv   func(string) string
}

// Resolved holds the final resolved settings for a sec invocation.
type Resolved struct {
	File            string
	KeychainService string
	KeychainAccount string
}

// Resolve determines the secrets file path and keychain settings using the priority:
//  1. -f / --file flag
//  2. $SEC_FILE (or legacy $SEC_FILE_PATH)
//  3. $XDG_CONFIG_HOME/sec/config.yaml (default ~/.config/sec/config.yaml)
//  4. Walk upward from WorkDir looking for secrets.enc.yaml
func Resolve(opts Options) (Resolved, error) {
	getenv := opts.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}

	homeDir := opts.HomeDir
	if homeDir == "" {
		var err error
		homeDir, err = os.UserHomeDir()
		if err != nil {
			homeDir = getenv("HOME")
		}
	}

	workDir := opts.WorkDir
	if workDir == "" {
		var err error
		workDir, err = os.Getwd()
		if err != nil {
			workDir = "."
		}
	}

	fc, err := loadFileConfig(homeDir, getenv)
	if err != nil {
		return Resolved{}, err
	}

	res := Resolved{
		KeychainService: firstNonEmpty(
			getenv("SEC_KEYCHAIN_SERVICE"),
			fc.KeychainService,
			DefaultKeychainService,
		),
		KeychainAccount: firstNonEmpty(
			getenv("SEC_KEYCHAIN_ACCOUNT"),
			fc.KeychainAccount,
			getenv("USER"),
			currentUsername(),
		),
	}

	// 1. Flag
	if opts.FlagFile != "" {
		res.File = expandHome(opts.FlagFile, homeDir)
		return res, nil
	}

	// 2. Environment variable
	if envFile := firstNonEmpty(getenv("SEC_FILE"), getenv("SEC_FILE_PATH")); envFile != "" {
		res.File = expandHome(envFile, homeDir)
		return res, nil
	}

	// 3. Config file
	if fc.File != "" {
		res.File = expandHome(fc.File, homeDir)
		return res, nil
	}

	// 4. Walk upward from current directory
	if found := walkUpForFile(workDir, DefaultFileName); found != "" {
		res.File = found
		return res, nil
	}

	return Resolved{}, errors.New("secrets file not found: pass -f, set SEC_FILE, configure ~/.config/sec/config.yaml, or run inside a directory containing secrets.enc.yaml")
}

func loadFileConfig(homeDir string, getenv func(string) string) (FileConfig, error) {
	cfgBase := getenv("XDG_CONFIG_HOME")
	if cfgBase == "" {
		if homeDir == "" {
			return FileConfig{}, nil
		}
		cfgBase = filepath.Join(homeDir, ".config")
	} else {
		cfgBase = expandHome(cfgBase, homeDir)
	}

	cfgPath := filepath.Join(cfgBase, "sec", "config.yaml")
	data, err := os.ReadFile(cfgPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return FileConfig{}, nil
		}
		return FileConfig{}, fmt.Errorf("read config %s: %w", cfgPath, err)
	}

	var fc FileConfig
	if err := yaml.Unmarshal(data, &fc); err != nil {
		return FileConfig{}, fmt.Errorf("parse config %s: %w", cfgPath, err)
	}
	return fc, nil
}

func walkUpForFile(startDir, name string) string {
	dir, err := filepath.Abs(startDir)
	if err != nil {
		return ""
	}
	for {
		candidate := filepath.Join(dir, name)
		info, err := os.Stat(candidate)
		if err == nil && !info.IsDir() {
			return candidate
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return ""
		}
		dir = parent
	}
}

func expandHome(path, homeDir string) string {
	if path == "~" && homeDir != "" {
		return homeDir
	}
	if strings.HasPrefix(path, "~/") && homeDir != "" {
		return filepath.Join(homeDir, path[2:])
	}
	return path
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func currentUsername() string {
	u, err := user.Current()
	if err != nil {
		return ""
	}
	return u.Username
}

package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/ramory-l/sec/internal/config"
	"github.com/ramory-l/sec/internal/keychain"
	"github.com/ramory-l/sec/internal/sops"
	"github.com/ramory-l/sec/internal/store"
	"golang.org/x/term"
)

// BuildInfo carries version metadata set via -ldflags.
type BuildInfo struct {
	Version string
	Commit  string
	Date    string
}

// App bundles dependencies for testability.
type App struct {
	Build    BuildInfo
	Stdin    io.Reader
	Stdout   io.Writer
	Stderr   io.Writer
	Keychain keychain.Resolver
	Sops     sops.Runner
	Config   config.Options
}

// ExitError wraps a child process exit code so main exits with the same status.
type ExitError struct {
	Code int
}

func (e ExitError) Error() string {
	return fmt.Sprintf("exit status %d", e.Code)
}

// Run parses arguments and executes the requested subcommand.
func (a App) Run(args []string) error {
	if a.Stdin == nil {
		a.Stdin = os.Stdin
	}
	if a.Stdout == nil {
		a.Stdout = os.Stdout
	}
	if a.Stderr == nil {
		a.Stderr = os.Stderr
	}
	if a.Keychain == nil {
		a.Keychain = keychain.DefaultResolver{}
	}
	if a.Sops == nil {
		a.Sops = sops.CLIRunner{}
	}

	var flagFile string
	i := 0
	for i < len(args) {
		arg := args[i]
		switch {
		case arg == "-f" || arg == "--file":
			if i+1 >= len(args) {
				return errors.New("missing value for -f/--file")
			}
			flagFile = args[i+1]
			i += 2
		case strings.HasPrefix(arg, "--file="):
			flagFile = strings.TrimPrefix(arg, "--file=")
			i++
		case arg == "-h" || arg == "--help":
			a.printUsage(a.Stdout)
			return nil
		case arg == "-v" || arg == "--version":
			a.printVersion()
			return nil
		case strings.HasPrefix(arg, "-"):
			return fmt.Errorf("unknown flag: %s", arg)
		default:
			goto dispatch
		}
	}

dispatch:
	rest := args[i:]
	if len(rest) == 0 {
		a.printUsage(a.Stderr)
		return errors.New("missing command")
	}

	cmd := rest[0]
	cmdArgs := rest[1:]

	switch cmd {
	case "help":
		a.printUsage(a.Stdout)
		return nil
	case "version":
		a.printVersion()
		return nil
	case "init":
		return a.cmdInit(flagFile, cmdArgs)
	}

	cfgOpts := a.Config
	if flagFile != "" {
		cfgOpts.FlagFile = flagFile
	}
	resolved, err := config.Resolve(cfgOpts)
	if err != nil {
		return err
	}

	switch cmd {
	case "list":
		return a.cmdList(resolved)
	case "edit":
		return a.cmdEdit(resolved)
	case "get":
		return a.cmdGet(resolved, cmdArgs)
	case "set":
		return a.cmdSet(resolved, cmdArgs)
	case "unset":
		return a.cmdUnset(resolved, cmdArgs)
	case "import":
		return a.cmdImport(resolved, cmdArgs)
	case "env":
		return a.cmdEnv(resolved, cmdArgs)
	case "run":
		return a.cmdRun(resolved, cmdArgs)
	case "file":
		return a.cmdFile(resolved, cmdArgs)
	default:
		return fmt.Errorf("unknown command %q (run `sec --help`)", cmd)
	}
}

func (a App) cmdInit(flagFile string, args []string) error {
	var force, strict bool
	shell := "sh"

	for _, arg := range args {
		switch arg {
		case "--force":
			force = true
		case "--strict":
			strict = true
		case "sh", "zsh", "bash", "fish":
			shell = arg
		default:
			return fmt.Errorf("usage: sec init [--force] [--strict] [sh|zsh|bash|fish] (unexpected arg %q)", arg)
		}
	}

	getenv := a.Config.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	if !force && getenv("_SEC_LOADED") == "1" {
		return nil
	}

	cfgOpts := a.Config
	if flagFile != "" {
		cfgOpts.FlagFile = flagFile
	}
	res, err := config.Resolve(cfgOpts)
	if err != nil {
		if strict {
			return err
		}
		return nil
	}

	plain, err := a.decrypt(res)
	if err != nil {
		if strict {
			return err
		}
		return nil
	}

	entries, err := store.SectionMap(plain, "env")
	if err != nil {
		if strict {
			return err
		}
		return nil
	}

	entries = append(entries, store.Entry{Key: "_SEC_LOADED", Value: "1"})

	var out string
	if shell == "fish" {
		out, err = store.FormatFishExports(entries)
	} else {
		out, err = store.FormatShellExports(entries)
	}
	if err != nil {
		if strict {
			return err
		}
		return nil
	}

	_, err = io.WriteString(a.Stdout, out)
	return err
}

func (a App) cmdList(res config.Resolved) error {
	raw, err := os.ReadFile(res.File)
	if err != nil {
		return fmt.Errorf("read secrets file: %w", err)
	}
	masked, err := store.ListMasked(raw)
	if err != nil {
		return err
	}
	_, err = a.Stdout.Write(masked)
	return err
}

func (a App) cmdEdit(res config.Resolved) error {
	if _, err := os.Stat(res.File); err != nil {
		return fmt.Errorf("secrets file not found: %s", res.File)
	}
	ageKey, err := a.Keychain.ResolveAgeKey(res.KeychainService, res.KeychainAccount)
	if err != nil {
		return err
	}
	return a.Sops.Edit(res.File, ageKey)
}

func (a App) cmdGet(res config.Resolved, args []string) error {
	if len(args) != 1 {
		return errors.New("usage: sec get <dot.path>")
	}
	plain, err := a.decrypt(res)
	if err != nil {
		return err
	}
	val, err := store.Get(plain, args[0])
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(a.Stdout, val)
	return err
}

func (a App) cmdSet(res config.Resolved, args []string) error {
	if len(args) != 1 {
		return errors.New("usage: sec set <dot.path>")
	}
	dotPath := strings.TrimPrefix(strings.TrimSpace(args[0]), ".")
	if dotPath == "" {
		return errors.New("usage: sec set <dot.path>")
	}

	val, err := a.readSecretInput(dotPath)
	if err != nil {
		return err
	}
	if val == "" {
		return fmt.Errorf("empty value for %s", dotPath)
	}

	plain, ageKey, err := a.decryptWithKey(res)
	if err != nil {
		return err
	}
	updated, err := store.Set(plain, dotPath, val)
	if err != nil {
		return err
	}
	if err := a.encryptAndWrite(res.File, ageKey, updated); err != nil {
		return err
	}
	_, err = fmt.Fprintf(a.Stdout, "updated %s\n", dotPath)
	return err
}

func (a App) cmdUnset(res config.Resolved, args []string) error {
	if len(args) != 1 {
		return errors.New("usage: sec unset <dot.path>")
	}
	dotPath := strings.TrimPrefix(strings.TrimSpace(args[0]), ".")
	if dotPath == "" {
		return errors.New("usage: sec unset <dot.path>")
	}

	plain, ageKey, err := a.decryptWithKey(res)
	if err != nil {
		return err
	}
	updated, removed, err := store.Unset(plain, dotPath)
	if err != nil {
		return err
	}
	if !removed {
		return fmt.Errorf("key not found: %s", dotPath)
	}
	if err := a.encryptAndWrite(res.File, ageKey, updated); err != nil {
		return err
	}
	_, err = fmt.Fprintf(a.Stdout, "removed %s\n", dotPath)
	return err
}

func (a App) cmdImport(res config.Resolved, args []string) error {
	var removeSource bool
	var positional []string
	for _, arg := range args {
		switch arg {
		case "--rm":
			removeSource = true
		default:
			if strings.HasPrefix(arg, "-") {
				return fmt.Errorf("unknown flag for import: %s", arg)
			}
			positional = append(positional, arg)
		}
	}
	if len(positional) < 1 || len(positional) > 2 {
		return errors.New("usage: sec import [--rm] <dotenv-file> [section]")
	}

	srcPath := positional[0]
	section := "env"
	if len(positional) == 2 {
		section = strings.TrimPrefix(strings.TrimSpace(positional[1]), ".")
	}
	if section == "" {
		return errors.New("section cannot be empty")
	}

	rawDotenv, err := os.ReadFile(srcPath)
	if err != nil {
		return fmt.Errorf("read dotenv %s: %w", srcPath, err)
	}
	entries, err := store.ParseDotenv(rawDotenv)
	if err != nil {
		return fmt.Errorf("parse dotenv %s: %w", srcPath, err)
	}
	if len(entries) == 0 {
		return fmt.Errorf("no keys found in %s", srcPath)
	}

	plain, ageKey, err := a.decryptWithKey(res)
	if err != nil {
		return err
	}

	updated := plain
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		updated, err = store.Set(updated, section+"."+e.Key, e.Value)
		if err != nil {
			return err
		}
		names = append(names, e.Key)
	}

	if err := a.encryptAndWrite(res.File, ageKey, updated); err != nil {
		return err
	}
	if removeSource {
		if err := os.Remove(srcPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("imported secrets, but failed to remove %s: %w", srcPath, err)
		}
	}

	_, err = fmt.Fprintf(a.Stdout, "imported %d key(s) into %s (%s)\n", len(names), section, strings.Join(names, ", "))
	return err
}

func (a App) readSecretInput(dotPath string) (string, error) {
	if f, ok := a.Stdin.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		fmt.Fprintf(a.Stderr, "Enter value for %s: ", dotPath)
		raw, err := term.ReadPassword(int(f.Fd()))
		fmt.Fprintln(a.Stderr)
		if err != nil {
			return "", fmt.Errorf("read secret: %w", err)
		}
		return string(raw), nil
	}

	raw, err := io.ReadAll(a.Stdin)
	if err != nil {
		return "", fmt.Errorf("read stdin: %w", err)
	}
	val := string(raw)
	// Preserve exact bytes for multi-line files.*; trim a single trailing newline for scalar secrets.
	if !strings.HasPrefix(dotPath, "files.") {
		val = strings.TrimSuffix(val, "\r\n")
		val = strings.TrimSuffix(val, "\n")
	}
	return val, nil
}

func (a App) cmdEnv(res config.Resolved, args []string) error {
	section := "env"
	if len(args) == 1 {
		section = args[0]
	} else if len(args) > 1 {
		return errors.New("usage: sec env [section]")
	}
	plain, err := a.decrypt(res)
	if err != nil {
		return err
	}
	entries, err := store.SectionMap(plain, section)
	if err != nil {
		return err
	}
	exports, err := store.FormatShellExports(entries)
	if err != nil {
		return err
	}
	_, err = io.WriteString(a.Stdout, exports)
	return err
}

func (a App) cmdRun(res config.Resolved, args []string) error {
	if len(args) < 3 || args[1] != "--" {
		return errors.New("usage: sec run <project> -- <cmd...>")
	}
	project := args[0]
	cmdArgs := args[2:]

	plain, err := a.decrypt(res)
	if err != nil {
		return err
	}
	entries, err := store.SectionMap(plain, "projects."+project)
	if err != nil {
		return err
	}
	if len(entries) == 0 {
		return fmt.Errorf("no keys found under projects.%s", project)
	}

	childEnv := buildChildEnv(os.Environ(), entries)
	return runChild(cmdArgs[0], cmdArgs[1:], childEnv, a.Stdout, a.Stderr)
}

func (a App) cmdFile(res config.Resolved, args []string) error {
	if len(args) < 3 || args[1] != "--" {
		return errors.New("usage: sec file <name> -- <cmd...>")
	}
	name := args[0]
	cmdArgs := args[2:]

	plain, err := a.decrypt(res)
	if err != nil {
		return err
	}
	content, err := store.Get(plain, "files."+name)
	if err != nil {
		return err
	}

	tmp, err := os.CreateTemp("", "sec-file-*")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)

	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := io.WriteString(tmp, content); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}

	// Ensure temp file is cleaned up on termination signals too.
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigCh)
	go func() {
		if _, ok := <-sigCh; ok {
			_ = os.Remove(tmpPath)
		}
	}()

	resolvedArgs := make([]string, len(cmdArgs))
	replaced := false
	for idx, arg := range cmdArgs {
		if strings.Contains(arg, "{}") {
			resolvedArgs[idx] = strings.ReplaceAll(arg, "{}", tmpPath)
			replaced = true
		} else {
			resolvedArgs[idx] = arg
		}
	}

	var extra []store.Entry
	if !replaced {
		extra = append(extra, store.Entry{Key: "SEC_FILE", Value: tmpPath})
	}
	childEnv := buildChildEnv(os.Environ(), extra)
	return runChild(resolvedArgs[0], resolvedArgs[1:], childEnv, a.Stdout, a.Stderr)
}

func (a App) decrypt(res config.Resolved) ([]byte, error) {
	plain, _, err := a.decryptWithKey(res)
	return plain, err
}

func (a App) decryptWithKey(res config.Resolved) ([]byte, string, error) {
	if _, err := os.Stat(res.File); err != nil {
		return nil, "", fmt.Errorf("secrets file not found: %s", res.File)
	}
	ageKey, err := a.Keychain.ResolveAgeKey(res.KeychainService, res.KeychainAccount)
	if err != nil {
		return nil, "", err
	}
	plain, err := a.Sops.Decrypt(res.File, ageKey)
	if err != nil {
		return nil, "", err
	}
	return plain, ageKey, nil
}

func (a App) encryptAndWrite(targetPath, ageKey string, plaintextYAML []byte) error {
	encrypted, err := a.Sops.Encrypt(targetPath, ageKey, plaintextYAML)
	if err != nil {
		return err
	}

	dir := filepath.Dir(targetPath)
	tmp, err := os.CreateTemp(dir, ".sec-write-*")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	perm := os.FileMode(0o600)
	if info, err := os.Stat(targetPath); err == nil {
		perm = info.Mode().Perm()
	}
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(encrypted); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		return fmt.Errorf("replace %s: %w", targetPath, err)
	}
	cleanup = false
	return nil
}

func buildChildEnv(base []string, overlay []store.Entry) []string {
	overrideKeys := make(map[string]struct{}, len(overlay)+1)
	overrideKeys["SOPS_AGE_KEY"] = struct{}{}
	for _, e := range overlay {
		overrideKeys[e.Key] = struct{}{}
	}

	out := make([]string, 0, len(base)+len(overlay))
	for _, kv := range base {
		k, _, ok := strings.Cut(kv, "=")
		if ok {
			if _, drop := overrideKeys[k]; drop {
				continue
			}
		}
		out = append(out, kv)
	}
	for _, e := range overlay {
		out = append(out, e.Key+"="+e.Value)
	}
	return out
}

func runChild(name string, args []string, env []string, stdout, stderr io.Writer) error {
	cmd := exec.Command(name, args...)
	cmd.Env = env
	cmd.Stdin = os.Stdin
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return ExitError{Code: exitErr.ExitCode()}
		}
		return err
	}
	return nil
}

func (a App) printVersion() {
	v := a.Build.Version
	if v == "" {
		v = "dev"
	}
	if a.Build.Commit != "" && a.Build.Date != "" {
		fmt.Fprintf(a.Stdout, "sec %s (%s, %s)\n", v, a.Build.Commit, a.Build.Date)
		return
	}
	fmt.Fprintf(a.Stdout, "sec %s\n", v)
}

func (a App) printUsage(w io.Writer) {
	fmt.Fprint(w, `Usage: sec [-f <path>] <command> [args...]

Commands:
  init [--force] [shell]        Print guarded shell exports for eval in ~/.zshenv or ~/.zshrc
  list                          List all secret keys (no decryption, no values)
  edit                          Edit secrets file via sops in $VISUAL/$EDITOR
  get <dot.path>                Print a single decrypted value (e.g. env.MY_KEY)
  set <dot.path>                Set a secret from hidden prompt or stdin (never argv)
  unset <dot.path>              Remove a secret key or section
  import [--rm] <file> [sect]   Import KEY=VALUE pairs from a dotenv file (default: env)
  env [section]                 Print POSIX 'export K=V' lines (default: env)
  run <project> -- <cmd...>     Run command with projects.<project> exported in memory
  file <name> -- <cmd...>       Expose files.<name> as a temp 0600 file (replaces '{}')
  version                       Print version information

File resolution priority:
  1. -f / --file flag
  2. $SEC_FILE environment variable
  3. ~/.config/sec/config.yaml (key: file)
  4. Walk upward from current directory for secrets.enc.yaml
`)
}

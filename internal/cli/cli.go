package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"

	"github.com/ramory-l/sec/internal/config"
	"github.com/ramory-l/sec/internal/keychain"
	"github.com/ramory-l/sec/internal/sops"
	"github.com/ramory-l/sec/internal/store"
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
	if _, err := os.Stat(res.File); err != nil {
		return nil, fmt.Errorf("secrets file not found: %s", res.File)
	}
	ageKey, err := a.Keychain.ResolveAgeKey(res.KeychainService, res.KeychainAccount)
	if err != nil {
		return nil, err
	}
	return a.Sops.Decrypt(res.File, ageKey)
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

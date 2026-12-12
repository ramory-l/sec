# sec

Minimal CLI for managing and injecting SOPS + age encrypted secrets from a single YAML store (`secrets.enc.yaml`), with automatic macOS Keychain integration.

## Install

### Homebrew

```bash
brew install ramory-l/tap/sec
```

### From source

```bash
go install github.com/ramory-l/sec/cmd/sec@latest
```

Requires [`sops`](https://github.com/getsops/sops) and [`age`](https://github.com/FiloSottile/age) on `PATH` (installed automatically by Homebrew).

## Configuration

`sec` resolves the encrypted YAML file in this order:

1. `-f` / `--file <path>` flag
2. `$SEC_FILE` environment variable
3. `~/.config/sec/config.yaml` (or `$XDG_CONFIG_HOME/sec/config.yaml`)
4. Walking upward from the current working directory for `secrets.enc.yaml`

Example `~/.config/sec/config.yaml`:

```yaml
file: ~/Documents/homerepo/projects/secrets/secrets.enc.yaml
keychain_service: sops-age-key
```

### Age Master Key

`sec` uses `SOPS_AGE_KEY` or `SOPS_AGE_KEY_FILE` when set. On macOS, if neither is set, it reads the private key from macOS Keychain (`security find-generic-password -a "$USER" -s sops-age-key -w`).

Store a key in macOS Keychain:

```bash
security add-generic-password -U -a "$USER" -s sops-age-key -l "SOPS age master key" -w '<AGE-SECRET-KEY-1...>'
```

## Store Layout

```yaml
env:        # Global shell/CLI environment variables
projects:   # Per-project key/value maps injected via `sec run`
files:      # Multi-line credential files injected via `sec file`
```

## Shell Integration (Auto-load `env:`)

Add one line to `~/.zshenv` (runs in both interactive shells and non-interactive agent/script shells) or `~/.zshrc`:

```zsh
eval "$(/opt/homebrew/bin/sec init)"
```

`sec init` exports everything under `env:` once per process tree (guarded by `_SEC_LOADED=1`) and fails silently if the Keychain is locked so shell startup never breaks. To reload after `sec edit` in an existing shell:

```zsh
eval "$(sec init --force)"
```

Supported shells: `sh` (default), `zsh`, `bash`, `fish` (`sec init fish | source`).

## Usage

```bash
# Inspect all key names without decrypting
sec list

# Edit the store in $VISUAL / $EDITOR via sops
sec edit

# Set a single secret via hidden terminal prompt or stdin (never argv)
sec set env.OPENAI_API_KEY
pbpaste | sec set env.OPENAI_API_KEY
sec set files.service_key_json < key.json

# Bulk-import KEY=VALUE pairs from a dotenv file (with --rm to delete source after encryption)
sec import /tmp/creds.env --rm
sec import ./app.env projects.my_app --rm

# Remove a key or section
sec unset env.OLD_TOKEN

# Print POSIX-quoted `export K=V` lines (default section: env)
eval "$(sec env)"

# Run a command with projects.<name> in memory (SOPS_AGE_KEY stripped)
sec run my_app -- ./start.sh

# Expose files.<name> as an ephemeral 0600 temp file (auto-removed on exit)
sec file service_key -- tool --key-file {}

# Read a single secret value (for piping)
sec get env.API_TOKEN | some-cli --token-stdin
```

## Releasing (Homebrew Tap)

1. Create `github.com/ramory-l/homebrew-tap` (public or private) and add a PAT with `repo` scope as `HOMEBREW_TAP_GITHUB_TOKEN` in this repository's Actions secrets.
2. Push a semver tag:
   ```bash
   git tag v0.1.0
   git push origin v0.1.0
   ```
   GitHub Actions runs GoReleaser to publish darwin/linux archives and update `Formula/sec.rb`.

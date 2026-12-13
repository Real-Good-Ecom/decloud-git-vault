# decloud-git-vault

**Zero-dependency offline pre-push secret gate & sovereign local Git mirror vault.**

Stop accidental API-key leaks *before* `git push`, keep encrypted-ready local bare mirrors of your repos on your Mac, external NVMe SSD, or home Raspberry Pi, and optionally spin up a `127.0.0.1` loopback Forgejo UI — with **zero cloud accounts, zero third-party packages, and `0 B/s` network calls**.

## Install

Requires Python 3.10+ and Git. Zero runtime dependencies.

```bash
# With pipx or uv
pipx install decloud-git-vault
# or run the single file directly:
python3 decloud_git_vault.py --help
```

## Quick Start (30 seconds)

```bash
# 1. Scan staged + working diffs for accidental secrets and staged .env files
decloud-git-vault scan

# 2. Install a managed pre-push hook (chains safely with any existing hook)
decloud-git-vault install-hook --hook pre-push

# 3. Mirror this repo into ~/GitVault/<repo>.git (blocked automatically if secrets are detected)
decloud-git-vault mirror

# 4. Mirror an entire code folder onto an external SSD
decloud-git-vault mirror --all-under ~/Projects --vault /Volumes/ColdVault/GitVault

# 5. Check your sovereign mirrors
decloud-git-vault status

# 6. Optional: generate a 127.0.0.1 loopback-only Forgejo + Actions stack
decloud-git-vault forgejo --out docker-compose.forgejo.yml
```

## What It Catches

- OpenAI / Anthropic keys, GitHub classic & fine-grained PATs, AWS Access Keys
- Stripe live/restricted keys & webhook secrets, Slack tokens, Doppler tokens, Resend keys
- Age private keys, PEM private key blocks, Postgres connection strings containing passwords
- Accidentally staged `.env` / `.env.local` / `.env.production` files (`.env.example` / `.env.template` allowed)

Secrets are always redacted in terminal output (`prefix...suffix`). Add `# decloud-git-vault: allow` on a line for intentional non-secret fixtures.

## License

MIT — built by the team behind [Decloud](https://decloud.sh), a local-first Mac workspace for people who want to own their files, notes, and AI offline.

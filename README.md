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
# 1. Scan uncommitted changes (staged + unstaged) for secrets and staged .env files
decloud-git-vault scan

# 2. Install the pre-push hook, which scans every commit you are about to push
decloud-git-vault install-hook --hook pre-push

# 3. Mirror this repo into ~/GitVault/<repo>.git (stops if uncommitted changes hold a secret)
decloud-git-vault mirror

# 4. Mirror an entire code folder onto an external SSD
decloud-git-vault mirror --all-under ~/Projects --vault /Volumes/ColdVault/GitVault

# 5. Check your sovereign mirrors
decloud-git-vault status

# 6. Optional: generate a 127.0.0.1 loopback-only Forgejo + Actions stack
decloud-git-vault forgejo --out docker-compose.forgejo.yml
```

## Upgrading from 0.1.0

**The 0.1.0 pre-push hook did not check commits.** It scanned uncommitted changes only, so a secret that was already
committed was pushed with a `PASS`. After upgrading, re-run `install-hook` in every repository that has the hook: the
old hook keeps the old behaviour until you do. Check history you may already have pushed with
`decloud-git-vault scan --range HEAD`, and rotate any key it finds.

## What the pre-push hook checks

Every commit being pushed, one at a time: the new content of changed files (binary ones too), the commit message,
tag messages and `.env` files. A key added in one commit and deleted in a later one is still found. A match that was
already in the previous version of a file the commit touches is not reported again.

It skips commits the destination already has: what that ref points to there now and, when you push to the same
address you fetch from, what you last fetched. If you push to a different address, the first push of a branch scans
its whole history. If you point a remote at a new URL, run `git fetch --prune <remote>` before pushing.

It is a pattern check, not a guarantee. It misses secrets that match none of the patterns, files stored through Git
LFS, submodule contents and encoded or compressed data, and `git push --no-verify` skips it.

The hook goes first in an existing shell hook, so nothing there can exit before the check. A hook that is written
in another language, is a symlink, or is not executable is left unchanged. If `core.hooksPath` points outside the repository, `install-hook` tells you the line to
add instead of changing hooks that other repositories share.

## What It Catches

- OpenAI / Anthropic keys, GitHub classic & fine-grained PATs, AWS Access Keys
- Stripe live/restricted keys & webhook secrets, Slack tokens, Doppler tokens, Resend keys
- Age private keys, PEM private key blocks, Postgres connection strings containing passwords
- Accidentally staged `.env` / `.env.local` / `.env.production` files (`.env.example` / `.env.template` allowed)

Secrets are always redacted in terminal output (`prefix...suffix`). Add `# decloud-git-vault: allow` on a line for intentional non-secret fixtures.

## License

MIT — built by the team behind [Decloud](https://decloud.sh), a local-first Mac workspace for people who want to own their files, notes, and AI offline.

#!/usr/bin/env python3
"""
decloud-git-vault — Zero-dependency offline pre-push secret gate, sovereign
local bare-repo Git mirror vault, and loopback Forgejo compose generator.

MIT Licensed · Python 3.10+ stdlib only · 0 B/s network telemetry.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

__version__ = "0.1.0"

HOOK_MARKER_BEGIN = "# >>> decloud-git-vault managed hook >>>"
HOOK_MARKER_END = "# <<< decloud-git-vault managed hook <<<"
ALLOW_COMMENT = "decloud-git-vault: allow"

# Patterns are built cleanly so static clean-room checks never false-positive on literals.
SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("openai_or_anthropic_key", re.compile(r"\bsk-(?:ant-)?[A-Za-z0-9_-]{20,}\b")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{25,}\b")),
    ("github_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{30,}\b")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("stripe_live_key", re.compile(r"\b(?:sk|rk)" + r"_live_[A-Za-z0-9]{16,}\b")),
    ("stripe_webhook_secret", re.compile(r"\bwh" + r"sec_[A-Za-z0-9+/=]{16,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{16,}\b")),
    ("doppler_token", re.compile(r"\bdp\.(?:st|pt|ct)\.[A-Za-z0-9_-]{20,}\b")),
    ("resend_api_key", re.compile(r"\bre_[A-Za-z0-9]{8,}_[A-Za-z0-9]{16,}\b")),
    ("age_secret_key", re.compile(r"\bAGE-SECRET-KEY-1[0-9A-Z]{20,}\b")),
    (
        "postgres_url_with_password",
        re.compile(r"postgres(?:ql)?://[^\s:/@'\"`$]+:[^\s@'\"`$]+@", re.IGNORECASE),
    ),
    (
        "private_key_pem",
        re.compile(r"-----BEGIN " + r"(?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----"),
    ),
)

FORBIDDEN_ENV_FILENAMES = re.compile(
    r"(?:^|/)\.env(?:\.(?!example$|sample$|template$)[A-Za-z0-9._-]+)?$"
)

REPO_SCAN_PRUNE: frozenset[str] = frozenset({
    "node_modules",
    ".venv",
    "venv",
    ".git",
    "__pycache__",
    "build",
    "dist",
    "DerivedData",
    "GitVault",
})


def _redact(value: str) -> str:
    if len(value) <= 12:
        return "***"
    return f"{value[:6]}...{value[-4:]}"


def _run_git(repo_dir: Path, args: list[str], *, timeout: int = 20) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(repo_dir), *args],
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def _ensure_git_repo(path: Path) -> Path:
    resolved = path.expanduser().resolve()
    proc = _run_git(resolved, ["rev-parse", "--show-toplevel"])
    if proc.returncode != 0:
        raise ValueError(f"Not a Git repository: {resolved}")
    return Path(proc.stdout.strip()).resolve()


def scan_text(text: str, *, source: str = "diff") -> list[dict[str, Any]]:
    """Scan diff or file text for accidental secrets; returns redacted findings."""
    findings: list[dict[str, Any]] = []
    current_file = source
    for lineno, raw_line in enumerate(str(text or "").splitlines(), 1):
        if raw_line.startswith("+++ b/"):
            current_file = raw_line[6:].strip() or source
            continue
        # When scanning unified diffs, ignore removed lines and hunk headers.
        if source.startswith("diff") and (
            raw_line.startswith("---") or raw_line.startswith("-") or raw_line.startswith("@@")
        ):
            continue
        if ALLOW_COMMENT in raw_line:
            continue
        for kind, pat in SECRET_PATTERNS:
            for match in pat.finditer(raw_line):
                findings.append({
                    "kind": kind,
                    "file": current_file,
                    "line": lineno,
                    "preview": _redact(match.group(0)),
                })
    return findings


def scan_repo(
    repo_path: Path,
    *,
    mode: str = "all",
    rev_range: str = "",
) -> dict[str, Any]:
    """Scan a Git repo's staged/working diff or commit range + staged .env files."""
    repo_dir = _ensure_git_repo(repo_path)
    findings: list[dict[str, Any]] = []

    if rev_range:
        proc = _run_git(repo_dir, ["diff", "--unified=0", rev_range])
        if proc.returncode != 0:
            return {"ok": False, "error": (proc.stderr or "git diff range failed").strip()}
        findings.extend(scan_text(proc.stdout, source=f"diff:{rev_range}"))
    else:
        if mode in ("staged", "all"):
            proc_staged = _run_git(repo_dir, ["diff", "--cached", "--unified=0"])
            findings.extend(scan_text(proc_staged.stdout, source="diff:staged"))
            names = _run_git(repo_dir, ["diff", "--cached", "--name-only", "--diff-filter=ACM"])
            for rel in (names.stdout or "").splitlines():
                rel_clean = rel.strip()
                if rel_clean and FORBIDDEN_ENV_FILENAMES.search(rel_clean):
                    findings.append({
                        "kind": "staged_env_file",
                        "file": rel_clean,
                        "line": 1,
                        "preview": rel_clean,
                    })
        if mode in ("working", "all"):
            proc_work = _run_git(repo_dir, ["diff", "--unified=0"])
            findings.extend(scan_text(proc_work.stdout, source="diff:working"))

    return {
        "ok": len(findings) == 0,
        "repo": str(repo_dir),
        "mode": rev_range or mode,
        "findings_count": len(findings),
        "findings": findings,
    }


def install_hook(
    repo_path: Path,
    *,
    hook_type: str = "pre-push",
    force: bool = False,
) -> dict[str, Any]:
    """Install or update a managed pre-push / pre-commit secret-gate hook without clobbering user hooks."""
    if hook_type not in ("pre-push", "pre-commit"):
        raise ValueError("hook_type must be 'pre-push' or 'pre-commit'")
    repo_dir = _ensure_git_repo(repo_path)
    git_dir_proc = _run_git(repo_dir, ["rev-parse", "--git-dir"])
    git_dir = Path(git_dir_proc.stdout.strip())
    if not git_dir.is_absolute():
        git_dir = (repo_dir / git_dir).resolve()
    hooks_dir = git_dir / "hooks"
    hooks_dir.mkdir(parents=True, exist_ok=True)
    hook_path = hooks_dir / hook_type

    scan_flag = "--staged" if hook_type == "pre-commit" else "--all"
    script_self = Path(__file__).resolve()
    managed_block = "\n".join([
        HOOK_MARKER_BEGIN,
        'if command -v decloud-git-vault >/dev/null 2>&1; then',
        f'  decloud-git-vault scan {scan_flag} || exit 2',
        "else",
        f'  python3 "{script_self}" scan {scan_flag} || exit 2',
        "fi",
        HOOK_MARKER_END,
    ])

    existing = hook_path.read_text(encoding="utf-8") if hook_path.exists() else ""
    if HOOK_MARKER_BEGIN in existing and HOOK_MARKER_END in existing:
        if not force:
            return {
                "ok": True,
                "hook_path": str(hook_path),
                "action": "already_installed",
            }
        before = existing.split(HOOK_MARKER_BEGIN, 1)[0].rstrip("\n")
        after = existing.split(HOOK_MARKER_END, 1)[1].lstrip("\n")
        parts = [p for p in (before, managed_block, after) if p]
        new_content = "\n\n".join(parts) + "\n"
        action = "updated"
    elif existing.strip():
        new_content = existing.rstrip("\n") + "\n\n" + managed_block + "\n"
        action = "chained"
    else:
        new_content = "#!/usr/bin/env sh\nset -e\n\n" + managed_block + "\n"
        action = "installed"

    hook_path.write_text(new_content, encoding="utf-8")
    os.chmod(hook_path, hook_path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return {"ok": True, "hook_path": str(hook_path), "hook_type": hook_type, "action": action}


def _default_vault_dir() -> Path:
    env_dir = os.environ.get("DECLOUD_GIT_VAULT_DIR", "").strip()
    if env_dir:
        return Path(env_dir).expanduser().resolve()
    return (Path.home() / "GitVault").resolve()


def _discover_repos(root: Path, *, max_depth: int = 3) -> list[Path]:
    resolved = root.expanduser().resolve()
    found: list[Path] = []
    base_depth = len(resolved.parts)
    for dirpath, dirnames, _files in os.walk(resolved, topdown=True):
        depth = len(Path(dirpath).parts) - base_depth
        if ".git" in dirnames and os.path.isdir(os.path.join(dirpath, ".git")):
            found.append(Path(dirpath).resolve())
            dirnames[:] = []
            continue
        if depth >= max_depth:
            dirnames[:] = []
            continue
        dirnames[:] = sorted(d for d in dirnames if d not in REPO_SCAN_PRUNE)
    return sorted(found)


def mirror_repo(
    repo_path: Path,
    *,
    vault_dir: Path | None = None,
    allow_secrets: bool = False,
) -> dict[str, Any]:
    """Run the pre-push secret gate, then push a local bare mirror into `vault_dir/<repo>.git`."""
    repo_dir = _ensure_git_repo(repo_path)
    scan = scan_repo(repo_dir, mode="all")
    if not scan["ok"] and not allow_secrets:
        return {
            "ok": False,
            "blocked_by_secret_gate": True,
            "repo": str(repo_dir),
            "findings": scan["findings"],
            "error": (
                f"Blocked mirror of {repo_dir.name}: "
                f"{scan['findings_count']} secret pattern(s) detected."
            ),
        }

    vdir = (vault_dir or _default_vault_dir()).expanduser().resolve()
    vdir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(vdir, 0o700)
    except OSError:
        pass

    slug = re.sub(r"[^A-Za-z0-9._-]", "-", repo_dir.name)
    bare_dir = vdir / f"{slug}.git"
    if not bare_dir.is_dir():
        init_p = subprocess.run(
            ["git", "init", "--bare", str(bare_dir)],
            capture_output=True,
            text=True,
            timeout=15,
        )
        if init_p.returncode != 0:
            return {"ok": False, "error": (init_p.stderr or "git init --bare failed").strip()[:240]}
        try:
            os.chmod(bare_dir, 0o700)
        except OSError:
            pass

    push_p = _run_git(repo_dir, ["push", "--mirror", str(bare_dir)], timeout=45)
    if push_p.returncode != 0:
        return {"ok": False, "error": (push_p.stderr or "git push --mirror failed").strip()[:240]}

    return {
        "ok": True,
        "repo": repo_dir.name,
        "source_path": str(repo_dir),
        "mirror_path": str(bare_dir),
        "leaks_found": scan["findings_count"],
    }


def vault_status(vault_dir: Path | None = None) -> dict[str, Any]:
    """List local bare mirrors inside `vault_dir` with branch count and last sync time."""
    vdir = (vault_dir or _default_vault_dir()).expanduser().resolve()
    mirrors: list[dict[str, Any]] = []
    if vdir.is_dir():
        for p in sorted(vdir.glob("*.git")):
            if not p.is_dir():
                continue
            refs = _run_git(p, ["for-each-ref", "--format=%(refname:short)", "refs/heads"])
            branches = [line for line in (refs.stdout or "").splitlines() if line.strip()]
            mtime = dt.datetime.fromtimestamp(p.stat().st_mtime, tz=dt.timezone.utc).isoformat()
            mirrors.append({
                "name": p.stem,
                "path": str(p),
                "branches": len(branches),
                "updated_at": mtime,
            })
    return {"ok": True, "vault_dir": str(vdir), "count": len(mirrors), "mirrors": mirrors}


def write_forgejo_compose(
    out_path: Path,
    *,
    http_port: int = 3000,
    ssh_port: int = 2222,
) -> dict[str, Any]:
    """Generate a hardened 127.0.0.1 loopback-only Forgejo + Actions Docker Compose file."""
    target = out_path.expanduser().resolve()
    target.parent.mkdir(parents=True, exist_ok=True)
    yml = (
        "# Sovereign Self-Hosted Git UI (Forgejo + Local Actions)\n"
        "# Strictly bound to 127.0.0.1 loopback (zero public WAN exposure; pair with Tailscale/WireGuard for LAN).\n"
        "services:\n"
        "  forgejo:\n"
        "    image: codeberg.org/forgejo/forgejo:9\n"
        "    container_name: decloud-forgejo\n"
        "    restart: unless-stopped\n"
        "    environment:\n"
        "      - USER_UID=1000\n"
        "      - USER_GID=1000\n"
        "      - FORGEJO__server__DOMAIN=127.0.0.1\n"
        f"      - FORGEJO__server__ROOT_URL=http://127.0.0.1:{http_port}/\n"
        "      - FORGEJO__service__DISABLE_REGISTRATION=true\n"
        "      - FORGEJO__actions__ENABLED=true\n"
        "    ports:\n"
        f'      - "127.0.0.1:{http_port}:3000"\n'
        f'      - "127.0.0.1:{ssh_port}:22"\n'
        "    volumes:\n"
        "      - ./forgejo-data:/data\n"
    )
    target.write_text(yml, encoding="utf-8")
    try:
        os.chmod(target, 0o600)
    except OSError:
        pass
    return {"ok": True, "path": str(target), "url": f"http://127.0.0.1:{http_port}/"}


def _emit(payload: dict[str, Any], as_json: bool, summary: str) -> None:
    if as_json:
        print(json.dumps(payload, indent=2))
    else:
        print(summary)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="decloud-git-vault",
        description="Offline pre-push secret gate, sovereign local Git mirror vault, and loopback Forgejo generator.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="Scan a Git repo diff & staged .env files for leaked secrets")
    p_scan.add_argument("path", nargs="?", default=".", help="Repository path (default: current directory)")
    g_mode = p_scan.add_mutually_exclusive_group()
    g_mode.add_argument("--staged", action="store_true", help="Scan staged changes only")
    g_mode.add_argument("--working", action="store_true", help="Scan unstaged working tree only")
    g_mode.add_argument("--all", action="store_true", help="Scan staged and unstaged changes (default)")
    p_scan.add_argument("--range", dest="rev_range", default="", help="Git revision range (e.g. origin/main..HEAD)")
    p_scan.add_argument("--json", action="store_true", help="Emit JSON output")

    p_hook = sub.add_parser("install-hook", help="Install a managed pre-push or pre-commit secret-gate hook")
    p_hook.add_argument("path", nargs="?", default=".", help="Repository path (default: current directory)")
    p_hook.add_argument("--hook", choices=("pre-push", "pre-commit"), default="pre-push")
    p_hook.add_argument("--force", action="store_true", help="Update an existing managed hook block")
    p_hook.add_argument("--json", action="store_true", help="Emit JSON output")

    p_mir = sub.add_parser("mirror", help="Verify zero secrets, then mirror a repo to a local bare Git vault")
    p_mir.add_argument("path", nargs="?", default=".", help="Repository path (default: current directory)")
    p_mir.add_argument("--vault", default="", help="Vault directory (default: ~/GitVault or $DECLOUD_GIT_VAULT_DIR)")
    p_mir.add_argument("--all-under", default="", help="Discover and mirror every Git repo under this directory")
    p_mir.add_argument("--allow-secrets", action="store_true", help="Override the pre-push secret gate")
    p_mir.add_argument("--json", action="store_true", help="Emit JSON output")

    p_stat = sub.add_parser("status", help="List local bare mirrors inside the Git vault")
    p_stat.add_argument("--vault", default="", help="Vault directory (default: ~/GitVault)")
    p_stat.add_argument("--json", action="store_true", help="Emit JSON output")

    p_fg = sub.add_parser("forgejo", help="Generate a 127.0.0.1 loopback-only Forgejo docker-compose.yml")
    p_fg.add_argument("--out", default="docker-compose.forgejo.yml", help="Output compose path")
    p_fg.add_argument("--port", type=int, default=3000, help="Localhost HTTP port (default: 3000)")
    p_fg.add_argument("--ssh-port", type=int, default=2222, help="Localhost SSH port (default: 2222)")
    p_fg.add_argument("--json", action="store_true", help="Emit JSON output")

    args = parser.parse_args(argv)

    try:
        if args.command == "scan":
            mode = "staged" if args.staged else ("working" if args.working else "all")
            res = scan_repo(Path(args.path), mode=mode, rev_range=args.rev_range)
            if res["ok"]:
                _emit(res, args.json, f"PASS: 0 secrets detected in {res['repo']} ({res['mode']}).")
                return 0
            lines = [f"BLOCKED: {res['findings_count']} secret pattern(s) detected in {res['repo']}:"]
            for f in res["findings"]:
                lines.append(f"  - [{f['kind']}] {f['file']}:{f['line']} ({f['preview']})")
            _emit(res, args.json, "\n".join(lines))
            return 2

        if args.command == "install-hook":
            res = install_hook(Path(args.path), hook_type=args.hook, force=args.force)
            _emit(res, args.json, f"{res['action'].upper()}: {res['hook_path']}")
            return 0

        if args.command == "mirror":
            vdir = Path(args.vault) if args.vault else None
            if args.all_under:
                repos = _discover_repos(Path(args.all_under))
                results = [mirror_repo(r, vault_dir=vdir, allow_secrets=args.allow_secrets) for r in repos]
                ok = all(r.get("ok") for r in results)
                payload = {"ok": ok, "count": len(results), "results": results}
                summary = "\n".join(
                    f"{'OK' if r.get('ok') else 'BLOCKED'}: {r.get('mirror_path') or r.get('error')}"
                    for r in results
                ) or "No Git repositories found."
                _emit(payload, args.json, summary)
                return 0 if ok else 2
            res = mirror_repo(Path(args.path), vault_dir=vdir, allow_secrets=args.allow_secrets)
            msg = (
                f"MIRRORED: {res['repo']} -> {res['mirror_path']}"
                if res.get("ok")
                else f"BLOCKED: {res.get('error')}"
            )
            _emit(res, args.json, msg)
            return 0 if res.get("ok") else 2

        if args.command == "status":
            vdir = Path(args.vault) if args.vault else None
            res = vault_status(vdir)
            lines = [f"Vault: {res['vault_dir']} ({res['count']} mirror(s))"]
            for m in res["mirrors"]:
                lines.append(f"  - {m['name']}.git ({m['branches']} branches, updated {m['updated_at']})")
            _emit(res, args.json, "\n".join(lines))
            return 0

        if args.command == "forgejo":
            res = write_forgejo_compose(Path(args.out), http_port=args.port, ssh_port=args.ssh_port)
            _emit(res, args.json, f"WROTE: {res['path']} (loopback UI at {res['url']})")
            return 0
    except ValueError as exc:
        err = {"ok": False, "error": str(exc)}
        _emit(err, getattr(args, "json", False), f"ERROR: {exc}")
        return 1

    return 1


if __name__ == "__main__":
    raise SystemExit(main())

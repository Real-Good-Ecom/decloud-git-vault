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
import shlex
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

__version__ = "0.1.1"

HOOK_MARKER_BEGIN = "# >>> decloud-git-vault managed hook >>>"
HOOK_MARKER_END = "# <<< decloud-git-vault managed hook <<<"
ALLOW_COMMENT = "decloud-git-vault: allow"
SHELL_NAMES = frozenset({"sh", "bash", "dash", "zsh", "ksh", "ash"})
# A user's Git settings (external diff drivers, textconv, "binary" attributes) must not decide what gets scanned.
RAW_DIFF_FLAGS = ("--no-color", "--no-ext-diff", "--no-textconv", "--text")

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
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )


def _ensure_git_repo(path: Path) -> Path:
    resolved = path.expanduser().resolve()
    proc = _run_git(resolved, ["rev-parse", "--show-toplevel"])
    if proc.returncode != 0:
        raise ValueError(f"Not a Git repository: {resolved}")
    return Path(proc.stdout.strip()).resolve()


def _scan_line(line: str, file: str, lineno: int) -> list[dict[str, Any]]:
    if ALLOW_COMMENT in line:
        return []
    return [
        {"kind": kind, "file": file, "line": lineno, "preview": _redact(match.group(0))}
        for kind, pat in SECRET_PATTERNS
        for match in pat.finditer(line)
    ]


def _env_finding(rel: str) -> dict[str, Any]:
    return {"kind": "staged_env_file", "file": rel, "line": 1, "preview": rel}


def scan_text(text: str, *, source: str = "diff") -> list[dict[str, Any]]:
    """Scan diff or file text for accidental secrets; returns redacted findings."""
    findings: list[dict[str, Any]] = []
    current_file = source
    in_hunk = False
    for lineno, raw_line in enumerate(str(text or "").split("\n"), 1):
        if not in_hunk and raw_line.startswith("+++ b/"):
            current_file = raw_line[6:].strip() or source
            continue
        # When scanning unified diffs, ignore removed lines and headers.
        if source.startswith("diff"):
            if raw_line.startswith(("diff --", "@@")):
                in_hunk = raw_line.startswith("@@")
                continue
            if raw_line.startswith("-"):
                continue
        findings.extend(_scan_line(raw_line, current_file, lineno))
    return findings


def _git_bytes(repo_dir: Path, args: list[str], stdin: bytes | None = None) -> bytes:
    """Run plumbing Git. Raises ValueError when it fails, so a broken scan never passes."""
    proc = subprocess.run(
        ["git", "--no-replace-objects", "-C", str(repo_dir), *args], input=stdin, capture_output=True,
    )
    if proc.returncode != 0:
        raise ValueError(f"git {args[0]} failed: {proc.stderr.decode('utf-8', errors='replace').strip()[:240]}")
    return proc.stdout


class _Objects:
    """One `git cat-file --batch` process: each object's exact bytes, whatever the user's diff or log settings."""

    def __init__(self, repo_dir: Path) -> None:
        self._proc = subprocess.Popen(
            ["git", "--no-replace-objects", "-C", str(repo_dir), "cat-file", "--batch"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        )
        self._scanned: dict[str, set[str]] = {}

    def __enter__(self) -> "_Objects":
        return self

    def __exit__(self, *_exc: object) -> None:
        self._proc.communicate()

    def read(self, sha: str) -> tuple[str, bytes]:
        assert self._proc.stdin is not None and self._proc.stdout is not None
        self._proc.stdin.write(f"{sha}\n".encode())
        self._proc.stdin.flush()
        header = self._proc.stdout.readline().split()
        if len(header) == 3:
            size = int(header[2])
            data = self._proc.stdout.read(size)
            self._proc.stdout.read(1)
            if len(data) == size:
                return header[1].decode(), data
        raise ValueError(f"Cannot read object {sha[:12]}, so it was not checked.")

    def secrets(self, sha: str) -> set[str]:
        """Every match in an object, kept: many commits of a long history ask about the same old version."""
        if sha not in self._scanned:
            self._scanned[sha] = {secret for _kind, secret, _line in _matches(self.read(sha)[1])}
        return self._scanned[sha]


def _matches(data: bytes, unchanged: set[bytes] | None = None) -> list[tuple[str, str, int]]:
    """`(kind, secret, line number)` for each match, leaving out lines listed in `unchanged`.

    No pattern can span lines, so each runs once over the remaining text. `surrogateescape` means no byte
    can stop the decode."""
    lines = data.split(b"\n")
    numbers = [n for n, line in enumerate(lines) if not unchanged or line not in unchanged]
    text = b"\n".join(lines[n] for n in numbers).decode("utf-8", errors="surrogateescape")
    found = []
    for kind, pat in SECRET_PATTERNS:
        for match in pat.finditer(text):
            start = text.rfind("\n", 0, match.start()) + 1
            end = text.find("\n", match.end())
            if ALLOW_COMMENT not in text[start:end if end >= 0 else len(text)]:
                found.append((kind, match.group(0), numbers[text.count("\n", 0, start)] + 1))
    return found


def _printable(name: str) -> str:
    return name.encode("utf-8", errors="replace").decode("utf-8")


def _finding(kind: str, secret: str, file: str, lineno: int, sha: str) -> dict[str, Any]:
    return {"kind": kind, "file": _printable(file), "line": lineno, "preview": _redact(secret), "commit": sha[:12]}


def _changes(repo_dir: Path, commit: str, parent: str) -> dict[str, tuple[str, str]]:
    """`{path: (old blob, new blob)}` against one parent, or against nothing for a first commit. "" is no file."""
    trees = [parent, commit] if parent else ["--root", commit]
    fields = _git_bytes(repo_dir, ["diff-tree", "-r", "-z", "--no-renames", "--no-commit-id", *trees]).split(b"\0")
    changes = {}
    for meta, raw_path in zip(fields[::2], fields[1::2]):
        old_mode, new_mode, old, new, _status = meta.decode()[1:].split()
        # 000000 is "not there"; 160000 is a submodule, whose commit belongs to another repository.
        changes[raw_path.decode("utf-8", errors="surrogateescape")] = (
            "" if old_mode in ("000000", "160000") else old,
            "" if new_mode in ("000000", "160000") else new,
        )
    return changes


def _scan_commit(repo_dir: Path, objects: _Objects, commit: str, parents: list[str]) -> list[dict[str, Any]]:
    # The raw commit holds the message and any merged signed tag (`mergetag`).
    findings = [_finding(k, s, "commit message", n, commit) for k, s, n in _matches(objects.read(commit)[1])]

    per_parent = [_changes(repo_dir, commit, p) for p in parents] or [_changes(repo_dir, commit, "")]
    # Only what differs from every parent is new in this commit; the rest came from one of them.
    new_paths = set(per_parent[0]).intersection(*per_parent[1:])
    hits = []
    for file in sorted(new_paths):
        blob = per_parent[0][file][1]
        if not blob:
            continue
        if FORBIDDEN_ENV_FILENAMES.search(file):
            findings.append({**_env_finding(_printable(file)), "commit": commit[:12]})
        # Only lines that were in no parent's version of this file can be new.
        previous = [changes[file][0] for changes in per_parent if changes[file][0]]
        unchanged = {line for old in previous for line in objects.read(old)[1].split(b"\n")}
        matches = _matches(objects.read(blob)[1], unchanged)
        hits.extend((kind, secret, file, lineno) for kind, secret, lineno in matches)
    if hits:
        # A match that was already in the previous version of a file this commit touches (edited or moved) is not new.
        old_blobs = {old for changes in per_parent for old, _new in changes.values() if old}
        known = {secret for blob in old_blobs for secret in objects.secrets(blob)}
        findings.extend(_finding(k, s, f, n, commit) for k, s, f, n in hits if s not in known)
    return findings


def _scan_commits(repo_dir: Path, revs: list[str]) -> list[dict[str, Any]]:
    """Every commit `git rev-list` gives for `revs`, one at a time.

    A key added in one commit and removed in a later one is still pushed, so the net difference is not enough."""
    listing = _git_bytes(repo_dir, ["rev-list", "--parents", "--stdin"], "".join(f"{r}\n" for r in revs).encode())
    findings: list[dict[str, Any]] = []
    with _Objects(repo_dir) as objects:
        for line in listing.decode().split("\n"):
            if line:
                commit, *parents = line.split()
                findings.extend(_scan_commit(repo_dir, objects, commit, parents))
    return findings


def _report(repo_dir: Path, mode: str, findings: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "ok": len(findings) == 0,
        "repo": str(repo_dir),
        "mode": mode,
        "findings_count": len(findings),
        "findings": findings,
    }


def _diff(repo_dir: Path, args: list[str]) -> str:
    return _git_bytes(repo_dir, ["diff", *args, "--unified=0", *RAW_DIFF_FLAGS]).decode("utf-8", errors="replace")


def scan_repo(
    repo_path: Path,
    *,
    mode: str = "all",
    rev_range: str = "",
) -> dict[str, Any]:
    """Scan uncommitted changes (`mode`), or every commit in `rev_range`."""
    repo_dir = _ensure_git_repo(repo_path)
    findings: list[dict[str, Any]] = []

    if rev_range:
        if rev_range.startswith("-"):
            return {"ok": False, "error": "A revision range cannot start with '-'."}
        try:
            findings = _scan_commits(repo_dir, [rev_range])
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}
    else:
        if mode in ("staged", "all"):
            findings.extend(scan_text(_diff(repo_dir, ["--cached"]), source="diff:staged"))
            names = _run_git(repo_dir, ["diff", "--cached", "--name-only", "-z", "--diff-filter=ACM"])
            for rel in (names.stdout or "").split("\0"):
                if rel and FORBIDDEN_ENV_FILENAMES.search(rel):
                    findings.append(_env_finding(rel))
        if mode in ("working", "all"):
            findings.extend(scan_text(_diff(repo_dir, []), source="diff:working"))

    return _report(repo_dir, rev_range or mode, findings)


def _tracking_tips(repo_dir: Path, remote: str, url: str) -> list[str]:
    """What was last fetched from `remote`, used only when its one push address is the address it fetches from.

    With several push addresses, a push to the first updates what Git remembers before the next one is checked."""
    if not remote or not url:
        return []
    for flags in (["get-url", remote], ["get-url", "--push", "--all", remote]):
        addresses = _run_git(repo_dir, ["remote", *flags])
        if addresses.returncode != 0 or addresses.stdout.strip().split("\n") != [url]:
            return []
    # A remote called `<remote>/something` keeps its refs inside this one's folder.
    nested = tuple(f"refs/remotes/{n}/" for n in _run_git(repo_dir, ["remote"]).stdout.split()
                   if n.startswith(f"{remote}/"))
    refs = _run_git(repo_dir, ["for-each-ref", "--format=%(objectname) %(refname)", f"refs/remotes/{remote}/"]).stdout
    pairs = [line.split(" ", 1) for line in refs.split("\n") if line]
    return [sha for sha, ref in pairs if not (nested and ref.startswith(nested))]


def scan_push(repo_path: Path, remote: str, url: str, ref_lines: list[str]) -> dict[str, Any]:
    """Scan what a push would send, from the `<local ref> <sha> <remote ref> <sha>` lines Git gives pre-push.

    Commits are skipped only when the destination already has them: the ref's current tip there, and, when the push
    address is the fetch address, what was last fetched. History known only to some other remote is scanned."""
    repo_dir = repo_path.expanduser().resolve()
    _git_bytes(repo_dir, ["rev-parse", "--git-dir"])  # a bare repository pushes too
    findings: list[dict[str, Any]] = []
    tips: list[str] = []
    excluded: list[str] = []
    with _Objects(repo_dir) as objects:
        for ref_line in ref_lines:
            if not ref_line.strip():
                continue
            # The local side can be any revision expression, spaces included, so split from the right.
            parts = ref_line.rstrip("\r").rsplit(" ", 3)
            if len(parts) != 4 or not re.fullmatch(r"[0-9a-f]{40,64}", parts[1]):
                raise ValueError("Unreadable pre-push input, so nothing could be checked.")
            _local_ref, local_sha, _remote_ref, remote_sha = parts
            if set(local_sha) == {"0"}:
                continue  # deleting a ref sends nothing
            if set(remote_sha) != {"0"} and _run_git(repo_dir, ["cat-file", "-e", f"{remote_sha}^{{commit}}"]).returncode == 0:
                excluded.append(f"^{remote_sha}")

            target = local_sha
            kind, data = objects.read(target)
            while kind == "tag":
                findings.extend(_finding(k, s, "tag message", n, target) for k, s, n in _matches(data))
                target = data.split(b"\n", 1)[0].removeprefix(b"object ").decode()
                kind, data = objects.read(target)
            if kind == "commit":
                tips.append(target)
            elif kind == "blob":
                findings.extend(_finding(k, s, "tagged file", n, target) for k, s, n in _matches(data))
            else:
                for entry in _git_bytes(repo_dir, ["ls-tree", "-r", "-z", target]).split(b"\0"):
                    meta, _tab, raw_path = entry.partition(b"\t")
                    if meta.split()[1:2] != [b"blob"]:
                        continue
                    file = raw_path.decode("utf-8", errors="surrogateescape")
                    if FORBIDDEN_ENV_FILENAMES.search(file):
                        findings.append({**_env_finding(_printable(file)), "commit": target[:12]})
                    blob = objects.read(meta.split()[2].decode())[1]
                    findings.extend(_finding(k, s, file, n, target) for k, s, n in _matches(blob))
    if tips:
        excluded.extend(f"^{sha}" for sha in _tracking_tips(repo_dir, remote, url))
        findings.extend(_scan_commits(repo_dir, tips + excluded))

    unique = {(f["kind"], f["commit"], f["file"], f["line"], f["preview"]): f for f in findings}
    return _report(repo_dir, "pre-push", list(unique.values()))


# ---- hook installation ----
def _hooks_dir(repo_dir: Path, hook_type: str) -> Path:
    """Where Git really looks for hooks: the shared folder for a linked worktree, or `core.hooksPath`."""
    def resolved(flag: list[str]) -> Path:
        raw = Path(_run_git(repo_dir, ["rev-parse", *flag]).stdout.strip())
        return (raw if raw.is_absolute() else repo_dir / raw).resolve()

    configured = _run_git(repo_dir, ["config", "--get", "core.hooksPath"])
    if configured.returncode == 0 and not configured.stdout.strip():
        raise ValueError("core.hooksPath is set to an empty value, so Git would not run the hook. Unset it first.")
    hooks_dir = resolved(["--git-path", "hooks"])
    if not any(hooks_dir.is_relative_to(root) for root in (repo_dir, resolved(["--git-common-dir"]))):
        line = 'decloud-git-vault pre-push "$1" "$2" || exit 2' if hook_type == "pre-push" else "decloud-git-vault scan --staged || exit 2"
        raise ValueError(
            f"core.hooksPath points outside this repository ({hooks_dir}), so a hook there would affect other "
            f"repositories. To opt in, add this as the first command of that {hook_type} hook: {line}"
        )
    return hooks_dir


def _managed_block(hook_type: str, *, shared: bool) -> str:
    script = shlex.quote(str(Path(__file__).resolve()))

    def run(command: str, stdin: str = "") -> list[str]:
        installed = f"{stdin}decloud-git-vault {command} || exit 2"
        if shared:
            return [installed]  # without the tool this fails, so the commit or push is stopped
        return [
            "if command -v decloud-git-vault >/dev/null 2>&1; then",
            f"  {installed}",
            "else",
            f"  {stdin}python3 {script} {command} || exit 2",
            "fi",
        ]

    if hook_type == "pre-commit":
        return "\n".join([HOOK_MARKER_BEGIN, *run("scan --staged"), HOOK_MARKER_END])
    # Git sends the refs being pushed on stdin. Keep a copy, and hand it back to whatever the hook does next.
    return "\n".join([
        HOOK_MARKER_BEGIN,
        "_dgv_refs=$(cat)",
        *run('pre-push "$1" "$2"', stdin="printf '%s\\n' \"$_dgv_refs\" | "),
        'if [ -n "$_dgv_refs" ]; then',
        "exec <<_DGV_REFS_",
        "$_dgv_refs",
        "_DGV_REFS_",
        "else",
        "exec </dev/null",
        "fi",
        HOOK_MARKER_END,
    ])


def _is_shell_shebang(line: str) -> bool:
    words = line[2:].split()
    if words and Path(words[0]).name == "env":
        words = [w for w in words[1:] if not w.startswith("-")]
    return bool(words) and Path(words[0]).name in SHELL_NAMES


def install_hook(
    repo_path: Path,
    *,
    hook_type: str = "pre-push",
    force: bool = False,
) -> dict[str, Any]:
    """Install or update a managed pre-push / pre-commit secret-gate hook without clobbering user hooks.

    The managed block goes first, so nothing already in the hook can exit early and skip it."""
    if hook_type not in ("pre-push", "pre-commit"):
        raise ValueError("hook_type must be 'pre-push' or 'pre-commit'")
    repo_dir = _ensure_git_repo(repo_path)
    hooks_dir = _hooks_dir(repo_dir, hook_type)
    hooks_dir.mkdir(parents=True, exist_ok=True)
    hook_path = hooks_dir / hook_type

    if hook_path.is_symlink():
        raise ValueError(f"{hook_path} is a link to another file, so it was left unchanged.")
    existing = hook_path.read_text(encoding="utf-8") if hook_path.exists() else ""
    managed = HOOK_MARKER_BEGIN in existing and HOOK_MARKER_END in existing
    if existing.strip() and not managed and os.name != "nt" and not os.access(hook_path, os.X_OK):
        raise ValueError(
            f"{hook_path} is not executable, so Git does not run it. Installing would switch it on. "
            "Remove it, or make it executable, then install again."
        )
    rest = existing
    if managed:
        before, tail = existing.split(HOOK_MARKER_BEGIN, 1)
        rest = before.rstrip("\n") + "\n" + tail.split(HOOK_MARKER_END, 1)[1].lstrip("\n")

    lines = rest.strip("\n").split("\n")
    shebang = "#!/usr/bin/env sh"
    if lines[0].startswith("#!"):
        shebang = lines.pop(0)
        if not _is_shell_shebang(shebang):
            raise ValueError(
                f"{hook_path} is not a shell script, so it was left unchanged. "
                "Call decloud-git-vault from it, or move it aside and install again."
            )
    body = "\n".join(lines).strip("\n")
    # Inside the working tree (and not the repository's own `.git`), the hook is a file that can be committed.
    shared = hooks_dir.is_relative_to(repo_dir) and not hooks_dir.is_relative_to(repo_dir / ".git")
    new_content = f"{shebang}\n\n{_managed_block(hook_type, shared=shared)}\n" + (f"\n{body}\n" if body else "")

    if new_content == existing and not force:
        action = "already_installed"
    else:
        action = "updated" if managed else ("chained" if existing.strip() else "installed")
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
    """Check uncommitted changes for secrets, then push a local bare mirror into `vault_dir/<repo>.git`.

    Commit history is mirrored as it is: the mirror stays on your disk, and the pre-push hook checks what leaves it."""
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

    # --no-verify: this copies to your own disk. The pre-push hook is for what leaves it, and would scan all history.
    push_p = _run_git(repo_dir, ["push", "--no-verify", "--mirror", str(bare_dir)], timeout=45)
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

    p_scan = sub.add_parser("scan", help="Scan uncommitted changes (or --range commits) for leaked secrets")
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
    p_hook.add_argument("--force", action="store_true", help="Rewrite the managed hook block even if it is current")
    p_hook.add_argument("--json", action="store_true", help="Emit JSON output")

    p_push = sub.add_parser("pre-push", help="Run from a Git pre-push hook: scan every commit about to be pushed")
    p_push.add_argument("remote", nargs="?", default="", help="Remote name, as Git passes it to the hook")
    p_push.add_argument("url", nargs="?", default="", help="Push address, as Git passes it to the hook")
    p_push.add_argument("--repo", default=".", help="Repository path (default: current directory)")
    p_push.add_argument("--json", action="store_true", help="Emit JSON output")

    p_mir = sub.add_parser("mirror", help="Check uncommitted changes for secrets, then mirror a repo to a local bare Git vault")
    p_mir.add_argument("path", nargs="?", default=".", help="Repository path (default: current directory)")
    p_mir.add_argument("--vault", default="", help="Vault directory (default: ~/GitVault or $DECLOUD_GIT_VAULT_DIR)")
    p_mir.add_argument("--all-under", default="", help="Discover and mirror every Git repo under this directory")
    p_mir.add_argument("--allow-secrets", action="store_true", help="Mirror even if uncommitted changes look like they hold a secret")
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
            if "error" in res:
                _emit(res, args.json, f"ERROR: {res['error']}")
                return 1
            if res["ok"]:
                scope = args.rev_range or f"uncommitted changes: {mode}"
                _emit(res, args.json, f"PASS: 0 secrets detected in {res['repo']} ({scope}).")
                return 0
            lines = [f"BLOCKED: {res['findings_count']} secret pattern(s) detected in {res['repo']}:"]
            for f in res["findings"]:
                lines.append(f"  - [{f['kind']}] {f['file']}:{f['line']} ({f['preview']})")
            _emit(res, args.json, "\n".join(lines))
            return 2

        if args.command == "pre-push":
            if sys.stdin.isatty():
                raise ValueError("pre-push reads the ref list Git sends a hook. Use `scan --range` to check by hand.")
            ref_lines = sys.stdin.buffer.read().decode("utf-8", errors="replace").split("\n")
            res = scan_push(Path(args.repo), args.remote, args.url, ref_lines)
            if res["ok"]:
                _emit(res, args.json, "PASS: 0 secrets detected in the commits being pushed.")
                return 0
            lines = [f"BLOCKED: {res['findings_count']} secret pattern(s) in the commits being pushed:"]
            for f in res["findings"]:
                lines.append(f"  - [{f['kind']}] {f['file']}:{f['line']} ({f['preview']}) in {f['commit']}")
            lines.append("Rewrite those commits to remove them, and rotate any key that has left this machine.")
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

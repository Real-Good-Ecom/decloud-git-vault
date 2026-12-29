#!/usr/bin/env python3
"""Unit tests for the standalone MIT decloud-git-vault CLI."""

from __future__ import annotations

import json
import os
import shlex
import subprocess
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

WEDGE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(WEDGE_DIR))

import decloud_git_vault as dgv


def _git(repo: Path, *args: str) -> None:
    proc = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, errors="replace")
    if proc.returncode != 0:
        raise RuntimeError(f"git {args} failed: {proc.stderr}")


def _init_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.email", "builder@example.com")
    _git(repo, "config", "user.name", "Builder")
    (repo / "README.md").write_text("# Demo\n", encoding="utf-8")
    _git(repo, "add", "README.md")
    _git(repo, "commit", "-m", "initial commit")


class TestDecloudGitVault(unittest.TestCase):
    def test_scan_detects_and_redacts_secrets(self) -> None:
        fake_stripe = "sk_" + "live_" + "A1B2C3D4E5F6G7H8I9J0K1L2"
        fake_pem = "-----BEGIN " + "PRIVATE KEY-----"
        sample = f"+API_KEY={fake_stripe}\n+{fake_pem}\n"
        hits = dgv.scan_text(sample, source="diff:staged")
        kinds = {h["kind"] for h in hits}
        self.assertIn("stripe_live_key", kinds)
        self.assertIn("private_key_pem", kinds)
        for h in hits:
            self.assertNotIn(fake_stripe, h["preview"])

    def test_scan_respects_inline_allow_marker(self) -> None:
        fake_key = "sk-" + "ant-" + "A1B2C3D4E5F6G7H8I9J0K1L2"
        sample = f"+EXAMPLE={fake_key}  # decloud-git-vault: allow\n"
        self.assertEqual(dgv.scan_text(sample, source="diff:staged"), [])

    def test_staged_env_file_is_blocked_while_example_is_allowed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "demo"
            _init_repo(repo)
            (repo / ".env.example").write_text("PORT=3000\n", encoding="utf-8")
            _git(repo, "add", ".env.example")
            res_ok = dgv.scan_repo(repo, mode="staged")
            self.assertTrue(res_ok["ok"])

            (repo / ".env.local").write_text("PORT=3000\n", encoding="utf-8")
            _git(repo, "add", ".env.local")
            res_bad = dgv.scan_repo(repo, mode="staged")
            self.assertFalse(res_bad["ok"])
            self.assertEqual(res_bad["findings"][0]["kind"], "staged_env_file")

    def test_install_hook_chains_existing_hook_and_is_idempotent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "demo"
            _init_repo(repo)
            hook = repo / ".git" / "hooks" / "pre-push"
            hook.write_text("#!/usr/bin/env sh\necho existing-hook\n", encoding="utf-8")
            hook.chmod(0o755)  # as Git needs it, to run the hook at all

            r1 = dgv.install_hook(repo, hook_type="pre-push")
            self.assertTrue(r1["ok"])
            self.assertEqual(r1["action"], "chained")
            text = hook.read_text(encoding="utf-8")
            self.assertIn("echo existing-hook", text)
            self.assertIn(dgv.HOOK_MARKER_BEGIN, text)

            r2 = dgv.install_hook(repo, hook_type="pre-push")
            self.assertEqual(r2["action"], "already_installed")

    def test_mirror_blocks_secret_and_mirrors_clean_repo(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "alpha"
            vault = root / "GitVault"
            _init_repo(repo)

            fake_aws = "AKIA" + "0123456789ABCDEF"
            (repo / "leak.txt").write_text(f"AWS={fake_aws}\n", encoding="utf-8")
            _git(repo, "add", "leak.txt")
            blocked = dgv.mirror_repo(repo, vault_dir=vault)
            self.assertFalse(blocked["ok"])
            self.assertTrue(blocked.get("blocked_by_secret_gate"))

            _git(repo, "reset", "HEAD", "leak.txt")
            (repo / "leak.txt").unlink()
            ok_res = dgv.mirror_repo(repo, vault_dir=vault)
            self.assertTrue(ok_res["ok"])
            self.assertTrue(Path(ok_res["mirror_path"]).is_dir())

            st = dgv.vault_status(vault)
            self.assertEqual(st["count"], 1)
            self.assertEqual(st["mirrors"][0]["name"], "alpha")
            self.assertGreaterEqual(st["mirrors"][0]["branches"], 1)

    def test_forgejo_compose_is_strictly_loopback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "docker-compose.forgejo.yml"
            res = dgv.write_forgejo_compose(out, http_port=3010, ssh_port=2223)
            self.assertTrue(res["ok"])
            body = out.read_text(encoding="utf-8")
            self.assertIn("127.0.0.1:3010:3000", body)
            self.assertIn("127.0.0.1:2223:22", body)
            self.assertIn("DISABLE_REGISTRATION=true", body)

    def test_cli_json_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "cli-demo"
            _init_repo(repo)
            proc = subprocess.run(
                [sys.executable, str(WEDGE_DIR / "decloud_git_vault.py"), "scan", str(repo), "--json"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0)
            data = json.loads(proc.stdout)
            self.assertTrue(data["ok"])


# Built at run time, so no scanner sees a key in this file.
FAKE_KEY = "AKIA" + "ABCDEFGHIJKLMNOP"
LEAK = f"AWS={FAKE_KEY}\n"


@unittest.skipIf(os.name == "nt", "these tests run a POSIX shell hook")
class TestPrePushHook(unittest.TestCase):
    """The installed hook, run by Git itself against a throwaway bare repository in a temp folder."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="dgv-hook-")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.remote = self.root / "remote.git"
        subprocess.run(["git", "init", "--bare", "-b", "main", str(self.remote)], capture_output=True, check=True)
        self.repo = self.root / "work"
        _init_repo(self.repo)
        _git(self.repo, "remote", "add", "origin", str(self.remote))
        _git(self.repo, "push", "origin", "main")
        # The hook prefers `decloud-git-vault` on PATH: point that at the file under test, whatever is installed.
        shim_dir = self.root / "bin"
        shim_dir.mkdir()
        shim = shim_dir / "decloud-git-vault"
        script = shlex.quote(str(WEDGE_DIR / "decloud_git_vault.py"))
        shim.write_text(f'#!/usr/bin/env sh\nexec {shlex.quote(sys.executable)} -B {script} "$@"\n', encoding="utf-8")
        shim.chmod(0o755)
        self.env = {**os.environ, "PATH": f"{shim_dir}{os.pathsep}{os.environ.get('PATH', '')}"}

    def install(self, repo: Path | None = None) -> dict:
        return dgv.install_hook(repo or self.repo, hook_type="pre-push")

    def commit(self, name: str, text: str, message: str = "change", repo: Path | None = None) -> None:
        repo = repo or self.repo
        (repo / name).write_text(text, encoding="utf-8")
        _git(repo, "add", "--force", name)
        _git(repo, "commit", "-m", message)

    def push(self, *args: str, repo: Path | None = None) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["git", "-C", str(repo or self.repo), "push", *(args or ("origin", "HEAD"))],
            capture_output=True, text=True, env=self.env,
        )

    def assert_blocked(self, proc: subprocess.CompletedProcess[str]) -> None:
        self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("BLOCKED", proc.stdout + proc.stderr)
        self.assertNotIn(FAKE_KEY, proc.stdout + proc.stderr, "the key must be redacted")

    def assert_pushed(self, proc: subprocess.CompletedProcess[str]) -> None:
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_a_committed_key_is_blocked(self) -> None:
        self.install()
        self.commit("conf.txt", LEAK)
        self.assert_blocked(self.push())

    def test_a_committed_key_on_a_new_branch_is_blocked(self) -> None:
        self.install()
        _git(self.repo, "switch", "-c", "topic")
        self.commit("conf.txt", LEAK)
        self.assert_blocked(self.push("origin", "topic"))

    def test_a_key_removed_by_a_later_commit_is_still_blocked(self) -> None:
        self.install()
        self.commit("conf.txt", LEAK)
        self.commit("conf.txt", "clean\n")
        self.assert_blocked(self.push())

    def test_clean_pushes_and_branch_deletion_pass(self) -> None:
        self.install()
        self.commit("a.txt", "fine\n")
        self.assert_pushed(self.push())
        self.assert_pushed(self.push())
        self.assert_pushed(self.push("origin", "HEAD:refs/heads/gone"))
        self.assert_pushed(self.push("origin", ":gone"))

    def test_what_is_already_on_the_remote_does_not_block_later_pushes(self) -> None:
        self.commit("old.txt", LEAK)
        self.assert_pushed(self.push())
        self.install()
        self.commit("a.txt", "fine\n")
        self.assert_pushed(self.push())

    def test_history_on_another_remote_is_still_scanned(self) -> None:
        self.commit("old.txt", LEAK)
        self.assert_pushed(self.push())
        second = self.root / "public.git"
        subprocess.run(["git", "init", "--bare", str(second)], capture_output=True, check=True)
        _git(self.repo, "remote", "add", "public", str(second))
        self.install()
        self.assert_blocked(self.push("public", "main"))

    def test_keys_in_messages_tags_and_env_files_are_blocked(self) -> None:
        self.install()
        self.commit("a.txt", "fine\n", message=f"note {FAKE_KEY}")
        self.assert_blocked(self.push())
        _git(self.repo, "reset", "--hard", "origin/main")
        _git(self.repo, "tag", "-a", "v1", "-m", f"note {FAKE_KEY}")
        self.assert_blocked(self.push("origin", "v1"))
        self.commit(".env", "PORT=3000\n")
        self.assert_blocked(self.push())

    def test_a_key_in_a_file_git_treats_as_binary_is_blocked(self) -> None:
        self.install()
        self.commit(".gitattributes", "*.cfg -diff\n")
        self.commit("a.cfg", LEAK)
        self.assert_blocked(self.push())

    def test_a_replace_ref_does_not_hide_a_commit(self) -> None:
        self.install()
        self.commit("conf.txt", LEAK)

        def out(*args: str) -> str:
            return subprocess.run(["git", "-C", str(self.repo), *args],
                                  capture_output=True, text=True, check=True).stdout.strip()

        # A clean stand-in with the same parent: locally the leak looks gone, but Git still pushes the original.
        clean = out("commit-tree", out("rev-parse", "HEAD~1^{tree}"), "-p", out("rev-parse", "HEAD~1"), "-m", "clean")
        _git(self.repo, "replace", out("rev-parse", "HEAD"), clean)
        self.assert_blocked(self.push("origin", "main"))

    def test_a_key_added_while_resolving_a_merge_is_blocked(self) -> None:
        self.install()
        _git(self.repo, "switch", "-c", "side")
        self.commit("s.txt", "side\n")
        _git(self.repo, "switch", "main")
        self.commit("m.txt", "main\n")
        _git(self.repo, "merge", "--no-commit", "side")
        self.commit("m.txt", LEAK, message="merge")
        self.assert_blocked(self.push())

    def test_merging_history_the_remote_already_has_passes(self) -> None:
        _git(self.repo, "switch", "-c", "theirs")
        self.commit("old.txt", LEAK)
        self.commit(".env", "PORT=3000\n")
        self.assert_pushed(self.push("origin", "theirs"))
        _git(self.repo, "switch", "main")
        self.commit("m.txt", "main\n")
        self.install()
        _git(self.repo, "merge", "--no-ff", "-m", "merge", "theirs")
        self.assert_pushed(self.push("origin", "main"))

    def test_an_existing_hook_that_exits_early_cannot_skip_the_check(self) -> None:
        hook = self.repo / ".git" / "hooks" / "pre-push"
        hook.write_text("#!/usr/bin/env sh\nexit 0\n", encoding="utf-8")
        hook.chmod(0o755)
        self.install()
        self.commit("conf.txt", LEAK)
        self.assert_blocked(self.push())

    def test_an_existing_hook_that_reads_the_refs_still_gets_them(self) -> None:
        seen = self.root / "seen.txt"
        hook = self.repo / ".git" / "hooks" / "pre-push"
        hook.write_text(f"#!/usr/bin/env sh\ncat > {shlex.quote(str(seen))}\n", encoding="utf-8")
        hook.chmod(0o755)
        self.install()
        self.commit("conf.txt", LEAK)
        self.assert_blocked(self.push())
        _git(self.repo, "reset", "--hard", "origin/main")
        self.commit("a.txt", "fine\n")
        self.assert_pushed(self.push())
        self.assertIn("refs/heads/main", seen.read_text(encoding="utf-8"))

    def test_a_hook_that_is_not_a_shell_script_is_left_alone(self) -> None:
        hook = self.repo / ".git" / "hooks" / "pre-push"
        body = "#!/usr/bin/env python3\nprint('mine')\n"
        hook.write_text(body, encoding="utf-8")
        with self.assertRaises(ValueError):
            self.install()
        self.assertEqual(hook.read_text(encoding="utf-8"), body)

    def test_the_hook_works_from_a_linked_worktree(self) -> None:
        linked = self.root / "linked"
        _git(self.repo, "worktree", "add", "-b", "topic", str(linked))
        self.install(linked)
        self.commit("conf.txt", LEAK, repo=linked)
        self.assert_blocked(self.push("origin", "topic", repo=linked))

    def test_a_shared_hooks_folder_outside_the_repo_is_refused(self) -> None:
        shared = self.root / "shared-hooks"
        _git(self.repo, "config", "core.hooksPath", str(shared))
        with self.assertRaises(ValueError):
            self.install()
        self.assertFalse((shared / "pre-push").exists())

    def test_the_hook_that_0_1_0_installed_is_replaced(self) -> None:
        hook = self.repo / ".git" / "hooks" / "pre-push"
        hook.write_text(
            f"#!/usr/bin/env sh\nset -e\n\n{dgv.HOOK_MARKER_BEGIN}\ndecloud-git-vault scan --all || exit 2\n"
            f"{dgv.HOOK_MARKER_END}\n", encoding="utf-8")
        hook.chmod(0o755)
        self.assertEqual(self.install()["action"], "updated")
        self.assertEqual(self.install()["action"], "already_installed")
        self.commit("conf.txt", LEAK)
        self.assert_blocked(self.push())

    def out(self, *args: str) -> str:
        return subprocess.run(["git", "-C", str(self.repo), *args],
                              capture_output=True, text=True, check=True).stdout.strip()

    def bare(self, name: str) -> Path:
        path = self.root / name
        subprocess.run(["git", "init", "--bare", str(path)], capture_output=True, check=True)
        return path

    def test_control_bytes_in_a_commit_message_cannot_hide_a_key(self) -> None:
        self.install()
        for number, message in enumerate((f"x \x02 {FAKE_KEY}", f"x\n\n\x01{FAKE_KEY}")):
            with self.subTest(number):
                _git(self.repo, "commit", "--allow-empty", "-m", message)
                self.assert_blocked(self.push())
                _git(self.repo, "reset", "--hard", "origin/main")

    def test_a_key_added_to_a_binary_file_while_merging_is_blocked(self) -> None:
        self.install()
        _git(self.repo, "switch", "-c", "side")
        self.commit("s.txt", "side\n")
        _git(self.repo, "switch", "main")
        self.commit("m.txt", "main\n")
        _git(self.repo, "merge", "--no-commit", "--no-ff", "side")
        self.commit("a.cfg", "\0\n" + LEAK, message="merge")
        self.assert_blocked(self.push())

    def test_history_is_rechecked_when_the_push_url_differs_from_the_fetch_url(self) -> None:
        self.commit("old.txt", LEAK)
        self.assert_pushed(self.push())
        _git(self.repo, "remote", "set-url", "--push", "origin", str(self.bare("public.git")))
        self.install()
        self.assert_blocked(self.push("origin", "main"))

    def test_a_remote_named_under_another_remote_does_not_count_as_already_there(self) -> None:
        # Newer git refuses `remote add` for a nested name, but repositories that already have one still work.
        _git(self.repo, "config", "remote.origin/priv.url", str(self.bare("priv.git")))
        _git(self.repo, "config", "remote.origin/priv.fetch", "+refs/heads/*:refs/remotes/origin/priv/*")
        _git(self.repo, "switch", "-c", "topic")
        self.commit("old.txt", LEAK)
        self.assert_pushed(self.push("origin/priv", "topic"))
        self.install()
        self.assert_blocked(self.push("origin", "topic"))

    def test_tag_text_shaped_like_a_diff_header_and_merged_signed_tags_are_read(self) -> None:
        self.install()
        _git(self.repo, "tag", "-a", "v1", "--cleanup=verbatim", "-m", f"n\n+++ b/{FAKE_KEY}\n")
        self.assert_blocked(self.push("origin", "v1"))
        # A merged signed tag is copied into the merge commit's `mergetag` header, outside its message.
        head = self.out("rev-parse", "HEAD")
        _git(self.repo, "switch", "-c", "side")
        self.commit("s.txt", "side\n")
        tag_body = (f"object {self.out('rev-parse', 'HEAD')}\ntype commit\ntag st\n"
                    "tagger B <b@example.com> 0 +0000\n\nnote\n")
        merge = (f"tree {self.out('rev-parse', 'HEAD^{tree}')}\nparent {head}\nparent {self.out('rev-parse', 'HEAD')}\n"
                 "author B <b@example.com> 0 +0000\ncommitter B <b@example.com> 0 +0000\n"
                 "mergetag " + (tag_body + FAKE_KEY + "\n").rstrip("\n").replace("\n", "\n ") + "\n\nmerge\n")
        sha = subprocess.run(["git", "-C", str(self.repo), "hash-object", "-t", "commit", "-w", "--stdin"],
                             input=merge, capture_output=True, text=True, check=True).stdout.strip()
        self.assert_blocked(self.push("origin", f"{sha}:refs/heads/merged"))

    def test_env_files_in_oddly_named_folders_are_blocked(self) -> None:
        self.install()
        for number, folder in enumerate(('d"q', "d\\q", "d\tq")):
            with self.subTest(number):
                (self.repo / folder).mkdir()
                self.commit(f"{folder}/.env", "PORT=3000\n")
                self.assert_blocked(self.push())
                _git(self.repo, "reset", "--hard", "origin/main")

    def test_git_settings_cannot_change_what_is_read(self) -> None:
        self.install()
        _git(self.repo, "config", "i18n.logOutputEncoding", "UTF-16")
        _git(self.repo, "commit", "--allow-empty", "-m", f"note {FAKE_KEY}")
        self.assert_blocked(self.push())

    def test_editing_or_renaming_a_file_whose_key_is_already_there_passes(self) -> None:
        self.commit("fixture.txt", LEAK)
        self.assert_pushed(self.push())
        self.install()
        self.commit("fixture.txt", LEAK + "more\n")
        self.assert_pushed(self.push())
        _git(self.repo, "config", "diff.renames", "false")
        _git(self.repo, "mv", "fixture.txt", "moved.txt")
        _git(self.repo, "commit", "-m", "move")
        self.assert_pushed(self.push())

    def test_tags_on_files_and_trees_are_read_not_refused(self) -> None:
        self.install()
        _git(self.repo, "tag", "-a", "readme", "-m", "a file", "HEAD:README.md")
        _git(self.repo, "tag", "top", "HEAD^{tree}")
        self.assert_pushed(self.push("origin", "readme", "top"))
        blob = subprocess.run(["git", "-C", str(self.repo), "hash-object", "-w", "--stdin"],
                              input=LEAK, capture_output=True, text=True, check=True).stdout.strip()
        _git(self.repo, "tag", "leaky", blob)
        self.assert_blocked(self.push("origin", "leaky"))

    def test_unusual_ref_names_and_revision_expressions_can_be_pushed(self) -> None:
        self.install()
        self.commit("a.txt", "fine\n", message="fix the thing")
        self.assert_pushed(self.push("origin", ":/fix the:refs/heads/x"))
        _git(self.repo, "branch", "a b c")
        self.assert_pushed(self.push("origin", "a b c"))

    def test_a_bare_repository_with_a_worktree_can_still_push(self) -> None:
        hub = self.root / "hub.git"
        subprocess.run(["git", "clone", "--bare", str(self.repo), str(hub)], capture_output=True, check=True)
        linked = self.root / "hub-work"
        _git(hub, "worktree", "add", str(linked), "main")
        _git(hub, "remote", "set-url", "origin", str(self.remote))
        self.install(linked)
        self.assert_pushed(self.push("origin", "main", repo=hub))

    def test_mirroring_is_not_stopped_by_the_hook(self) -> None:
        self.commit("old.txt", LEAK)
        self.assert_pushed(self.push())
        self.install()
        with unittest.mock.patch.dict(os.environ, {"PATH": self.env["PATH"]}):
            result = dgv.mirror_repo(self.repo, vault_dir=self.root / "vault")
        self.assertTrue(result["ok"], result)

    def test_an_empty_hooks_path_setting_is_refused(self) -> None:
        _git(self.repo, "config", "core.hooksPath", "")
        with self.assertRaises(ValueError):
            self.install()
        self.assertFalse((self.repo / "pre-push").exists())

    def test_a_linked_or_switched_off_hook_is_left_alone(self) -> None:
        tracked = self.repo / "pre-push.sh"
        tracked.write_text("#!/usr/bin/env sh\ntrue\n", encoding="utf-8")
        hook = self.repo / ".git" / "hooks" / "pre-push"
        hook.symlink_to(tracked)
        with self.assertRaises(ValueError):
            self.install()
        self.assertEqual(tracked.read_text(encoding="utf-8"), "#!/usr/bin/env sh\ntrue\n")
        hook.unlink()
        hook.write_text("#!/usr/bin/env sh\nexit 1\n", encoding="utf-8")
        hook.chmod(0o644)
        with self.assertRaises(ValueError):
            self.install()
        self.assertFalse(os.access(hook, os.X_OK))

    def test_an_added_line_that_looks_like_a_diff_header_is_scanned(self) -> None:
        (self.repo / "a.txt").write_text(f"++ b/{FAKE_KEY}\n", encoding="utf-8")
        _git(self.repo, "add", "a.txt")
        self.assertFalse(dgv.scan_repo(self.repo, mode="staged")["ok"])

    def test_a_second_push_address_does_not_inherit_what_the_first_received(self) -> None:
        public, private = self.bare("public.git"), self.bare("private.git")
        _git(self.repo, "switch", "-c", "work")
        self.commit("conf.txt", LEAK)
        _git(self.repo, "push", "--no-verify", str(private), "work")
        _git(self.repo, "remote", "set-url", "origin", str(public))
        _git(self.repo, "remote", "set-url", "--add", "--push", "origin", str(private))
        _git(self.repo, "remote", "set-url", "--add", "--push", "origin", str(public))
        self.install()
        self.commit("a.txt", "fine\n")
        self.assert_blocked(self.push("origin", "work"))
        arrived = subprocess.run(["git", "--git-dir", str(public), "rev-parse", "--verify", "refs/heads/work"],
                                 capture_output=True)
        self.assertNotEqual(arrived.returncode, 0, "the public repository must not have received the branch")

    def test_a_carriage_return_cannot_hide_a_key_from_scan(self) -> None:
        (self.repo / "a.txt").write_bytes(b"x\r-" + FAKE_KEY.encode() + b"\n")
        _git(self.repo, "add", "a.txt")
        self.assertFalse(dgv.scan_repo(self.repo, mode="staged")["ok"])

    def test_a_hook_that_can_be_committed_holds_no_local_path(self) -> None:
        _git(self.repo, "config", "core.hooksPath", ".githooks")
        self.install()
        text = (self.repo / ".githooks" / "pre-push").read_text(encoding="utf-8")
        self.assertNotIn(str(WEDGE_DIR), text)
        self.assertIn("decloud-git-vault pre-push", text)
        self.commit("conf.txt", LEAK)
        self.assert_blocked(self.push())

    def test_range_scan_reads_every_commit_not_just_the_net_change(self) -> None:
        self.commit("conf.txt", LEAK)
        self.commit("conf.txt", "clean\n")
        res = dgv.scan_repo(self.repo, rev_range="origin/main..HEAD")
        self.assertFalse(res["ok"])
        self.assertTrue(res["findings"][0]["commit"])


if __name__ == "__main__":
    unittest.main()

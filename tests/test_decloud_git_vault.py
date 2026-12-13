#!/usr/bin/env python3
"""Unit tests for the standalone MIT decloud-git-vault CLI."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

WEDGE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(WEDGE_DIR))

import decloud_git_vault as dgv


def _git(repo: Path, *args: str) -> None:
    proc = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True)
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


if __name__ == "__main__":
    unittest.main()

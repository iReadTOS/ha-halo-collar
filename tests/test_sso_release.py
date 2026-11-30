"""Offline synthetic tests for source/lock/tag release safeguards."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts.sso_release import ReleaseError, check_versions, prepare_release


class SsoReleaseTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.repo = Path(self.tmp.name)
        (self.repo / "custom_components/halo_collar").mkdir(parents=True)
        self.metadata = {
            "version": "0.8.0",
            "codeowners": ["@itsreverence"],
            "documentation": "https://github.com/itsreverence/ha-halo-collar",
            "issue_tracker": "https://github.com/itsreverence/ha-halo-collar/issues",
        }
        self.save_manifest()
        (self.repo / "pyproject.toml").write_text(
            '[project]\nname = "ha-halo-collar"\nversion = "0.8.0"\n\n[tool.ruff]\n'
        )
        self.save_lock("0.8.0")

    def save_manifest(self):
        (self.repo / "custom_components/halo_collar/manifest.json").write_text(
            json.dumps(self.metadata)
        )

    def save_lock(self, version):
        (self.repo / "uv.lock").write_text(
            f'version = 1\n\n[[package]]\nname = "ha-halo-collar"\nversion = "{version}"\n'
        )

    def test_clean_development_branch_with_upstream_metadata(self):
        self.assertEqual(check_versions(self.repo, ref_name="sso/develop"), "0.8.0")

    def test_manifest_mismatch_fails_closed(self):
        self.metadata["version"] = "0.8.1b2"
        self.save_manifest()
        with self.assertRaisesRegex(ReleaseError, "versions disagree"):
            check_versions(self.repo)

    def test_lockfile_mismatch_fails_closed(self):
        self.save_lock("0.8.1b2")
        with self.assertRaisesRegex(ReleaseError, "versions disagree"):
            check_versions(self.repo)

    def test_duplicate_project_entries_fail(self):
        with (self.repo / "uv.lock").open("a") as f:
            f.write('\n[[package]]\nname = "ha-halo-collar"\nversion = "0.8.0"\n')
        with self.assertRaisesRegex(ReleaseError, "exactly one"):
            check_versions(self.repo)

    def test_release_branch_name_must_match_version(self):
        with self.assertRaisesRegex(ReleaseError, "must be"):
            check_versions(self.repo, ref_type="branch", ref_name="release/sso-v0.8.1b2")

    def test_git_tag_name_must_match(self):
        with self.assertRaisesRegex(ReleaseError, "does not match"):
            check_versions(self.repo, ref_type="tag", ref_name="v0.8.1b2")

    def test_release_metadata_must_use_fork_links(self):
        with self.assertRaisesRegex(ReleaseError, "codeowner"):
            check_versions(self.repo, ref_type="tag", ref_name="v0.8.0")

    def test_invalid_version_is_rejected_before_modifying(self):
        with self.assertRaisesRegex(ReleaseError, "Invalid version"):
            prepare_release(self.repo, "../../0.8.1b2")
        self.assertEqual(check_versions(self.repo), "0.8.0")

    def test_prepare_requires_correct_branch(self):
        with patch("scripts.sso_release._git") as git:
            git.return_value.stdout = "sso/develop\n"
            with self.assertRaisesRegex(ReleaseError, "fresh"):
                prepare_release(self.repo, "0.8.1b2")
        self.assertEqual(check_versions(self.repo), "0.8.0")

    def test_prepare_updates_all_versions_and_release_links(self):
        def fake_git(_root, verb, *args):
            class Result:
                stdout = ""
            response = Result()
            if verb == "branch":
                response.stdout = "release/sso-v0.8.1b2\n"
            return response

        def fake_uv(*args, **_kwargs):
            self.assertEqual(args[0], ["uv", "lock"])
            self.save_lock("0.8.1b2")

        with patch("scripts.sso_release._git", side_effect=fake_git):
            with patch("scripts.sso_release.subprocess.run", side_effect=fake_uv):
                prepare_release(self.repo, "0.8.1b2")

        self.assertEqual(
            check_versions(
                self.repo, ref_type="branch", ref_name="release/sso-v0.8.1b2"
            ),
            "0.8.1b2",
        )
        metadata = json.loads(
            (self.repo / "custom_components/halo_collar/manifest.json").read_text()
        )
        self.assertEqual(metadata["codeowners"], ["@iReadTOS"])
        self.assertIn("blob/v0.8.1b2/README_SSO_IMPORT.md", metadata["documentation"])
        self.assertEqual(check_versions(self.repo, ref_type="tag", ref_name="v0.8.1b2"), "0.8.1b2")


if __name__ == "__main__":
    unittest.main()

"""Prepare/check experimental Halo Collar SSO releases; never push or publish.

Usage:
    python scripts/sso_release.py check
    python scripts/sso_release.py prepare 0.8.1b2

The development branch deliberately retains upstream's version and metadata.
Release-specific changes belong only on a release/sso-v<version> branch.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path

# Accept conventional Home Assistant versions and PEP 440 pre-release suffixes.
_VERSION = re.compile(r"(?:0|[1-9]\d*)(?:\.(?:0|[1-9]\d*)){2}(?:(?:a|b|rc)(?:0|[1-9]\d*))?")
_PROJECT_NAME = "ha-halo-collar"
_FORK = "https://github.com/iReadTOS/ha-halo-collar"


class ReleaseError(ValueError):
    """Release prerequisites or versions are unsafe or inconsistent."""


def _assert_version(version: str) -> None:
    if not _VERSION.fullmatch(version):
        raise ReleaseError(f"Invalid version {version!r}; expected X.Y.Z or X.Y.ZbN/aN/rcN")


def _versions(root: Path) -> tuple[str, str, str, dict]:
    manifest = json.loads((root / "custom_components/halo_collar/manifest.json").read_text())
    project = tomllib.loads((root / "pyproject.toml").read_text())
    lock = tomllib.loads((root / "uv.lock").read_text())
    matches = [pkg for pkg in lock["package"] if pkg["name"] == _PROJECT_NAME]
    if len(matches) != 1:
        raise ReleaseError("uv.lock must contain exactly one ha-halo-collar package")
    return project["project"]["version"], manifest["version"], matches[0]["version"], manifest


def check_versions(root: Path, *, ref_type: str = "", ref_name: str = "") -> str:
    """Check source+lock consistency, and tag/release-branch consistency."""
    project, manifest, locked, metadata = _versions(root)
    _assert_version(project)
    if project != manifest or project != locked:
        raise ReleaseError(
            "Release versions disagree: "
            f"pyproject.toml={project!r}, manifest.json={manifest!r}, uv.lock={locked!r}. "
            "Run uv lock after adjusting both source versions."
        )

    if ref_type == "tag":
        if ref_name != f"v{project}":
            raise ReleaseError(f"Git tag {ref_name!r} does not match v{project}")
    elif ref_name.startswith("release/sso-"):
        expected_branch = f"release/sso-v{project}"
        if ref_name != expected_branch:
            raise ReleaseError(f"Release branch {ref_name!r} must be {expected_branch!r}")

    if ref_type == "tag" or ref_name.startswith("release/sso-"):
        if metadata.get("codeowners") != ["@iReadTOS"]:
            raise ReleaseError("Release manifest must use @iReadTOS as its codeowner")
        if not str(metadata.get("documentation", "")).startswith(_FORK + "/"):
            raise ReleaseError("Release documentation must link to the maintained fork")
        if not str(metadata.get("issue_tracker", "")).startswith(_FORK + "/"):
            raise ReleaseError("Release issue tracker must link to the maintained fork")

    return project


def _git(root: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args], cwd=root, capture_output=True, text=True, check=True
    )


def _replace_project_version(path: Path, new_version: str) -> None:
    content = path.read_text()
    section_start = content.find("[project]\n")
    if section_start < 0:
        raise ReleaseError("pyproject.toml has no [project] section")
    section_end = content.find("\n[", section_start + len("[project]\n"))
    if section_end < 0:
        section_end = len(content)
    section = content[section_start:section_end]
    patched, count = re.subn(
        r'(?m)^(version\s*=\s*)"[^"]+"\s*$',
        rf'\g<1>"{new_version}"',
        section,
    )
    if count != 1:
        raise ReleaseError("Expected exactly one [project].version in pyproject.toml")
    path.write_text(content[:section_start] + patched + content[section_end:])


def prepare_release(root: Path, new_version: str) -> None:
    """Modify only the local release worktree; never commit, tag, push, or publish."""
    _assert_version(new_version)
    branch = _git(root, "branch", "--show-current").stdout.strip()
    expected_branch = f"release/sso-v{new_version}"
    if branch != expected_branch:
        raise ReleaseError(f"Switch to a fresh {expected_branch!r} branch first; on {branch!r}")
    if _git(root, "status", "--porcelain").stdout.strip():
        raise ReleaseError("Working tree is not clean; commit/stash changes before release prep")
    if _git(root, "tag", "--list", f"v{new_version}").stdout.strip():
        raise ReleaseError(f"Local tag v{new_version} already exists; do not rewrite releases")

    project, manifest_version, locked, metadata = _versions(root)
    if len({project, manifest_version, locked}) != 1:
        raise ReleaseError("Source/lock versions already disagree; fix them before preparing")
    if project == new_version:
        raise ReleaseError(f"Version {new_version} is already prepared")

    # Fail before modifying any files if the expected project-version line is absent.
    path = root / "pyproject.toml"
    content = path.read_text()
    if not re.search(r'(?m)^version\s*=\s*"[^"]+"\s*$', content):
        raise ReleaseError("Cannot locate pyproject.toml version")

    _replace_project_version(path, new_version)
    metadata["version"] = new_version
    metadata["codeowners"] = ["@iReadTOS"]
    metadata["documentation"] = f"{_FORK}/blob/v{new_version}/README_SSO_IMPORT.md"
    metadata["issue_tracker"] = f"{_FORK}/issues"
    (root / "custom_components/halo_collar/manifest.json").write_text(
        json.dumps(metadata, indent=2, ensure_ascii=False) + "\n"
    )

    # Let uv keep its lockfile format and resolution metadata intact.
    # A failed lock leaves a reviewable local diff, never a published release.
    subprocess.run(["uv", "lock"], cwd=root, check=True)
    check_versions(root, ref_type="branch", ref_name=branch)
    print(f"Prepared {branch} locally; review git diff and run all CI checks before tagging.")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("check", help="Verify manifest, project, lock, and release ref")
    prepare = sub.add_parser("prepare", help="Update metadata on an isolated release branch")
    prepare.add_argument("version", help="For example: 0.8.1b2")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    try:
        if args.command == "check":
            ref_type = os.environ.get("GITHUB_REF_TYPE", "")
            ref_name = os.environ.get("GITHUB_REF_NAME", "")
            if not ref_name:
                ref_name = _git(root, "branch", "--show-current").stdout.strip()
            version = check_versions(root, ref_type=ref_type, ref_name=ref_name)
            print(f"sso_release_version=PASS version={version} ref={ref_name or '(unknown)'}")
        else:
            prepare_release(root, args.version)
        return 0
    except (ReleaseError, OSError, KeyError, ValueError, subprocess.CalledProcessError) as exc:
        print(f"sso_release_version=FAIL: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

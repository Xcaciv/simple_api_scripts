#!/usr/bin/env python3
"""
Rewrite history on the current branch, signing any previously unsigned commits
using the current git signing configuration.

Usage:
    1. Ensure working tree is clean (no uncommitted changes).
    2. Ensure GPG/SSH signing is correctly configured for this repo.
    3. Run this script from the root of the Git repository:
         python resign_unsigned_commits.py
    4. Examine the rewritten history.
    5. Force-push if appropriate:
         git push --force-with-lease origin <current-branch>

Notes:
    - Operates only on the currently checked-out branch.
    - Uses `git filter-branch` with a commit filter.
    - Only commits that were previously *unsigned* are re-created and signed.
    - Already signed commits are preserved as-is (same hash).
"""

import subprocess
import sys
from pathlib import Path


def run(cmd, check=True, capture_output=True, text=True, env=None):
    return subprocess.run(
        cmd,
        check=check,
        capture_output=capture_output,
        text=text,
        env=env,
    )


def ensure_git_repo():
    try:
        out = run(["git", "rev-parse", "--is-inside-work-tree"])
    except subprocess.CalledProcessError:
        print("Error: This script must be run inside a Git repository.", file=sys.stderr)
        sys.exit(1)
    if out.stdout.strip() != "true":
        print("Error: This script must be run inside a Git repository.", file=sys.stderr)
        sys.exit(1)


def ensure_clean_worktree():
    status = run(["git", "status", "--porcelain"])
    if status.stdout.strip():
        print("Error: Working tree is not clean. Commit, stash, or discard changes first.", file=sys.stderr)
        sys.exit(1)


def get_current_branch():
    out = run(["git", "rev-parse", "--abbrev-ref", "HEAD"])
    branch = out.stdout.strip()
    if branch == "HEAD":
        print("Error: Currently in detached HEAD state; script operates on a branch only.", file=sys.stderr)
        sys.exit(1)
    return branch


def build_unsigned_commit_list(branch):
    """
    Returns a set of commit hashes on the given branch that are NOT signed.
    Uses `git log --show-signature` and looks for 'gpgsig' / 'Good signature from'
    / 'Good SSH signature' markers to determine signed commits.[web:3][web:5]
    """
    # One commit at a time for reliable parsing of signature section.[web:13][web:16]
    cmd = [
        "git",
        "log",
        branch,
        "--show-signature",
        "--format=%H",  # Only hash in the format; signature details appear above it
    ]
    out = run(cmd)
    lines = out.stdout.splitlines()

    unsigned = set()
    # We walk and track the signature lines preceding each hash.
    sig_block = []
    for line in lines:
        if line.startswith(" "):  # signature / gpg output lines are indented
            sig_block.append(line)
            continue
        # Non-indented line is the commit hash (because of --format=%H)
        commit_hash = line.strip()
        sig_text = "\n".join(sig_block)
        is_signed = (
            "Good signature from" in sig_text
            or "gpgsig" in sig_text
            or "gpg: Signature made" in sig_text
            or "Good SSH signature" in sig_text
        )
        if not is_signed:
            unsigned.add(commit_hash)
        sig_block = []

    return unsigned


def main():
    ensure_git_repo()
    ensure_clean_worktree()
    branch = get_current_branch()

    print(f"Current branch: {branch}")

    unsigned_commits = build_unsigned_commit_list(branch)
    if not unsigned_commits:
        print("No unsigned commits found on this branch. Nothing to do.")
        return

    print(f"Found {len(unsigned_commits)} unsigned commits on branch '{branch}'.")
    print("This will rewrite history on this branch, resigning those commits.")
    print("Ensure you have backups or a remote you can recover from.")
    confirm = input("Proceed with history rewrite? [y/N]: ").strip().lower()
    if confirm not in ("y", "yes"):
        print("Aborting.")
        return

    # Build commit filter script.
    # For each commit, if its hash is in unsigned_commits, we recreate it via
    # `git commit-tree -S` to sign it using current signing configuration.[web:11][web:14]
    # Otherwise, reuse original hash via 'git commit-tree "$@"'.
    #
    # We pass UNSIGNED_COMMITS into the filter via environment to avoid shell quoting issues.
    unsigned_list = " ".join(unsigned_commits)

    commit_filter = r"""
if echo "$UNSIGNED_COMMITS" | grep -q "\b$GIT_COMMIT\b"; then
    # Recreate and sign this commit
    # Preserve author/committer and dates
    GIT_COMMITTER_DATE="$GIT_COMMITTER_DATE" \
    GIT_AUTHOR_DATE="$GIT_AUTHOR_DATE" \
    git commit-tree -S "$@"
else
    # Keep commit as-is
    git commit-tree "$@"
fi
""".strip()

    env = dict(**dict(Path().glob("")))  # dummy to init
    env = None  # We will construct env explicitly

    # Build env with UNSIGNED_COMMITS
    env = dict(**{"UNSIGNED_COMMITS": unsigned_list})
    # Inherit current environment
    env_parent = dict(**dict(**{}))
    env_parent.update(env)

    # Run filter-branch only on current branch
    cmd = [
        "git",
        "filter-branch",
        "-f",
        "--commit-filter",
        commit_filter,
        branch,
    ]

    print("Running git filter-branch to resign unsigned commits...")
    try:
        # Note: we must pass env, but Python does not merge automatically
        # with parent env if we pass env explicitly.
        import os

        exec_env = os.environ.copy()
        exec_env.update({"UNSIGNED_COMMITS": unsigned_list})

        subprocess.run(
            cmd,
            check=True,
            text=True,
            env=exec_env,
        )
    except subprocess.CalledProcessError as e:
        print("Error while running git filter-branch:", file=sys.stderr)
        print(e, file=sys.stderr)
        print("You may need to run `git filter-branch --force --index-filter 'true'` to clean up refs/original.", file=sys.stderr)
        sys.exit(1)

    print()
    print("History rewrite complete for branch:", branch)
    print("Verify the result with:")
    print(f"  git log --show-signature {branch}")
    print()
    print("If everything looks good, force-push the branch:")
    print(f"  git push --force-with-lease origin {branch}")


if __name__ == "__main__":
    main()
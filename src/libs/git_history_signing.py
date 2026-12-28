#!/usr/bin/env python3
"""
Rewrite history on the current branch to sign commits, reassign their author and
committer, and/or edit commit messages.

Actions (combine as needed; with none given, --sign-unsigned is assumed):
    --sign-unsigned            Sign commits that are currently unsigned.
    --sign-user USER           Sign every commit authored, committed or co-authored
                               (Co-authored-by trailer) by USER (name or email).
    --reassign-to-me           For the commits chosen by --sign-user, replace USER as
                               author/committer with user.name and user.email from the
                               global git config (git config --global).
    --reassign-to-name NAME    Same, but with an explicit name (overrides the name from
                               --reassign-to-me).
    --reassign-to-email EMAIL  Same, but with an explicit email (overrides the email
                               from --reassign-to-me).
    --replace OLD NEW          Replace OLD with NEW in commit messages.
    --delete TEXT              Delete TEXT from commit messages.
    --remove-claude-comment    Remove Claude credit lines from commit messages:
                               Co-Authored-By trailers for Claude (anthropic.com or
                               claude[bot]), Claude-Session trailers, "Generated with
                               Claude Code" footers and claude.ai/code session links.

OLD, NEW and TEXT expand the escapes \\n, \\r, \\t and \\\\ so multi-line
text can be matched, inserted or removed.

Typical workflow:
    1. Ensure the working tree is clean (no uncommitted or untracked files).
    2. Ensure GPG/SSH signing is configured for this repository.
    3. Run from inside the repository, previewing first:
         python git_history_signing.py --sign-user jane@example.com --dry-run
         python git_history_signing.py --sign-user jane@example.com
    4. Examine the rewritten history.
    5. Force-push if appropriate:
         git push --force-with-lease origin <current-branch>

Notes:
    - Operates only on the currently checked-out branch, using `git filter-branch`.
    - Commits that need no change keep their original hash and signature.
    - A rewritten commit changes hash, which drops its signature. Previously
      signed commits that must be rewritten (a parent changed, or the message was
      edited) are therefore signed again with the current signing configuration.
    - Signatures always come from the local signing configuration, whoever the
      commit is attributed to.
    - Reassigning only replaces the author or committer that matched USER. A commit
      matched only through a Co-authored-by trailer is signed but keeps its author.
    - Messages are edited as raw bytes, so message options only touch commit
      messages, never file contents. --remove-claude-comment runs first, then
      --replace/--delete in the order given.
    - filter-branch keeps a backup under refs/original/.
"""

import argparse
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

STATE_ENV = "GIT_HISTORY_SIGNING_STATE"
INTERNAL_FLAG = "--internal-commit-filter"

_ESCAPES = {"n": "\n", "r": "\r", "t": "\t", "\\": "\\"}
_ESCAPE_PATTERN = re.compile(r"\\([nrt\\])")
_IDENTITY_PATTERN = re.compile(r"^(.*?)\s*<([^>]*)>")
_COAUTHOR_PATTERN = re.compile(r"^co-authored-by:\s*(.*?)\s*<([^>]*)>", re.IGNORECASE | re.MULTILINE)
_COAUTHOR_LINE_PATTERN = re.compile(r"^\s*co-authored-by:\s*(.*?)\s*<([^>]*)>\s*$", re.IGNORECASE)
_CLAUDE_LINE_PATTERNS = (
    # Claude-Session: <url>, whatever the url looks like
    re.compile(r"^\s*claude-session:", re.IGNORECASE),
    # "Generated with [Claude Code](url)", optionally led by the robot emoji
    re.compile(r"^\s*(?:\U0001F916\s*)?generated with\s+\[?claude code\]?(?:\([^)]*\))?\s*$", re.IGNORECASE),
    # a line holding only a claude.ai/code session link, plain or as a markdown link
    re.compile(r"^\s*(?:\[[^\]]*\]\()?<?https?://claude\.(?:ai|com)/code/\S*?>?\)?\s*$", re.IGNORECASE),
)


@dataclass
class CommitInfo:
    sha: str
    subject: str
    signed: bool
    author: Optional[tuple] = None
    committer: Optional[tuple] = None
    coauthors: list = field(default_factory=list)
    message: bytes = b""

    @property
    def identities(self):
        return [i for i in (self.author, self.committer, *self.coauthors) if i]


@dataclass
class Plan:
    sign_targets: set = field(default_factory=set)
    changed_messages: set = field(default_factory=set)
    signed: set = field(default_factory=set)
    reassign_author: set = field(default_factory=set)
    reassign_committer: set = field(default_factory=set)

    def affects(self, sha):
        return any(
            sha in shas
            for shas in (self.sign_targets, self.changed_messages, self.reassign_author, self.reassign_committer)
        )


def run(cmd, check=True, capture_output=True, text=True, env=None, input=None):
    return subprocess.run(
        cmd,
        check=check,
        capture_output=capture_output,
        text=text,
        env=env,
        input=input,
    )


def expand_escapes(value):
    """Expand \\n, \\r, \\t and \\\\ in value; any other backslash is kept as typed."""
    return _ESCAPE_PATTERN.sub(lambda m: _ESCAPES[m.group(1)], value)


def apply_edits(message, edits):
    """Apply (old, new) byte pairs to message in order."""
    for old, new in edits:
        message = message.replace(old, new)
    return message


def is_claude_credit(line):
    """True for a message line that credits Claude: trailers, session links and tool footers."""
    text = line.decode("utf-8", errors="replace")
    if any(pattern.match(text) for pattern in _CLAUDE_LINE_PATTERNS):
        return True
    match = _COAUTHOR_LINE_PATTERN.match(text)
    if not match:
        return False
    name, email = match.group(1).lower(), match.group(2).lower()
    domain = email.rpartition("@")[2]
    return (
        domain == "anthropic.com"
        or domain.endswith(".anthropic.com")
        or "claude[bot]" in name
        or "claude[bot]" in email
    )


def remove_claude_credit(message):
    """Drop Claude credit lines plus the blank lines they leave behind; other text is untouched."""
    ends_with_newline = message.endswith(b"\n")
    lines = (message[:-1] if ends_with_newline else message).split(b"\n")
    kept = []
    just_removed = False
    any_removed = False
    for line in lines:
        if is_claude_credit(line):
            just_removed = any_removed = True
            continue
        if just_removed and not line.strip() and (not kept or not kept[-1].strip()):
            continue
        just_removed = False
        kept.append(line)
    if not any_removed:
        return message
    while kept and not kept[-1].strip():
        kept.pop()
    result = b"\n".join(kept)
    return result + b"\n" if kept and ends_with_newline else result


def edit_message(message, edits, remove_claude=False):
    """Claude credit removal runs first, then the --replace/--delete edits in order."""
    if remove_claude:
        message = remove_claude_credit(message)
    return apply_edits(message, edits)


def identity_matches(identity, users):
    """True when the (name, email) identity equals any user, ignoring case."""
    wanted = {u.strip().lower() for u in users}
    return identity is not None and (identity[0].lower() in wanted or identity[1].lower() in wanted)


def user_matches(identities, users):
    """True when any (name, email) identity equals any user, ignoring case."""
    return any(identity_matches(identity, users) for identity in identities)


def reassigned_identity(current, users, new_identity):
    """
    The identity to use instead of current. When current matches users, the non-None
    parts of new_identity (name, email) replace it; otherwise current is returned.
    """
    if not identity_matches(current, users):
        return current
    name, email = new_identity
    return (current[0] if name is None else name, current[1] if email is None else email)


def apply_identity(env, role, identity):
    """Set GIT_<ROLE>_NAME and GIT_<ROLE>_EMAIL in env from identity; None parts are left alone."""
    name, email = identity
    if name is not None:
        env[f"GIT_{role}_NAME"] = name
    if email is not None:
        env[f"GIT_{role}_EMAIL"] = email


def format_identity(identity):
    name, email = identity
    return f"{'(name unchanged)' if name is None else name} <{'(email unchanged)' if email is None else email}>"


def parse_commit(sha, raw):
    """Parse the raw content of a commit object as printed by `git cat-file`."""
    header, _, message = raw.partition(b"\n\n")
    author = committer = None
    signed = False
    for line in header.decode("utf-8", errors="replace").split("\n"):
        if line.startswith(("gpgsig ", "gpgsig-sha256 ")):
            signed = True
        elif line.startswith(("author ", "committer ")):
            role, _, rest = line.partition(" ")
            match = _IDENTITY_PATTERN.match(rest)
            if match:
                if role == "author":
                    author = (match.group(1), match.group(2))
                else:
                    committer = (match.group(1), match.group(2))
    text = message.decode("utf-8", errors="replace")
    coauthors = [(m.group(1), m.group(2)) for m in _COAUTHOR_PATTERN.finditer(text)]
    subject = text.strip().split("\n", 1)[0] if text.strip() else ""
    return CommitInfo(
        sha=sha,
        subject=subject,
        signed=signed,
        author=author,
        committer=committer,
        coauthors=coauthors,
        message=message,
    )


def read_commits(branch):
    """Read every commit reachable from branch in a single `git cat-file --batch` call."""
    shas = run(["git", "rev-list", branch]).stdout.split()
    if not shas:
        return []
    batch = subprocess.run(
        ["git", "cat-file", "--batch"],
        input=("\n".join(shas) + "\n").encode(),
        capture_output=True,
        check=True,
    ).stdout
    commits = []
    pos = 0
    while pos < len(batch):
        line_end = batch.index(b"\n", pos)
        sha, _, size = batch[pos:line_end].decode().split(" ")
        start = line_end + 1
        end = start + int(size)
        commits.append(parse_commit(sha, batch[start:end]))
        pos = end + 1
    return commits


def read_global_identity():
    """(name, email) from the global git config; a missing value is None."""
    values = []
    for key in ("user.name", "user.email"):
        result = run(["git", "config", "--global", "--includes", "--get", key], check=False)
        values.append(result.stdout.strip() or None)
    return tuple(values)


def build_plan(commits, sign_unsigned, users, edits, remove_claude=False, identity=None):
    plan = Plan()
    for commit in commits:
        if commit.signed:
            plan.signed.add(commit.sha)
        if sign_unsigned and not commit.signed:
            plan.sign_targets.add(commit.sha)
        if users and user_matches(commit.identities, users):
            plan.sign_targets.add(commit.sha)
            if identity:
                if commit.author and reassigned_identity(commit.author, users, identity) != commit.author:
                    plan.reassign_author.add(commit.sha)
                if commit.committer and reassigned_identity(commit.committer, users, identity) != commit.committer:
                    plan.reassign_committer.add(commit.sha)
        if (edits or remove_claude) and edit_message(commit.message, edits, remove_claude) != commit.message:
            plan.changed_messages.add(commit.sha)
    return plan


def build_state(plan, edits, remove_claude, identity):
    """The JSON-serializable settings handed to the commit filter processes."""
    return {
        "sign_targets": sorted(plan.sign_targets),
        "signed": sorted(plan.signed),
        "reassign_author": sorted(plan.reassign_author),
        "reassign_committer": sorted(plan.reassign_committer),
        "identity": list(identity) if identity else None,
        "remove_claude": remove_claude,
        "edits": [[old.hex(), new.hex()] for old, new in edits],
    }


def commit_filter(args):
    """
    Entry point used by `git filter-branch --commit-filter`.

    args is the `<tree> [-p <parent>]...` list from filter-branch; the original
    message arrives on stdin and the new commit id must be printed on stdout.
    """
    with open(os.environ[STATE_ENV], encoding="utf-8") as handle:
        state = json.load(handle)
    sign_targets = set(state["sign_targets"])
    signed = set(state["signed"])
    reassign = {"AUTHOR": set(state["reassign_author"]), "COMMITTER": set(state["reassign_committer"])}
    edits = [(bytes.fromhex(old), bytes.fromhex(new)) for old, new in state["edits"]]

    commit = os.environ["GIT_COMMIT"]
    message = sys.stdin.buffer.read()
    new_message = edit_message(message, edits, state["remove_claude"])
    new_parents = [args[i + 1] for i, arg in enumerate(args) if arg == "-p"]
    old_parents = run(["git", "rev-list", "--parents", "-n", "1", commit]).stdout.split()[1:]

    # filter-branch exports the original author and committer; override only the reassigned ones.
    env = os.environ.copy()
    reassigned = False
    for role, shas in reassign.items():
        if commit in shas:
            reassigned = True
            apply_identity(env, role, state["identity"])

    # Nothing to change, so keep the original object and its signature.
    if commit not in sign_targets and not reassigned and new_message == message and new_parents == old_parents:
        print(commit)
        return 0

    cmd = ["git", "commit-tree"]
    if commit in sign_targets or commit in signed:
        cmd.append("-S")
    result = subprocess.run(cmd + args, input=new_message, capture_output=True, env=env)
    if result.returncode != 0:
        sys.stderr.write(result.stderr.decode("utf-8", errors="replace"))
        return result.returncode
    sys.stdout.write(result.stdout.decode())
    return 0


def ensure_git_repo():
    try:
        out = run(["git", "rev-parse", "--is-inside-work-tree"])
    except (subprocess.CalledProcessError, FileNotFoundError):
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


class _EditAction(argparse.Action):
    """Collects --replace and --delete into one ordered list of (old, new) pairs."""

    def __call__(self, parser, namespace, values, option_string=None):
        if self.nargs == 2:
            old, new = values
        else:
            old, new = values, ""
        old = expand_escapes(old)
        if not old:
            parser.error(f"{option_string}: the text to match must not be empty")
        edits = list(getattr(namespace, self.dest, None) or [])
        edits.append((old.encode("utf-8"), expand_escapes(new).encode("utf-8")))
        setattr(namespace, self.dest, edits)


def _name_arg(value):
    name = value.strip()
    if not name or any(char in name for char in "<>\r\n"):
        raise argparse.ArgumentTypeError("must be a non-empty name without <, > or line breaks")
    return name


def _email_arg(value):
    email = value.strip()
    if not re.fullmatch(r"[^@\s<>]+@[^@\s<>]+", email):
        raise argparse.ArgumentTypeError("must look like name@example.com")
    return email


def check_usage(parser, args):
    wants_reassign = args.reassign_to_me or args.reassign_to_name or args.reassign_to_email
    if wants_reassign and not args.sign_user:
        parser.error("--reassign-to-me, --reassign-to-name and --reassign-to-email need --sign-user to choose whose commits to reassign")


def resolve_identity(parser, args):
    """The (name, email) that replaces the matched author/committer; None when not reassigning."""
    if not (args.reassign_to_me or args.reassign_to_name or args.reassign_to_email):
        return None
    name, email = args.reassign_to_name, args.reassign_to_email
    if args.reassign_to_me:
        global_name, global_email = read_global_identity()
        name = name or global_name
        email = email or global_email
        if not name or not email:
            parser.error(
                "--reassign-to-me needs user.name and user.email in the global git config "
                "(git config --global); set them or pass --reassign-to-name and --reassign-to-email"
            )
    return (name, email)


def build_parser():
    parser = argparse.ArgumentParser(
        prog="git_history_signing.py",
        description=(
            "Rewrite the current branch to sign commits, reassign their author and committer, "
            "and/or edit commit messages. With no action option, --sign-unsigned is assumed."
        ),
        epilog=(
            "examples:\n"
            "  %(prog)s\n"
            "      sign all currently unsigned commits\n"
            "  %(prog)s --sign-user jane@example.com --dry-run\n"
            "      preview signing every commit made or co-authored by jane\n"
            "  %(prog)s --sign-user noreply@anthropic.com --reassign-to-me --remove-claude-comment\n"
            "      take over commits made by that address: sign them as the global git user,\n"
            "      make that user their author/committer, and strip Claude credit lines\n"
            "  %(prog)s --remove-claude-comment\n"
            "      only strip Claude credit lines from every commit message\n"
            "  %(prog)s --replace 'ACME-' 'PROJ-' --delete '\\n\\nSigned-off-by: bot'\n"
            "      rewrite messages; '\\n' expands to a new line\n"
            "\n"
            "Rewriting history changes commit hashes. Back up or make sure a remote copy "
            "exists, then force-push with: git push --force-with-lease origin <branch>"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--sign-unsigned",
        action="store_true",
        help="sign commits that are currently unsigned (default when no action is given)",
    )
    parser.add_argument(
        "--sign-user",
        action="append",
        default=[],
        metavar="USER",
        help=(
            "sign every commit whose author, committer or Co-authored-by trailer matches "
            "USER (name or email, case-insensitive); repeat for several users. "
            "Also chooses the commits that the --reassign-to-* options rewrite"
        ),
    )
    reassign = parser.add_argument_group(
        "identity reassignment (requires --sign-user)",
        "Replace USER as the author and/or committer of the commits chosen by --sign-user. "
        "Only the field that matched USER changes; a commit matched only through a "
        "Co-authored-by trailer keeps its author.",
    )
    reassign.add_argument(
        "--reassign-to-me",
        action="store_true",
        help="use user.name and user.email from the global git config (git config --global)",
    )
    reassign.add_argument(
        "--reassign-to-name",
        type=_name_arg,
        metavar="NAME",
        help="use NAME as the new name (overrides the name from --reassign-to-me)",
    )
    reassign.add_argument(
        "--reassign-to-email",
        type=_email_arg,
        metavar="EMAIL",
        help="use EMAIL as the new email (overrides the email from --reassign-to-me)",
    )
    messages = parser.add_argument_group(
        "commit message edits",
        "Applied to every commit on the branch. --remove-claude-comment runs first, "
        "then --replace and --delete in the order given.",
    )
    messages.add_argument(
        "--replace",
        dest="edits",
        action=_EditAction,
        nargs=2,
        metavar=("OLD", "NEW"),
        help="replace OLD with NEW in commit messages; supports \\n, \\r, \\t and \\\\ escapes; repeatable",
    )
    messages.add_argument(
        "--delete",
        dest="edits",
        action=_EditAction,
        metavar="TEXT",
        help="delete TEXT from commit messages; supports \\n, \\r, \\t and \\\\ escapes; repeatable",
    )
    messages.add_argument(
        "--remove-claude-comment",
        action="store_true",
        help=(
            "remove Claude credit lines: Co-Authored-By trailers for Claude (anthropic.com "
            "or claude[bot]), Claude-Session trailers, 'Generated with Claude Code' "
            "footers and claude.ai/code session links"
        ),
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="list the commits that would change and exit without rewriting history",
    )
    parser.add_argument(
        "-y",
        "--yes",
        action="store_true",
        help="do not ask for confirmation before rewriting history",
    )
    return parser


_ACTION_LABELS = (
    ("sign_targets", "sign"),
    ("reassign_author", "reassign-author"),
    ("reassign_committer", "reassign-committer"),
    ("changed_messages", "edit-message"),
)


def action_summary(commit, plan):
    return "+".join(label for attr, label in _ACTION_LABELS if commit.sha in getattr(plan, attr))


def describe(commit, plan, users, identity, width):
    """Dry-run lines for one commit: its actions, then each identity change."""
    lines = [f"  {commit.sha[:10]}  {action_summary(commit, plan):<{width}}  {commit.subject}"]
    for role, current, shas in (
        ("author", commit.author, plan.reassign_author),
        ("committer", commit.committer, plan.reassign_committer),
    ):
        if commit.sha in shas:
            new = reassigned_identity(current, users, identity)
            lines.append(f"      {role}: {format_identity(current)} -> {format_identity(new)}")
    return lines


def rewrite_history(branch, state):
    handle = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8")
    try:
        with handle:
            json.dump(state, handle)

        # filter-branch evaluates the filter with sh, so use forward-slash, quoted paths.
        filter_cmd = " ".join(
            [
                shlex.quote(Path(sys.executable).as_posix()),
                shlex.quote(Path(__file__).resolve().as_posix()),
                INTERNAL_FLAG,
                '"$@"',
            ]
        )
        env = os.environ.copy()
        env[STATE_ENV] = handle.name
        env["FILTER_BRANCH_SQUELCH_WARNING"] = "1"

        print("Running git filter-branch...")
        subprocess.run(
            ["git", "filter-branch", "-f", "--commit-filter", filter_cmd, branch],
            check=True,
            text=True,
            env=env,
        )
    finally:
        os.unlink(handle.name)


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    check_usage(parser, args)
    edits = args.edits or []
    sign_unsigned = args.sign_unsigned or not (args.sign_user or edits or args.remove_claude_comment)

    ensure_git_repo()
    identity = resolve_identity(parser, args)
    ensure_clean_worktree()
    branch = get_current_branch()
    print(f"Current branch: {branch}")

    commits = read_commits(branch)
    plan = build_plan(commits, sign_unsigned, args.sign_user, edits, args.remove_claude_comment, identity)
    affected = [c for c in commits if plan.affects(c.sha)]
    if not affected:
        print("No matching commits found on this branch. Nothing to do.")
        return 0

    print(
        f"Found {len(affected)} commits to change on branch '{branch}': "
        f"{len(plan.sign_targets)} to sign, {len(plan.changed_messages)} with message edits, "
        f"{len(plan.reassign_author | plan.reassign_committer)} with author/committer reassigned."
    )
    if identity:
        print(f"Matched author/committer fields become: {format_identity(identity)}")
    if args.dry_run:
        width = max(len(action_summary(c, plan)) for c in affected)
        for commit in affected:
            print("\n".join(describe(commit, plan, args.sign_user, identity, width)))
        print("Dry run: history was not modified.")
        return 0

    print("This will rewrite history on this branch (previously signed descendants are signed again).")
    print("Ensure you have backups or a remote you can recover from.")
    if not args.yes:
        confirm = input("Proceed with history rewrite? [y/N]: ").strip().lower()
        if confirm not in ("y", "yes"):
            print("Aborting.")
            return 0

    try:
        rewrite_history(branch, build_state(plan, edits, args.remove_claude_comment, identity))
    except subprocess.CalledProcessError as e:
        print("Error while running git filter-branch:", file=sys.stderr)
        print(e, file=sys.stderr)
        print("You may need to run `git filter-branch --force --index-filter 'true'` to clean up refs/original.", file=sys.stderr)
        return 1

    print()
    print("History rewrite complete for branch:", branch)
    print("Verify the result with:")
    print(f"  git log --show-signature {branch}")
    print()
    print("If everything looks good, force-push the branch:")
    print(f"  git push --force-with-lease origin {branch}")
    return 0


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == INTERNAL_FLAG:
        sys.exit(commit_filter(sys.argv[2:]))
    sys.exit(main())

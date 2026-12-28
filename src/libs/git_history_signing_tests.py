from unittest import TestCase
from unittest.mock import patch
from git_history_signing import (
    apply_identity,
    apply_edits,
    build_parser,
    build_plan,
    build_state,
    check_usage,
    edit_message,
    expand_escapes,
    parse_commit,
    reassigned_identity,
    remove_claude_credit,
    resolve_identity,
    user_matches,
)

SIGNED_COMMIT = (
    b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n"
    b"author Jane Doe <jane@example.com> 1700000000 -0700\n"
    b"committer Bot <bot@example.com> 1700000000 -0700\n"
    b"gpgsig -----BEGIN SSH SIGNATURE-----\n"
    b" abc\n"
    b" -----END SSH SIGNATURE-----\n"
    b"\n"
    b"Fix thing\n\nCo-authored-by: Sam Roe <SAM@example.com>\n"
)

UNSIGNED_COMMIT = (
    b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n"
    b"author Lee <lee@example.com> 1700000000 -0700\n"
    b"committer Lee <lee@example.com> 1700000000 -0700\n"
    b"\n"
    b"Add ACME-1 line one\nline two\n"
)

CLAUDE_COMMIT = (
    b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n"
    b"author Claude <noreply@anthropic.com> 1700000000 -0700\n"
    b"committer GitHub <noreply@github.com> 1700000000 -0700\n"
    b"\n"
    b"Add feature\n\nCo-Authored-By: Claude Fable 5.1 <noreply@anthropic.com>\n"
)

ME = ("Me", "me@example.com")


class TestExpandEscapes(TestCase):

    def test_newline_expansion(self):
        self.assertEqual(expand_escapes(r"a\nb"), "a\nb")

    def test_crlf_and_tab(self):
        self.assertEqual(expand_escapes(r"a\r\n\tb"), "a\r\n\tb")

    def test_escaped_backslash_stays_literal(self):
        self.assertEqual(expand_escapes(r"a\\nb"), "a\\nb")

    def test_unknown_escape_is_kept(self):
        self.assertEqual(expand_escapes(r"C:\dir"), r"C:\dir")


class TestApplyEdits(TestCase):

    def test_replace_and_delete_in_order(self):
        edits = [(b"ACME-", b"PROJ-"), (b"\nline two", b"")]
        self.assertEqual(apply_edits(b"Add ACME-1 line one\nline two\n", edits), b"Add PROJ-1 line one\n")

    def test_multiline_replace(self):
        self.assertEqual(apply_edits(b"a\nb\nc", [(b"\n", b" ")]), b"a b c")


class TestParseCommit(TestCase):

    def test_signed_commit_detected_with_all_identities(self):
        commit = parse_commit("a" * 40, SIGNED_COMMIT)
        self.assertTrue(commit.signed)
        self.assertEqual(commit.subject, "Fix thing")
        self.assertIn(("Jane Doe", "jane@example.com"), commit.identities)
        self.assertIn(("Sam Roe", "SAM@example.com"), commit.identities)

    def test_unsigned_commit(self):
        self.assertFalse(parse_commit("b" * 40, UNSIGNED_COMMIT).signed)


class TestUserMatchesAndPlan(TestCase):

    def test_matches_name_or_email_case_insensitive(self):
        identities = [("Sam Roe", "SAM@example.com")]
        self.assertTrue(user_matches(identities, ["sam@example.com"]))
        self.assertTrue(user_matches(identities, ["sam roe"]))
        self.assertFalse(user_matches(identities, ["sam"]))

    def test_plan_targets_unsigned_user_and_message_edits(self):
        signed = parse_commit("a" * 40, SIGNED_COMMIT)
        unsigned = parse_commit("b" * 40, UNSIGNED_COMMIT)
        plan = build_plan([signed, unsigned], True, ["sam@example.com"], [(b"ACME-", b"PROJ-")])
        self.assertEqual(plan.sign_targets, {"a" * 40, "b" * 40})
        self.assertEqual(plan.changed_messages, {"b" * 40})
        self.assertEqual(plan.signed, {"a" * 40})

    def test_plan_signs_only_requested_user(self):
        signed = parse_commit("a" * 40, SIGNED_COMMIT)
        unsigned = parse_commit("b" * 40, UNSIGNED_COMMIT)
        plan = build_plan([signed, unsigned], False, ["lee@example.com"], [])
        self.assertEqual(plan.sign_targets, {"b" * 40})


class TestParser(TestCase):

    def test_edits_keep_order_and_expand_newlines(self):
        args = build_parser().parse_args(["--replace", r"a\nb", "c", "--delete", r"\nx"])
        self.assertEqual(args.edits, [(b"a\nb", b"c"), (b"\nx", b"")])

    def test_empty_match_text_rejected(self):
        with self.assertRaises(SystemExit):
            build_parser().parse_args(["--delete", ""])

    def test_invalid_reassign_email_rejected(self):
        with self.assertRaises(SystemExit):
            build_parser().parse_args(["--reassign-to-email", "not-an-email"])

    def test_reassign_requires_sign_user(self):
        parser = build_parser()
        with self.assertRaises(SystemExit):
            check_usage(parser, parser.parse_args(["--reassign-to-me"]))
        check_usage(parser, parser.parse_args(["--reassign-to-me", "--sign-user", "lee"]))


class TestRemoveClaudeCredit(TestCase):

    def test_trailers_from_the_request_example_are_removed(self):
        message = (
            b"Add feature\n\nDetails.\n\n"
            b"Co-Authored-By: Claude Fable 5.1 <noreply@anthropic.com>\n"
            b"Claude-Session: [https://claude.ai/code/<sessionid>](https://claude.ai/code/<sessionid>)\n"
        )
        self.assertEqual(remove_claude_credit(message), b"Add feature\n\nDetails.\n")

    def test_footer_and_session_link_removed_without_leaving_extra_blank_lines(self):
        message = (
            b"Fix\n\n\xf0\x9f\xa4\x96 Generated with [Claude Code](https://claude.com/claude-code)\n\n"
            b"https://claude.ai/code/session_01abc\n\n"
            b"Co-Authored-By: Claude <noreply@anthropic.com>\n\n"
            b"Signed-off-by: A <a@example.com>\n"
        )
        self.assertEqual(remove_claude_credit(message), b"Fix\n\nSigned-off-by: A <a@example.com>\n")

    def test_bot_coauthor_removed_but_human_claude_kept(self):
        message = (
            b"Pair\n\n"
            b"Co-authored-by: claude[bot] <1+claude[bot]@users.noreply.github.com>\n"
            b"Co-authored-by: Claude Martin <claude.martin@users.noreply.github.com>\n"
        )
        self.assertEqual(
            remove_claude_credit(message),
            b"Pair\n\nCo-authored-by: Claude Martin <claude.martin@users.noreply.github.com>\n",
        )

    def test_message_without_credit_is_returned_unchanged(self):
        message = b"Mention Claude in prose\n\n\n\nhttps://claude.ai/chat/123\n"
        self.assertIs(remove_claude_credit(message), message)

    def test_crlf_line_endings_are_preserved(self):
        message = b"Fix\r\n\r\nCo-Authored-By: Claude <noreply@anthropic.com>\r\n"
        self.assertEqual(remove_claude_credit(message), b"Fix\r\n")

    def test_credit_removal_runs_before_replace_edits(self):
        message = b"Fix Claude bug\n\nClaude-Session: https://claude.ai/code/x\n"
        self.assertEqual(edit_message(message, [(b"Claude", b"Bot")], True), b"Fix Bot bug\n")


class TestReassign(TestCase):

    def test_matching_identity_is_replaced_and_others_are_kept(self):
        claude = ("Claude", "noreply@anthropic.com")
        self.assertEqual(reassigned_identity(claude, ["claude"], ME), ME)
        self.assertEqual(reassigned_identity(("Lee", "lee@example.com"), ["claude"], ME), ("Lee", "lee@example.com"))

    def test_partial_identity_keeps_the_other_part(self):
        claude = ("Claude", "noreply@anthropic.com")
        self.assertEqual(reassigned_identity(claude, ["claude"], (None, "me@example.com")), ("Claude", "me@example.com"))
        self.assertEqual(reassigned_identity(claude, ["claude"], ("Me", None)), ("Me", "noreply@anthropic.com"))

    def test_plan_reassigns_only_the_matched_role(self):
        claude = parse_commit("c" * 40, CLAUDE_COMMIT)
        plan = build_plan([claude], False, ["noreply@anthropic.com"], [], False, ME)
        self.assertEqual(plan.reassign_author, {"c" * 40})
        self.assertEqual(plan.reassign_committer, set())
        self.assertEqual(plan.sign_targets, {"c" * 40})

    def test_coauthor_only_match_is_signed_but_not_reassigned(self):
        signed = parse_commit("a" * 40, SIGNED_COMMIT)
        plan = build_plan([signed], False, ["sam@example.com"], [], False, ME)
        self.assertEqual(plan.sign_targets, {"a" * 40})
        self.assertEqual(plan.reassign_author | plan.reassign_committer, set())

    def test_plan_flags_commits_whose_message_credit_is_removed(self):
        claude = parse_commit("c" * 40, CLAUDE_COMMIT)
        plan = build_plan([claude], False, [], [], True, None)
        self.assertEqual(plan.changed_messages, {"c" * 40})

    def test_apply_identity_sets_only_given_parts(self):
        env = {"GIT_AUTHOR_NAME": "Old", "GIT_AUTHOR_EMAIL": "old@example.com"}
        apply_identity(env, "AUTHOR", (None, "new@example.com"))
        self.assertEqual(env, {"GIT_AUTHOR_NAME": "Old", "GIT_AUTHOR_EMAIL": "new@example.com"})

    def test_state_round_trips_through_json(self):
        import json
        claude = parse_commit("c" * 40, CLAUDE_COMMIT)
        plan = build_plan([claude], False, ["claude"], [(b"a", b"b")], True, ME)
        state = json.loads(json.dumps(build_state(plan, [(b"a", b"b")], True, ME)))
        self.assertEqual(state["identity"], list(ME))
        self.assertEqual(state["reassign_author"], ["c" * 40])
        self.assertTrue(state["remove_claude"])


class TestResolveIdentity(TestCase):

    def resolve(self, *argv):
        parser = build_parser()
        return resolve_identity(parser, parser.parse_args(["--sign-user", "x", *argv]))

    def test_no_reassign_options_means_no_identity(self):
        self.assertIsNone(self.resolve())

    @patch("git_history_signing.read_global_identity", return_value=("Global", "global@example.com"))
    def test_reassign_to_me_uses_global_config_and_explicit_options_override(self, _):
        self.assertEqual(self.resolve("--reassign-to-me"), ("Global", "global@example.com"))
        self.assertEqual(
            self.resolve("--reassign-to-me", "--reassign-to-email", "me@example.com"),
            ("Global", "me@example.com"),
        )

    @patch("git_history_signing.read_global_identity", return_value=(None, "global@example.com"))
    def test_reassign_to_me_fails_when_global_identity_is_incomplete(self, _):
        with self.assertRaises(SystemExit):
            self.resolve("--reassign-to-me")
        self.assertEqual(self.resolve("--reassign-to-me", "--reassign-to-name", "Me"), ("Me", "global@example.com"))

    def test_explicit_name_only_leaves_email_unchanged(self):
        self.assertEqual(self.resolve("--reassign-to-name", "Me"), ("Me", None))

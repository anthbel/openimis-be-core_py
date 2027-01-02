"""The password reset mail: its sender and the number sent to one account."""

import json
import re
import time
from smtplib import SMTPDataError, SMTPRecipientsRefused
from unittest import mock
from urllib.parse import parse_qs, urlsplit

from celery.exceptions import SoftTimeLimitExceeded
from django.conf import settings
from django.core import mail
from django.core.cache import caches
from django.core.exceptions import ValidationError
from django.db import connection
from django.test import TestCase, override_settings
from django.test.client import RequestFactory
from django.test.utils import CaptureQueriesContext
from graphql_jwt.refresh_token.shortcuts import create_refresh_token

import core
from core.models.openimis_graphql_test_case import openIMISGraphQLTestCase
from core.services import reset_user_password, set_user_password
from core.tasks import send_password_reset_mail
from core.test_helpers import create_test_interactive_user

RESET = """
mutation ($username: String!) {
  resetPassword(input: {username: $username}) { success error }
}
"""


def clear_counts():
    caches[getattr(settings, "RATELIMIT_USE_CACHE", "default")].clear()


def account(username):
    return create_test_interactive_user(
        username=username, custom_props={"email": f"{username}@example.org"}
    )


def request_reset(username):
    return reset_user_password(RequestFactory().post("/"), username)


def failing_server(**kwargs):
    return mock.patch(
        "core.services.userServices.send_mail", side_effect=ConnectionRefusedError, **kwargs
    )


def link_token(message):
    link = re.search(r"\S+/set_password\?token=\S+", message.body).group(0)
    return parse_qs(urlsplit(link).query)["token"][0]


class ResetMailSenderTest(TestCase):
    def setUp(self):
        clear_counts()
        self.user = account("reset_sender")

    def _sender(self):
        request_reset(self.user.username)
        return mail.outbox[-1].from_email

    @override_settings(EMAIL_HOST_USER="login@example.org")
    def test_the_login_is_the_sender_when_the_project_sets_none(self):
        self.assertFalse(settings.is_overridden("DEFAULT_FROM_EMAIL"))
        self.assertEqual(self._sender(), "login@example.org")

    @override_settings(EMAIL_HOST_USER="apikey", DEFAULT_FROM_EMAIL="no-reply@example.org")
    def test_default_from_email_is_the_sender(self):
        self.assertEqual(self._sender(), "no-reply@example.org")

    @override_settings(EMAIL_HOST_USER="login@example.org", DEFAULT_FROM_EMAIL="")
    def test_an_empty_sender_leaves_the_login(self):
        self.assertEqual(self._sender(), "login@example.org")


class ResetMailLimitTest(TestCase):
    def setUp(self):
        clear_counts()
        # One instant for every request of a test: no period ends in the middle of it.
        self.now = time.time()
        clock = mock.patch("time.time", side_effect=lambda: self.now)
        clock.start()
        self.addCleanup(clock.stop)
        self.user = account("reset_limit")

    def _request(self, times, username=None):
        for _ in range(times):
            request_reset(username or self.user.username)

    def test_three_mails_are_sent_to_one_account(self):
        self._request(5)

        self.assertEqual(len(mail.outbox), 3)

    def test_the_username_and_the_address_share_the_count(self):
        self._request(3)
        self._request(2, username=self.user.email)

        self.assertEqual(len(mail.outbox), 3)

    def test_each_account_has_its_own_count(self):
        other = account("reset_other")
        self._request(5)
        self._request(1, username=other.username)

        self.assertEqual(mail.outbox[-1].to, [other.email])
        self.assertEqual(len(mail.outbox), 4)

    def test_mails_are_sent_again_after_an_hour(self):
        self._request(5)
        self.now += 3601
        self._request(1)

        self.assertEqual(len(mail.outbox), 4)

    def _failing_request(self):
        with failing_server(), self.assertRaises(ConnectionRefusedError):
            request_reset(self.user.username)

    def test_a_failed_sending_is_not_counted(self):
        self._request(2)
        for _ in range(4):
            self._failing_request()
        self._request(2)

        self.assertEqual(len(mail.outbox), 3)

    def test_requests_made_while_a_mail_is_being_sent_are_counted(self):
        asked = []

        def send(**kwargs):
            asked.append(kwargs["recipient_list"])
            if len(asked) < 6:
                request_reset(self.user.username)
            return 1

        with mock.patch("core.services.userServices.send_mail", side_effect=send):
            request_reset(self.user.username)

        self.assertEqual(len(asked), 3)

    def test_an_account_without_an_address_is_refused_every_time(self):
        nobody = create_test_interactive_user(username="reset_no_mail", custom_props={"email": ""})

        for _ in range(4):
            with self.assertRaises(ValidationError):
                request_reset(nobody.username)

    def test_a_link_already_sent_still_sets_the_password(self):
        self._request(5)

        set_user_password(
            RequestFactory().post("/"), self.user.username,
            link_token(mail.outbox[0]), "An0ther-Pa55word!",
        )

        self.user.i_user.refresh_from_db()
        self.assertTrue(self.user.i_user.check_password("An0ther-Pa55word!"))

    def test_a_request_over_the_limit_keeps_the_sessions(self):
        self._request(3)
        refresh_token = create_refresh_token(self.user)

        self._request(1)

        refresh_token.refresh_from_db()
        self.assertIsNone(refresh_token.revoked)


class ResetMailAnswerTest(openIMISGraphQLTestCase):
    def setUp(self):
        clear_counts()

    def _answer(self, username):
        response = self.query(RESET, variables={"username": username})
        return json.loads(response.content)

    def test_the_answer_does_not_tell_the_cases_apart(self):
        user = account("reset_answer")
        sent = [self._answer(user.username) for _ in range(3)]
        over_the_limit = self._answer(user.username)
        unknown = self._answer("nobody_of_that_name")

        expected = {"data": {"resetPassword": {"success": True, "error": None}}}
        self.assertEqual(sent + [over_the_limit, unknown], [expected] * 5)
        self.assertEqual(len(mail.outbox), 3)

    def test_the_answer_does_not_tell_that_no_mail_left(self):
        user = account("reset_unsent")
        nobody = create_test_interactive_user(username="reset_no_address", custom_props={"email": ""})
        answers = []

        with failing_server(), self.assertLogs(level="ERROR") as logs:
            for username in (user.username, nobody.username, "nobody_of_that_name"):
                answers.append(self._answer(username))

        self.assertEqual(answers, [{"data": {"resetPassword": {"success": True, "error": None}}}] * 3)
        written = "\n".join(logs.output)
        self.assertIn(f"Password reset mail not sent to user {user}: ConnectionRefusedError", written)
        self.assertIn(f"Password reset mail not sent to user {nobody}", written)
        self.assertNotIn("nobody_of_that_name", written)


class ResetMailWorkerTest(openIMISGraphQLTestCase):
    """With asynchronous mutations the request queues the user name and reads no account."""

    def setUp(self):
        clear_counts()
        self.user = account("reset_queue")
        self.nobody = create_test_interactive_user(username="reset_queue_bare", custom_props={"email": ""})
        asynchronous = mock.patch.object(core, "async_mutations", True)
        asynchronous.start()
        self.addCleanup(asynchronous.stop)

    def _ask(self, username):
        with CaptureQueriesContext(connection) as queries:
            content = json.loads(self.query(RESET, variables={"username": username}).content)
        return content, [re.sub(r"'[^']*'", "?", query["sql"]) for query in queries]

    def _over_the_limit(self):
        user = account("reset_queue_over")
        for _ in range(4):
            send_password_reset_mail(user.username)
        return user

    def test_every_request_does_the_same_work(self):
        names = [
            self.user.username, self.user.email, self.nobody.username, self._over_the_limit().username,
            "nobody_of_that_name",
        ]
        mail.outbox.clear()

        with mock.patch("core.schema.send_password_reset_mail.delay") as queue:
            asked = [self._ask(name) for name in names]

        content, queries = asked[0]
        self.assertEqual(content, {"data": {"resetPassword": {"success": True, "error": None}}})
        self.assertEqual(asked, [(content, queries)] * len(names))
        self.assertEqual([call.args for call in queue.call_args_list], [(name,) for name in names])
        self.assertEqual(mail.outbox, [])

    def test_a_queue_out_of_reach_is_answered_alike_for_every_account(self):
        with mock.patch("core.schema.send_password_reset_mail.delay", side_effect=ConnectionRefusedError):
            answers = [
                self._ask(name)[0]["data"]["resetPassword"] for name in (self.user.username, "nobody_of_that_name")
            ]

        self.assertFalse(answers[0]["success"])
        self.assertEqual(answers[0], answers[1])

    def test_the_worker_sends_the_mail_and_keeps_the_limit(self):
        for _ in range(5):
            send_password_reset_mail(self.user.username)
        send_password_reset_mail("nobody_of_that_name")

        self.assertEqual([message.to for message in mail.outbox], [[self.user.email]] * 3)

    def test_the_worker_gives_the_count_back_and_fails_when_no_mail_leaves(self):
        with failing_server():
            for _ in range(4):
                with self.assertRaises(ConnectionRefusedError):
                    send_password_reset_mail(self.user.username)
        for _ in range(4):
            send_password_reset_mail(self.user.username)

        self.assertEqual(len(mail.outbox), 3)

    def _resets(self, username, number=1, address="192.0.2.1"):
        """One document that asks for that number of resets; gives its answers."""
        fields = " ".join(
            f"r{n}: resetPassword(input: {{username: $username}}) {{ success error }}" for n in range(number)
        )
        response = self.client.post(
            f"/{settings.SITE_ROOT()}graphql", REMOTE_ADDR=address, content_type="application/json",
            data=json.dumps({
                "query": f"mutation ($username: String!) {{ {fields} }}", "variables": {"username": username},
            }),
        )
        return list(response.json()["data"].values())

    def test_a_caller_queues_a_limited_number_of_resets(self):
        with mock.patch("core.schema.send_password_reset_mail.delay") as queue, \
                self.assertLogs(level="WARNING") as logs:
            answers = self._resets("nobody_of_that_name", 200)
            self.assertEqual(queue.call_count, 30)
            for _ in range(3):
                answers += self._resets(self.user.username)
            self.assertEqual(queue.call_count, 30)

        self.assertEqual(answers, [{"success": True, "error": None}] * 203)
        self.assertEqual(len([line for line in logs.output if "Password resets of one caller" in line]), 1)

    def test_resets_of_several_documents_share_the_limit(self):
        with mock.patch("core.schema.send_password_reset_mail.delay") as queue:
            for _ in range(4):
                self._resets(self.user.username, 9)

        self.assertEqual(queue.call_count, 30)

    def test_another_address_has_its_own_limit(self):
        with mock.patch("core.schema.send_password_reset_mail.delay") as queue:
            self._resets("nobody_of_that_name", 200)
            queue.reset_mock()
            self._resets(self.user.username, address="192.0.2.2")

        queue.assert_called_once_with(self.user.username)

    def test_the_limit_of_a_caller_ends_within_five_minutes(self):
        now = time.time()
        with mock.patch("core.schema.send_password_reset_mail.delay") as queue, \
                mock.patch("time.time", side_effect=lambda: now):
            self._resets("nobody_of_that_name", 200)
            queue.reset_mock()
            now += 301
            self._resets(self.user.username)

        queue.assert_called_once_with(self.user.username)

    def test_a_name_no_account_can_have_is_not_queued(self):
        with mock.patch("core.schema.send_password_reset_mail.delay") as queue:
            answers = self._resets("x" * 100_000) + self._resets("x" * 201) + self._resets("x" * 200)

        self.assertEqual(answers, [{"success": True, "error": None}] * 3)
        queue.assert_called_once_with("x" * 200)

    def test_a_count_out_of_reach_is_answered_alike_and_queues_nothing(self):
        with mock.patch("core.schema.send_password_reset_mail.delay") as queue, \
                mock.patch("core.services.userServices.get_usage", side_effect=OSError):
            answers = self._resets(self.user.username) + self._resets("nobody_of_that_name")

        self.assertFalse(answers[0]["success"])
        self.assertEqual(answers[0], answers[1])
        queue.assert_not_called()


class SilentMailServerTest(TestCase):
    """A server that keeps a sending waiting before it fails is left alone for three minutes."""

    def setUp(self):
        clear_counts()
        self.addCleanup(clear_counts)
        self.user = account("reset_silent")
        self.now = time.time()
        self.waited = 0
        for name, clock in (("time.time", lambda: self.now), ("time.monotonic", lambda: self.waited)):
            patch = mock.patch(name, side_effect=clock)
            patch.start()
            self.addCleanup(patch.stop)

    def _server_fails_after(self, seconds, error=ConnectionResetError):
        def send(**kwargs):
            self.waited += seconds
            raise error

        return mock.patch("core.services.userServices.send_mail", side_effect=send)

    def test_one_silent_sending_keeps_the_next_ones_from_waiting(self):
        other = account("reset_silent_other")
        for error in (ConnectionResetError, SoftTimeLimitExceeded):
            with self.subTest(error=error), self._server_fails_after(10, error) as sending:
                clear_counts()
                with self.assertRaises(error):
                    send_password_reset_mail(self.user.username)
                with self.assertLogs(level="ERROR") as logs:
                    for username in (self.user.username, other.username):
                        send_password_reset_mail(username)

                self.assertEqual(sending.call_count, 1)
                self.assertIn(f"not sent to user {other}", logs.output[1])

    def test_mails_are_sent_again_after_the_pause_and_none_was_counted(self):
        with self._server_fails_after(10), self.assertRaises(ConnectionResetError):
            send_password_reset_mail(self.user.username)
        for _ in range(4):
            send_password_reset_mail(self.user.username)
        self.assertEqual(mail.outbox, [])

        self.now += 181
        for _ in range(4):
            send_password_reset_mail(self.user.username)

        self.assertEqual(len(mail.outbox), 3)

    def test_a_server_that_refuses_at_once_is_tried_every_time(self):
        with self._server_fails_after(0.1) as sending:
            for _ in range(3):
                with self.assertRaises(ConnectionResetError):
                    send_password_reset_mail(self.user.username)

        self.assertEqual(sending.call_count, 3)

    def test_a_mail_the_server_refuses_late_keeps_nobody_else_from_theirs(self):
        other = account("reset_refused_other")
        for error in (SMTPRecipientsRefused({self.user.email: (550, b"unknown")}), SMTPDataError(550, b"refused")):
            with self.subTest(error=type(error)):
                clear_counts()
                mail.outbox.clear()
                with self._server_fails_after(10, error), self.assertRaises(type(error)):
                    send_password_reset_mail(self.user.username)

                send_password_reset_mail(other.username)

                self.assertEqual([message.to for message in mail.outbox], [[other.email]])

    def test_a_mail_the_server_refuses_counts_for_its_account(self):
        refusal = SMTPRecipientsRefused({self.user.email: (550, b"unknown")})
        with self._server_fails_after(10, refusal) as sending:
            for _ in range(3):
                with self.assertRaises(SMTPRecipientsRefused):
                    send_password_reset_mail(self.user.username)
            send_password_reset_mail(self.user.username)

        self.assertEqual(sending.call_count, 3)

    def test_a_sending_has_a_time_limit(self):
        self.assertEqual(send_password_reset_mail.soft_time_limit, 30)


class ResetMailCountCacheTest(TestCase):
    """The count is kept where the project keeps its rate limits."""

    MEMORY = "django.core.cache.backends.locmem.LocMemCache"

    def test_the_count_survives_a_full_default_cache(self):
        caches_of_the_project = {
            "default": {"BACKEND": self.MEMORY, "LOCATION": "reset-default", "OPTIONS": {"MAX_ENTRIES": 10}},
            "ratelimit": {"BACKEND": self.MEMORY, "LOCATION": "reset-limits"},
        }
        user = account("reset_count")

        with override_settings(CACHES=caches_of_the_project, RATELIMIT_USE_CACHE="ratelimit"):
            caches["ratelimit"].clear()
            for round_of_requests in range(3):
                for _ in range(3):
                    request_reset(user.username)
                for entry in range(50):
                    caches["default"].set(f"{round_of_requests}-{entry}", entry)

        self.assertEqual(len(mail.outbox), 3)

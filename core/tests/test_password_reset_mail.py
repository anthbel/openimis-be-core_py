"""The password reset mail: its sender and the number sent to one account."""

import json
import re
import time
from unittest import mock
from urllib.parse import parse_qs, urlsplit

from django.conf import settings
from django.core import mail
from django.core.cache import caches
from django.core.exceptions import ValidationError
from django.test import TestCase, override_settings
from django.test.client import RequestFactory
from graphql_jwt.refresh_token.shortcuts import create_refresh_token

from core.models.openimis_graphql_test_case import openIMISGraphQLTestCase
from core.services import reset_user_password, set_user_password
from core.test_helpers import create_test_interactive_user

RESET = """
mutation ($username: String!) {
  resetPassword(input: {username: $username}) { success error }
}
"""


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
        caches["default"].clear()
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
        caches["default"].clear()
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

    def test_no_success_is_answered_while_the_mail_cannot_be_sent(self):
        user = account("reset_unsent")

        with failing_server():
            answers = [self._answer(user.username)["data"]["resetPassword"] for _ in range(5)]

        self.assertEqual([answer["success"] for answer in answers], [False] * 5)

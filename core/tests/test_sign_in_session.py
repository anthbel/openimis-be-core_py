import json

from django.conf import settings
from django.test import TestCase

from core.test_helpers import create_test_interactive_user

SIGN_IN = """
mutation ($username: String!, $password: String!) {
  tokenAuth(username: $username, password: $password) { refreshExpiresIn }
}
"""
PASSWORD = "S3cret!pass"


class SignInOverAnOpenSessionTest(TestCase):
    """After a sign-in, requests run as the user who signed in, whoever had a session before."""

    @classmethod
    def setUpTestData(cls):
        cls.staff_user = create_test_interactive_user(username="session_staff", password=PASSWORD)
        cls.user = create_test_interactive_user(
            username="session_agent", password=PASSWORD, custom_props={"is_superuser": False}
        )

    def setUp(self):
        self.client.force_login(self.staff_user, backend="django.contrib.auth.backends.ModelBackend")

    def _query(self, query, **variables):
        response = self.client.post(
            f"/{settings.SITE_ROOT()}graphql",
            data=json.dumps({"query": query, "variables": variables}),
            content_type="application/json",
        )
        return response.json()

    def _graphql_user(self):
        return self._query("{ user { username } }")["data"]["user"]["username"]

    def _rest_user(self):
        return self.client.get(f"/{settings.SITE_ROOT()}core/users/current_user/").json()["username"]

    def test_requests_run_as_the_user_who_signed_in(self):
        self.assertEqual("session_staff", self._graphql_user())

        signed_in = self._query(SIGN_IN, username="session_agent", password=PASSWORD)

        self.assertNotIn("errors", signed_in)
        self.assertEqual("session_agent", self._rest_user())
        self.assertEqual("session_agent", self._graphql_user())

    def test_requests_still_run_as_that_user_once_the_token_is_renewed(self):
        self._query(SIGN_IN, username="session_agent", password=PASSWORD)

        renewed = self._query("mutation { refreshToken { refreshExpiresIn } }")

        self.assertNotIn("errors", renewed)
        self.assertEqual("session_agent", self._rest_user())
        self.assertEqual("session_agent", self._graphql_user())

    def test_a_refused_sign_in_leaves_the_session(self):
        refused = self._query(SIGN_IN, username="session_agent", password="wrong")

        self.assertIn("errors", refused)
        self.assertEqual("session_staff", self._graphql_user())

import json

from django.conf import settings
from django.contrib.sessions.backends.db import SessionStore
from django.middleware.csrf import get_token
from django.test import RequestFactory, TestCase, override_settings

from core.test_helpers import create_test_interactive_user, create_test_technical_user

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

    def test_a_technical_user_signs_in(self):
        technical_user = create_test_technical_user(username="session_service").t_user
        technical_user.set_password(PASSWORD)
        technical_user.save()

        signed_in = self._query(SIGN_IN, username="session_service", password=PASSWORD)

        self.assertNotIn("errors", signed_in)
        self.assertEqual("session_service", self._rest_user())
        self.assertEqual("session_service", self._graphql_user())


@override_settings(MODE="prod", IS_TESTING=False, USER_AGENT_CSRF_BYPASS=[])
class PageOpenedBeforeASignInTest(TestCase):
    """The CSRF token of a page is refused once another user has signed in to its session."""

    @classmethod
    def setUpTestData(cls):
        cls.staff_user = create_test_interactive_user(username="session_staff", password=PASSWORD)
        cls.user = create_test_interactive_user(
            username="session_agent", password=PASSWORD, custom_props={"is_superuser": False}
        )

    def _query(self, query, csrf_token=None, **variables):
        headers = {"HTTP_X_CSRFTOKEN": csrf_token} if csrf_token else {}
        response = self.client.post(
            f"/{settings.SITE_ROOT()}graphql",
            data=json.dumps({"query": query, "variables": variables}),
            content_type="application/json",
            **headers,
        )
        return response.json()

    def _save_language(self, csrf_token):
        return self._query(
            'mutation { changeUserLanguage(input: {languageId: "en"}) { internalId } }', csrf_token
        )

    def test_a_page_does_not_save_as_the_user_who_signed_in_outside_it(self):
        self._query(SIGN_IN, username="session_agent", password=PASSWORD)
        page_token = self._query("mutation { getCsrfToken { csrfToken } }")["data"]["getCsrfToken"]["csrfToken"]
        self.assertNotIn("errors", self._save_language(page_token))
        # The sign-out of the administration site removes the token cookie and keeps a session without user.
        del self.client.cookies["JWT"]

        self.client.force_login(self.staff_user, backend="django.contrib.auth.backends.ModelBackend")

        refused = self._save_language(page_token)
        self.assertEqual("CSRF_FAILED", refused["errors"][0]["extensions"]["code"])


def with_csrf_middleware():
    """The stack of a production server; the one of a development server has no CSRF middleware."""
    csrf = "django.middleware.csrf.CsrfViewMiddleware"
    stack = [name for name in settings.MIDDLEWARE if name != csrf]
    stack.insert(stack.index("django.contrib.auth.middleware.AuthenticationMiddleware"), csrf)
    return stack


@override_settings(
    MODE="prod", IS_TESTING=False, USER_AGENT_CSRF_BYPASS=[], CSRF_USE_SESSIONS=True,
    MIDDLEWARE=with_csrf_middleware(),
)
class SessionBeforeASignInTest(TestCase):
    """A sign-in keeps neither the session the browser comes with nor its CSRF token."""

    @classmethod
    def setUpTestData(cls):
        create_test_interactive_user(username="before_staff", password=PASSWORD)
        create_test_interactive_user(
            username="before_agent", password=PASSWORD, custom_props={"is_superuser": False}
        )
        for username, is_staff in (("before_service", False), ("before_service_staff", True)):
            account = create_test_technical_user(username=username).t_user
            account.is_staff = is_staff
            account.set_password(PASSWORD)
            account.save()

    ACCOUNTS = ("before_staff", "before_agent", "before_service", "before_service_staff")

    def _query(self, query, csrf_token=None, **variables):
        headers = {"HTTP_X_CSRFTOKEN": csrf_token} if csrf_token else {}
        return self.client.post(
            f"/{settings.SITE_ROOT()}graphql",
            data=json.dumps({"query": query, "variables": variables}),
            content_type="application/json",
            **headers,
        ).json()

    def _open_session(self):
        """Gives the browser a session that holds a CSRF token."""
        request = RequestFactory().get("/")
        session = SessionStore()
        token = get_token(request)
        session.update({"csrftoken": token, "_csrftoken": request.META["CSRF_COOKIE"], "left": "before"})
        session.save()
        self.client.cookies.clear()
        self.client.cookies[settings.SESSION_COOKIE_NAME] = session.session_key
        return session.session_key, token

    def _session(self):
        cookie = self.client.cookies.get(settings.SESSION_COOKIE_NAME)
        return SessionStore(cookie.value) if cookie and cookie.value else SessionStore()

    def test_the_session_is_replaced(self):
        for username in self.ACCOUNTS:
            with self.subTest(username=username):
                former_key, _ = self._open_session()

                self.assertNotIn("errors", self._query(SIGN_IN, username=username, password=PASSWORD))

                self.assertFalse(SessionStore().exists(former_key))
                self.assertNotEqual(self._session().session_key, former_key)
                self.assertNotIn("left", self._session())

    def test_the_former_token_saves_nothing(self):
        save = 'mutation { changeUserLanguage(input: {languageId: "en"}) { internalId } }'
        for username in self.ACCOUNTS:
            with self.subTest(username=username):
                _, former = self._open_session()
                self._query(SIGN_IN, username=username, password=PASSWORD)

                refused = self._query(save, former)

                self.assertEqual("CSRF_FAILED", refused["errors"][0]["extensions"]["code"])

    def test_the_former_secret_is_not_used_again(self):
        """Asked for in the request of the sign-in itself, or in the next one"""
        signs_in_and_asks = """
        mutation ($username: String!, $password: String!) {
          tokenAuth(username: $username, password: $password) { refreshExpiresIn }
          getCsrfToken { csrfToken }
        }
        """
        for username in self.ACCOUNTS:
            with self.subTest(username=username):
                self._open_session()
                former_secret = self._session()["_csrftoken"]
                answer = self._query(signs_in_and_asks, username=username, password=PASSWORD)
                self.assertNotIn("errors", answer)
                self.assertNotEqual(self._session()["_csrftoken"], former_secret)

                self._open_session()
                former_secret = self._session()["_csrftoken"]
                self._query(SIGN_IN, username=username, password=PASSWORD)
                self._query("mutation { getCsrfToken { csrfToken } }")
                self.assertNotEqual(self._session()["_csrftoken"], former_secret)

    def test_a_refused_sign_in_leaves_the_session(self):
        former_key, _ = self._open_session()

        self.assertIn("errors", self._query(SIGN_IN, username="before_agent", password="wrong"))

        self.assertTrue(SessionStore().exists(former_key))

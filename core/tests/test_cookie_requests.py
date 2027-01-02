"""What a request that only a cookie authenticates has to show before it changes anything."""
import json

from django.conf import settings
from django.contrib.auth import SESSION_KEY
from django.contrib.sessions.backends.db import SessionStore
from django.test import Client, TestCase, override_settings
from graphql_jwt.refresh_token.shortcuts import create_refresh_token
from graphql_jwt.settings import jwt_settings
from graphql_jwt.shortcuts import get_token

from core.models import User
from core.test_helpers import create_test_interactive_user

PASSWORD = "S3cret!pass"
NEW_PASSWORD = "An0ther!pass"
OWN_ORIGIN = "https://registry.example.org"
OTHER_ORIGINS = (
    "https://other.example.org", "http://registry.example.org", "https://registry.example.org:8443", "null",
)

CHANGE_PASSWORD = """mutation { changePassword(input: {oldPassword: "%s", newPassword: "%s"}) { success error } }""" % (
    PASSWORD, NEW_PASSWORD)
REFRESH = "mutation { refreshToken { refreshExpiresIn } }"
LOGOUT = "mutation { logout { success } }"
GET_CSRF_TOKEN = "mutation { getCsrfToken { csrfToken } }"


@override_settings(
    MODE="prod", IS_TESTING=False, USER_AGENT_CSRF_BYPASS=[], ALLOWED_HOSTS=["registry.example.org"],
    CSRF_TRUSTED_ORIGINS=[OWN_ORIGIN, "http://registry.example.org"],
)
class CookieRequestTestCase(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.user = create_test_interactive_user(username="cookie_user", password=PASSWORD)

    def setUp(self):
        self.browser = self.signed_in()

    def new_client(self):
        return Client(HTTP_HOST="registry.example.org")

    def signed_in(self):
        client = self.new_client()
        client.cookies[jwt_settings.JWT_COOKIE_NAME] = get_token(User.objects.get(pk=self.user.pk))
        return client

    def post(self, query, client=None, **headers):
        response = (client or self.browser).post(
            f"/{settings.SITE_ROOT()}graphql", data=json.dumps({"query": query}),
            content_type="application/json", secure=True, **headers,
        )
        return response, response.json()

    def csrf_token(self, client=None):
        return self.post(GET_CSRF_TOKEN, client)[1]["data"]["getCsrfToken"]["csrfToken"]

    def bearer(self):
        return {"HTTP_AUTHORIZATION": f"Bearer {get_token(User.objects.get(pk=self.user.pk))}"}

    def assert_refused(self, query, client=None, **headers):
        """Refused in the shape a page recognises: nothing ran, it may ask for a token and send again."""
        response, body = self.post(query, client, **headers)
        field = query.split("{")[1].split("(")[0].strip()
        self.assertEqual(response.status_code, 200)
        self.assertEqual(body["data"], {field: None})
        self.assertEqual(body["errors"][0]["path"], [field])
        self.assertEqual(body["errors"][0]["message"], "CSRF token missing or incorrect.")
        self.assertEqual(body["errors"][0]["extensions"]["code"], "CSRF_FAILED")
        self.assertNotIn(jwt_settings.JWT_COOKIE_NAME, response.cookies)

    def assert_accepted(self, query, client=None, **headers):
        response, body = self.post(query, client, **headers)
        self.assertNotIn("errors", body)
        self.assertEqual(response.status_code, 200)
        return response, body

    def password_is(self, password):
        return User.objects.get(pk=self.user.pk).check_password(password)


class TokenOfThePageTest(CookieRequestTestCase):
    """changePassword and refreshToken, which every page sends with the CSRF token"""

    def test_the_password_is_not_changed_without_the_token(self):
        self.assert_refused(CHANGE_PASSWORD)
        self.assert_refused(CHANGE_PASSWORD, HTTP_ORIGIN=OWN_ORIGIN)
        self.csrf_token()
        self.assert_refused(CHANGE_PASSWORD, HTTP_X_CSRFTOKEN="another")

        self.assertTrue(self.password_is(PASSWORD))

    def test_the_password_is_changed_with_the_token(self):
        _, body = self.assert_accepted(CHANGE_PASSWORD, HTTP_X_CSRFTOKEN=self.csrf_token())

        self.assertTrue(body["data"]["changePassword"]["success"])
        self.assertTrue(self.password_is(NEW_PASSWORD))

    def test_a_session_without_a_token_cookie_needs_the_token_too(self):
        staff = self.new_client()
        staff.force_login(self.user, backend="django.contrib.auth.backends.ModelBackend")

        self.assert_refused(CHANGE_PASSWORD, staff)
        self.assertTrue(self.password_is(PASSWORD))

    def test_the_cookie_is_not_renewed_without_the_token(self):
        self.assert_refused(REFRESH)
        self.assert_refused(REFRESH, HTTP_ORIGIN=OWN_ORIGIN)

    def test_the_cookie_is_renewed_with_the_token(self):
        response, _ = self.assert_accepted(REFRESH, HTTP_X_CSRFTOKEN=self.csrf_token())

        self.assertTrue(response.cookies[jwt_settings.JWT_COOKIE_NAME].value)

    def test_a_page_whose_session_has_ended_asks_for_a_token_and_goes_on(self):
        former = self.csrf_token()
        del self.browser.cookies[settings.SESSION_COOKIE_NAME]

        self.assert_refused(REFRESH, HTTP_X_CSRFTOKEN=former)
        self.assert_accepted(REFRESH, HTTP_X_CSRFTOKEN=self.csrf_token())

    def test_a_token_in_the_header_needs_nothing_else(self):
        self.assert_accepted(CHANGE_PASSWORD, self.new_client(), **self.bearer())
        self.assertTrue(self.password_is(NEW_PASSWORD))
        self.assert_accepted(CHANGE_PASSWORD, **self.bearer())

    def test_a_token_given_as_an_argument_is_renewed(self):
        token = get_token(self.user)

        self.assert_accepted('mutation { refreshToken(token: "%s") { token } }' % token, self.new_client())

    def test_a_header_without_one_token_changes_nothing(self):
        for header in ("Bearer", "Bearer one two", "Basic YTpi", "JWT one"):
            with self.subTest(header=header):
                self.assert_refused(CHANGE_PASSWORD, HTTP_AUTHORIZATION=header)
                self.assert_refused(REFRESH, HTTP_AUTHORIZATION=header)


class SignOutTest(CookieRequestTestCase):
    """logout and the two operations that drop the cookies, which a page also sends without the CSRF token"""

    OPERATIONS = (
        LOGOUT, "mutation { deleteTokenCookie { deleted } }", "mutation { deleteRefreshTokenCookie { deleted } }",
    )

    def test_another_site_does_not_sign_the_user_out(self):
        self.browser.force_login(self.user, backend="django.contrib.auth.backends.ModelBackend")
        session_key = self.browser.session.session_key

        for operation in self.OPERATIONS:
            self.assert_refused(operation)
            for origin in OTHER_ORIGINS:
                with self.subTest(operation=operation, origin=origin):
                    self.assert_refused(operation, HTTP_ORIGIN=origin)

        self.assertIn(SESSION_KEY, SessionStore(session_key).load())

    def test_a_page_of_this_site_signs_out_without_the_token(self):
        for operation in self.OPERATIONS:
            with self.subTest(operation=operation):
                self.assert_accepted(operation, self.signed_in(), HTTP_ORIGIN=OWN_ORIGIN)

    def test_a_page_signs_out_with_the_token(self):
        response, _ = self.assert_accepted(LOGOUT, HTTP_X_CSRFTOKEN=self.csrf_token())

        self.assertEqual(response.cookies[jwt_settings.JWT_COOKIE_NAME].value, "")

    def test_a_refresh_token_is_revoked_by_a_page_of_this_site_only(self):
        token = create_refresh_token(self.user)
        self.browser.cookies[jwt_settings.JWT_REFRESH_TOKEN_COOKIE_NAME] = token.token
        revoke = "mutation { revokeToken { revoked } }"

        for headers in ({}, *({"HTTP_ORIGIN": origin} for origin in OTHER_ORIGINS)):
            with self.subTest(**headers):
                self.assert_refused(revoke, **headers)
                token.refresh_from_db()
                self.assertIsNone(token.revoked)

        self.assert_accepted(revoke, HTTP_ORIGIN=OWN_ORIGIN)
        token.refresh_from_db()
        self.assertIsNotNone(token.revoked)

    def test_a_page_whose_token_cookie_has_ended_signs_out(self):
        self.browser.cookies[jwt_settings.JWT_COOKIE_NAME] = "ended"

        response, _ = self.assert_accepted(LOGOUT, HTTP_ORIGIN=OWN_ORIGIN)

        self.assertEqual(response.cookies[jwt_settings.JWT_COOKIE_NAME].value, "")

    def test_without_a_cookie_or_with_a_header_nothing_is_asked(self):
        self.assert_accepted(LOGOUT, self.new_client())
        self.assert_accepted(LOGOUT, **self.bearer())


class RestSaveTest(CookieRequestTestCase):
    """A REST request with the token cookie: a file upload sends it without the CSRF token."""

    @classmethod
    def setUpTestData(cls):
        super().setUpTestData()
        cls.renamed = create_test_interactive_user(username="rest_target")

    def save(self, name, client=None, **headers):
        return (client or self.browser).patch(
            f"/{settings.SITE_ROOT()}core/users/{self.renamed.pk}/", data=json.dumps({"username": name}),
            content_type="application/json", secure=True, **headers,
        )

    def assert_saved(self, name, *args, **headers):
        self.assertEqual(self.save(name, *args, **headers).status_code, 200)
        self.assertEqual(User.objects.get(pk=self.renamed.pk).username, name)

    def test_a_save_from_elsewhere_is_refused(self):
        refused = self.save("rest_elsewhere")

        self.assertEqual(refused.status_code, 403)
        self.assertIn("CSRF Failed", str(refused.json()))
        for origin in OTHER_ORIGINS:
            with self.subTest(origin=origin):
                self.assertEqual(self.save("rest_elsewhere", HTTP_ORIGIN=origin).status_code, 403)
        self.assertEqual(User.objects.get(pk=self.renamed.pk).username, "rest_target")

    def test_a_save_of_a_page_of_this_site_is_accepted(self):
        self.assert_saved("rest_own_page", HTTP_ORIGIN=OWN_ORIGIN)

    def test_a_save_with_the_token_is_accepted(self):
        self.assert_saved("rest_token", HTTP_X_CSRFTOKEN=self.csrf_token())

    def test_a_save_with_a_token_in_the_header_is_accepted(self):
        self.assert_saved("rest_bearer", self.new_client(), **self.bearer())
        self.assert_saved("rest_bearer_and_cookie", **self.bearer())

    def test_reading_asks_for_nothing(self):
        read = self.browser.get(f"/{settings.SITE_ROOT()}core/users/current_user/", secure=True)

        self.assertEqual(read.status_code, 200)
        self.assertEqual(read.json()["username"], "cookie_user")

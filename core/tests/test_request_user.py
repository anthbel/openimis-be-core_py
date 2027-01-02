"""Which user a request runs as, for the sessions, tokens and passwords a client may hold.

Every request goes through the real endpoints: GraphQL, the REST API and the administration site.
"""
import base64
import json
from unittest.mock import patch

from django.conf import settings
from django.contrib.auth import HASH_SESSION_KEY, SESSION_KEY
from django.contrib.auth.tokens import default_token_generator
from django.test import Client, TestCase, override_settings
from graphql_jwt.settings import jwt_settings

from core.apps import CoreConfig
from core.models import MutationLog, User
from core.schema import set_user_deleted
from core.test_helpers import create_test_interactive_user, create_test_technical_user
from core.utils import clear_current_user, clear_original_user

PASSWORD = "S3cret!pass"
NEW_PASSWORD = "N3w!secret"
BACKEND = "django.contrib.auth.backends.ModelBackend"
TOKEN_COOKIE = jwt_settings.JWT_COOKIE_NAME

SIGN_IN = """
mutation ($username: String!, $password: String!) {
  tokenAuth(username: $username, password: $password) { refreshExpiresIn }
}
"""
REFRESH = "mutation { refreshToken { refreshExpiresIn } }"
CSRF_TOKEN = "mutation { getCsrfToken { csrfToken } }"
SAVE = 'mutation { changeUserLanguage(input: {languageId: "en"}) { internalId } }'
CHANGE_PASSWORD = """
mutation ($username: String, $old: String, $new: String!) {
  changePassword(input: {username: $username, oldPassword: $old, newPassword: $new}) { success error }
}
"""
UPDATE_USER = """
mutation ($input: UpdateUserMutationInput!) { updateUser(input: $input) { internalId } }
"""
SET_PASSWORD = """
mutation ($username: String!, $token: String!, $new: String!) {
  setPassword(input: {username: $username, token: $token, newPassword: $new}) { success error }
}
"""


@override_settings(
    AXES_ENABLED=False,
    # The pages of the administration site render without collected static files.
    STORAGES={
        **settings.STORAGES,
        "staticfiles": {"BACKEND": "django.contrib.staticfiles.storage.StaticFilesStorage"},
    },
)
class RequestUserTestCase(TestCase):
    """`admin_a` and `admin_b` are administrators, `agent` and `clerk` are not, `service` is a technical account.

    Wrong passwords do not lock the client out, so that each one is refused for itself.
    """

    @classmethod
    def setUpTestData(cls):
        for username in ("admin_a", "admin_b"):
            create_test_interactive_user(username=username, password=PASSWORD)
        for username in ("agent", "clerk"):
            create_test_interactive_user(
                username=username, password=PASSWORD, custom_props={"is_superuser": False}
            )
        for username, staff in (("service", False), ("service_b", False), ("service_staff", True)):
            account = create_test_technical_user(
                username=username, custom_tech_user_props={"is_staff": staff}
            ).t_user
            account.set_password(PASSWORD)
            account.save()

    def setUp(self):
        self.addCleanup(clear_current_user)
        self.addCleanup(clear_original_user)
        clear_current_user()
        clear_original_user()

    @staticmethod
    def user(username):
        return User.objects.get(username=username)

    @staticmethod
    def post(client, query, headers=None, **variables):
        return client.post(
            f"/{settings.SITE_ROOT()}graphql",
            data=json.dumps({"query": query, "variables": variables}),
            content_type="application/json",
            **(headers or {}),
        )

    def sign_in(self, client, username, password=PASSWORD, headers=None):
        return self.post(client, SIGN_IN, headers, username=username, password=password).json()

    def admin_sign_in(self, client, username, password=PASSWORD):
        return client.post(
            f"/{settings.SITE_ROOT()}admin/login/", data={"username": username, "password": password}
        )

    def token(self, username, password=PASSWORD):
        client = Client()
        self.sign_in(client, username, password)
        return client.cookies[TOKEN_COOKIE].value

    def browser(self, session=None, cookie=None):
        """A client with the session of one user and the token cookie of another."""
        client = Client()
        if session:
            client.force_login(self.user(session), backend=BACKEND)
        if cookie:
            client.cookies[TOKEN_COOKIE] = cookie
        return client

    @staticmethod
    def session_user(client):
        user_id = client.session.get(SESSION_KEY)
        return User.objects.get(pk=user_id).username if user_id else None

    def graphql_user(self, client, headers=None):
        user = (self.post(client, "{ user { username } }", headers).json().get("data") or {}).get("user")
        return user and user["username"]

    def rest_user(self, client, headers=None):
        response = client.get(f"/{settings.SITE_ROOT()}core/users/current_user/", **(headers or {}))
        if response.status_code in (401, 403):
            return None
        return response.json()["username"]

    def admin_site_user(self, client, headers=None):
        response = client.get(f"/{settings.SITE_ROOT()}admin/", **(headers or {}))
        return response.context["user"].username if response.status_code == 200 else None

    def saved_by(self, client, headers=None):
        """The user the mutation log names for a save, None when the save is refused."""
        known = set(MutationLog.objects.values_list("id", flat=True))
        self.post(client, SAVE, headers)
        log = MutationLog.objects.exclude(id__in=known).first()
        return log and log.user.username

    def assert_runs_as(self, client, api, admin_site, headers=None):
        self.assertEqual(
            {"graphql": api, "save": api, "rest": api, "admin site": admin_site},
            {
                "graphql": self.graphql_user(client, headers),
                "save": self.saved_by(client, headers),
                "rest": self.rest_user(client, headers),
                "admin site": self.admin_site_user(client, headers),
            },
        )


def bearer(token):
    return {"HTTP_AUTHORIZATION": f"Bearer {token}"}


def basic(username, password):
    credentials = base64.b64encode(f"{username}:{password}".encode()).decode()
    return {"HTTP_AUTHORIZATION": f"Basic {credentials}"}


class SessionAndTokenTest(RequestUserTestCase):
    """A token names the user of an API request, a session does without a token."""

    def test_the_user_of_a_request(self):
        agent, clerk, service = (self.token(name) for name in ("agent", "clerk", "service"))
        unusable = agent[:-4] + "AAAA"
        # session, token cookie, header: user of the API requests, user of the administration site
        situations = (
            (None, None, None, None, None),
            ("admin_a", None, None, "admin_a", "admin_a"),
            (None, agent, None, "agent", None),
            (None, None, bearer(agent), "agent", None),
            (None, None, bearer(service), "service", None),
            (None, agent, bearer(clerk), "clerk", None),
            ("admin_a", self.token("admin_a"), None, "admin_a", "admin_a"),
            ("admin_a", self.token("admin_b"), None, "admin_b", "admin_a"),
            ("admin_a", agent, None, "agent", "admin_a"),
            ("admin_a", None, bearer(agent), "agent", "admin_a"),
            ("admin_a", None, bearer(service), "service", "admin_a"),
            ("admin_a", agent, bearer(clerk), "clerk", "admin_a"),
            ("service_staff", agent, None, "agent", "service_staff"),
            (None, unusable, None, None, None),
            ("admin_a", unusable, None, None, "admin_a"),
            ("admin_a", None, bearer(unusable), None, "admin_a"),
        )
        for session, cookie, header, api, admin_site in situations:
            token_in = ", ".join(name for name, given in (("cookie", cookie), ("header", header)) if given)
            with self.subTest(session=session, token_in=token_in, api=api):
                self.assert_runs_as(self.browser(session, cookie), api, admin_site, header)

    def test_an_unusable_token_beside_a_session_is_answered_401(self):
        response = self.post(self.browser("admin_a", "not-a-token"), "{ user { username } }")

        self.assertEqual(401, response.status_code)

    def test_a_token_of_an_ended_user_does_not_fall_back_on_the_session(self):
        for username in ("agent", "service"):
            with self.subTest(username):
                browser = self.browser("admin_a", self.token(username))
                set_user_deleted(self.user(username))

                self.assert_runs_as(browser, None, "admin_a")

    def test_a_token_of_a_removed_user_does_not_fall_back_on_the_session(self):
        browser = self.browser("admin_a", self.token("service"))
        User.objects.filter(username="service").delete()

        self.assert_runs_as(browser, None, "admin_a")

    def test_a_session_of_an_ended_user_names_nobody(self):
        token = self.token("agent")
        with_token, without_token = self.browser("admin_a", token), self.browser("admin_a")
        set_user_deleted(self.user("admin_a"))

        self.assert_runs_as(with_token, "agent", None)
        self.assert_runs_as(without_token, None, None)

    def test_a_service_account_with_basic_credentials(self):
        # GraphQL reads no Basic credentials.
        right, wrong = basic("service", PASSWORD), basic("service", "wrong")

        self.assertEqual("service", self.rest_user(Client(), right))
        self.assertIsNone(self.rest_user(Client(), wrong))
        self.assertIsNone(self.graphql_user(Client(), right))
        self.assertEqual("service", self.rest_user(self.browser("admin_a"), right))
        self.assertIsNone(self.rest_user(self.browser("admin_a"), wrong))

    def test_every_field_of_a_request_runs_as_the_same_user(self):
        response = self.post(
            self.browser("admin_a", self.token("agent")), "{ first: user { username } second: user { username } }"
        )

        names = {alias: user["username"] for alias, user in response.json()["data"].items()}
        self.assertEqual({"first": "agent", "second": "agent"}, names)

    @override_settings(MODE="prod", IS_TESTING=False, USER_AGENT_CSRF_BYPASS=[])
    def test_a_save_beside_a_session_needs_the_csrf_token_of_that_session(self):
        browser = self.browser("admin_a", self.token("agent"))

        self.assertIsNone(self.saved_by(browser))
        issued = self.post(browser, CSRF_TOKEN).json()["data"]["getCsrfToken"]["csrfToken"]
        self.assertEqual("agent", self.saved_by(browser, {"HTTP_X_CSRFTOKEN": issued}))


class TokenRenewalAndSignOutTest(RequestUserTestCase):
    def test_a_token_renewed_beside_another_users_session_still_names_its_user(self):
        for username in ("agent", "admin_b", "service"):
            with self.subTest(username):
                browser = self.browser("admin_a", self.token(username))

                for _ in range(2):
                    self.assertNotIn("errors", self.post(browser, REFRESH).json())
                    self.assert_runs_as(browser, username, "admin_a")

    def test_a_sign_out_ends_the_session_and_the_token_cookie(self):
        browser = self.browser("admin_a", self.token("agent"))

        self.post(browser, "mutation { logout { success } }")

        self.assertIsNone(self.session_user(browser))
        self.assertEqual("", browser.cookies[TOKEN_COOKIE].value)


@patch.object(CoreConfig, "impersonation_enabled", True)
class ImpersonationBesideASessionTest(RequestUserTestCase):
    def impersonating(self, username):
        return {"HTTP_X_IMPERSONATE_USER": str(self.user(username).id)}

    def test_an_administrator_acts_as_the_chosen_user(self):
        header = self.impersonating("clerk")
        for browser in (
            self.browser(cookie=self.token("admin_a")),
            self.browser("admin_a", self.token("admin_a")),
            self.browser("admin_b", self.token("admin_a")),
        ):
            with self.subTest(session=self.session_user(browser)):
                self.assertEqual("clerk", self.graphql_user(browser, header))
                self.assertEqual("clerk", self.rest_user(browser, header))
                self.assertNotIn("errors", self.post(browser, REFRESH, header).json())
                self.assertEqual("admin_a", self.graphql_user(browser))

    def test_the_session_of_an_administrator_does_not_let_the_tokens_user_impersonate(self):
        browser = self.browser("admin_a", self.token("agent"))
        header = self.impersonating("clerk")

        refused = self.post(browser, "{ user { username } }", header).json()

        self.assertEqual("FORBIDDEN", refused["errors"][0]["extensions"]["code"])
        self.assertIsNone(self.rest_user(browser, header))


class SignInByPasswordTest(RequestUserTestCase):
    """The name and the password given decide a sign-in, whatever token the request carries."""

    def held_tokens(self):
        yield "no token", None
        yield "an administrator's token", self.token("admin_a")
        yield "an agent's token", self.token("agent")
        yield "an unusable token", "not-a-token"

    def test_the_administration_form_signs_in_the_user_typed(self):
        for held, token in self.held_tokens():
            for username in ("admin_b", "service_staff"):
                with self.subTest(held, username=username):
                    browser = self.browser(cookie=token)

                    response = self.admin_sign_in(browser, username)

                    self.assertEqual(302, response.status_code)
                    self.assertEqual(username, self.session_user(browser))

    def test_the_administration_form_refuses_a_wrong_password(self):
        for held, token in self.held_tokens():
            with self.subTest(held):
                browser = self.browser(cookie=token)

                response = self.admin_sign_in(browser, "admin_b", "wrong")

                self.assertEqual(200, response.status_code)
                self.assertTrue(response.context["form"].non_field_errors())
                self.assertIsNone(self.session_user(browser))

    def test_the_front_end_goes_on_after_another_user_signs_in_on_the_administration_site(self):
        browser = self.browser("admin_a", self.token("admin_a"))

        self.admin_sign_in(browser, "admin_b")

        self.assert_runs_as(browser, "admin_a", "admin_b")

    def test_the_front_end_signs_in_the_user_typed(self):
        for held, token in self.held_tokens():
            for carrier in ("cookie", "header"):
                for username in ("admin_b", "clerk", "service"):
                    with self.subTest(held, carrier=carrier, username=username):
                        browser = self.browser(cookie=token if carrier == "cookie" else None)

                        answer = self.sign_in(
                            browser, username, headers=bearer(token) if token and carrier == "header" else None
                        )

                        self.assertNotIn("errors", answer)
                        self.assert_runs_as(browser, username, username if username == "admin_b" else None)

    def test_a_refused_sign_in_opens_no_session_and_gives_no_token(self):
        for held, token in self.held_tokens():
            for username in ("admin_b", "clerk", "service", "nobody"):
                with self.subTest(held, username=username):
                    browser = Client()

                    answer = self.sign_in(browser, username, "wrong", bearer(token) if token else None)

                    self.assertIn("errors", answer)
                    self.assertIsNone(self.session_user(browser))
                    self.assertNotIn(TOKEN_COOKIE, browser.cookies)

    def test_a_refused_sign_in_leaves_the_session_and_the_token(self):
        browser = self.browser("admin_a", self.token("agent"))

        self.assertIn("errors", self.sign_in(browser, "admin_b", "wrong"))

        self.assert_runs_as(browser, "agent", "admin_a")

    def test_what_follows_a_sign_in_in_one_request_runs_as_the_user_who_signed_in(self):
        for username in ("clerk", "admin_b"):
            with self.subTest(username):
                browser = self.browser("admin_a", self.token("admin_a"))
                known = set(MutationLog.objects.values_list("id", flat=True))

                answer = self.post(
                    browser,
                    """mutation ($username: String!, $password: String!) {
                      tokenAuth(username: $username, password: $password) { refreshExpiresIn }
                      changeUserLanguage(input: {languageId: "en"}) { internalId }
                    }""",
                    username=username,
                    password=PASSWORD,
                )

                self.assertNotIn("errors", answer.json())
                self.assertEqual(username, MutationLog.objects.exclude(id__in=known).get().user.username)


class PasswordChangeTest(RequestUserTestCase):
    """A password change ends what was opened with the former password."""

    def change_password(self, browser, headers=None, **variables):
        answer = self.post(browser, CHANGE_PASSWORD, headers, new=NEW_PASSWORD, **variables).json()
        return answer["data"]["changePassword"]["success"]

    def assert_signs_in_again(self, browser, username):
        self.assertIn("errors", self.sign_in(Client(), username))
        self.assertNotIn("errors", self.sign_in(browser, username, NEW_PASSWORD))
        self.assertEqual(username, self.graphql_user(browser))
        self.assertEqual(username, self.rest_user(browser))

    def test_the_browser_that_changes_a_password_goes_on_and_the_others_end(self):
        for username, admin_site in (("admin_a", "admin_a"), ("agent", None), ("service", None)):
            with self.subTest(username):
                session = username if admin_site else None
                here = self.browser(session, self.token(username))
                elsewhere = self.browser(session, self.token(username))
                session_only = self.browser(session)

                self.assertTrue(self.change_password(here, old=PASSWORD))

                self.assert_runs_as(here, username, admin_site)
                self.assertNotIn("errors", self.post(here, REFRESH).json())
                self.assert_runs_as(here, username, admin_site)
                self.assertIn("errors", self.post(elsewhere, REFRESH).json())
                self.assert_runs_as(elsewhere, None, None)
                self.assert_runs_as(session_only, None, None)
                self.assert_signs_in_again(elsewhere, username)

    def test_a_session_without_a_token_goes_on_where_the_password_is_changed(self):
        browser = self.browser("admin_a")

        self.assertTrue(self.change_password(browser, old=PASSWORD))

        self.assertNotIn(TOKEN_COOKIE, browser.cookies)
        self.assert_runs_as(browser, "admin_a", "admin_a")

    @override_settings(MODE="prod", IS_TESTING=False, USER_AGENT_CSRF_BYPASS=[])
    def test_the_page_that_changes_a_password_keeps_its_csrf_token(self):
        browser = self.browser("admin_a", self.token("admin_a"))
        issued = self.post(browser, CSRF_TOKEN).json()["data"]["getCsrfToken"]["csrfToken"]

        self.assertTrue(self.change_password(browser, {"HTTP_X_CSRFTOKEN": issued}, old=PASSWORD))

        self.assertEqual("admin_a", self.saved_by(browser, {"HTTP_X_CSRFTOKEN": issued}))

    def test_a_client_with_a_bearer_header_signs_in_again(self):
        for username in ("agent", "service"):
            with self.subTest(username):
                client, header = Client(), bearer(self.token(username))

                self.assertTrue(self.change_password(client, header, old=PASSWORD))

                self.assertNotIn(TOKEN_COOKIE, client.cookies)
                self.assert_runs_as(client, None, None, header)

    def test_a_refused_change_ends_nothing(self):
        browser = self.browser("admin_a", self.token("admin_a"))
        cookie = browser.cookies[TOKEN_COOKIE].value

        self.assertFalse(self.change_password(browser, old="wrong"))

        self.assertEqual(cookie, browser.cookies[TOKEN_COOKIE].value)
        self.assert_runs_as(browser, "admin_a", "admin_a")

    def test_the_session_of_another_user_in_the_same_browser_goes_on(self):
        browser = self.browser("admin_a", self.token("agent"))

        self.assertTrue(self.change_password(browser, old=PASSWORD))

        self.assert_runs_as(browser, "agent", "admin_a")

    def test_an_administrator_changes_the_password_of_another_user(self):
        for username in ("admin_b", "agent", "service"):
            with self.subTest(username):
                browser = self.browser("admin_a", self.token("admin_a"))
                theirs = self.browser("admin_b" if username == "admin_b" else None, self.token(username))

                self.assertTrue(self.change_password(browser, username=username))

                self.assert_runs_as(browser, "admin_a", "admin_a")
                self.assert_runs_as(theirs, None, None)

    def update_user(self, browser, username, **fields):
        before = MutationLog.objects.count()
        self.post(browser, UPDATE_USER, input={
            "uuid": str(self.user(username).id), "username": username, "lastName": "Doe", "otherNames": "Jo",
            "email": f"{username}@example.org", "language": "en", "userTypes": ["INTERACTIVE"], "roles": [], **fields,
        })
        self.assertEqual(before + 1, MutationLog.objects.count())
        log = MutationLog.objects.order_by("-request_date_time").first()
        self.assertEqual(MutationLog.SUCCESS, log.status, log.error)

    def test_an_administrator_sets_a_password_in_the_user_form(self):
        for username in ("admin_b", "agent", "admin_a"):
            with self.subTest(username):
                here = self.browser("admin_a", self.token("admin_a"))
                session = None if username == "agent" else username
                theirs = self.browser(session, self.token(username))

                self.update_user(here, username, password=NEW_PASSWORD)

                self.assert_runs_as(here, "admin_a", "admin_a")
                self.assert_runs_as(theirs, None, None)

    def test_an_administrator_who_saves_their_account_without_a_password_keeps_the_token(self):
        browser = self.browser("admin_a", self.token("admin_a"))
        cookie = browser.cookies[TOKEN_COOKIE].value

        self.update_user(browser, "admin_a")

        self.assertEqual(cookie, browser.cookies[TOKEN_COOKIE].value)
        self.assert_runs_as(browser, "admin_a", "admin_a")

    @patch.object(CoreConfig, "impersonation_enabled", True)
    def test_an_administrator_who_acts_as_the_user_stays_signed_in(self):
        browser = self.browser("admin_a", self.token("admin_a"))
        theirs = self.browser(cookie=self.token("agent"))
        header = {"HTTP_X_IMPERSONATE_USER": str(self.user("agent").id)}

        self.assertTrue(self.change_password(browser, header, old=PASSWORD))

        self.assert_runs_as(browser, "admin_a", "admin_a")
        self.assertIsNone(self.graphql_user(theirs))

    def test_a_password_set_from_the_reset_link(self):
        for username in ("admin_a", "agent", "service"):
            with self.subTest(username):
                theirs = self.browser("admin_a" if username == "admin_a" else None, self.token(username))
                link_token = default_token_generator.make_token(self.user(username))

                answer = self.post(Client(), SET_PASSWORD, username=username, token=link_token, new=NEW_PASSWORD)

                self.assertTrue(answer.json()["data"]["setPassword"]["success"])
                self.assert_runs_as(theirs, None, None)
                self.assert_signs_in_again(theirs, username)

    def test_a_password_changed_on_the_administration_site(self):
        for username in ("admin_a", "service_staff"):
            with self.subTest(username):
                here, elsewhere = Client(), Client()
                self.admin_sign_in(here, username)
                self.admin_sign_in(elsewhere, username)
                token = self.token(username)

                response = here.post(
                    f"/{settings.SITE_ROOT()}admin/password_change/",
                    data={"old_password": PASSWORD, "new_password1": NEW_PASSWORD, "new_password2": NEW_PASSWORD},
                )

                self.assertEqual(302, response.status_code)
                self.assertEqual(username, self.graphql_user(here))
                self.assertIsNone(self.graphql_user(elsewhere))
                self.assertIsNone(self.graphql_user(Client(), bearer(token)))

    def test_the_tokens_of_other_accounts_keep_working(self):
        others = {name: bearer(self.token(name)) for name in ("service_b", "agent", "admin_a")}
        former = bearer(self.token("service"))
        account = self.user("service").t_user
        account.set_password(NEW_PASSWORD)
        account.save()

        self.assertIsNone(self.graphql_user(Client(), former))
        self.assertEqual("service", self.graphql_user(Client(), bearer(self.token("service", NEW_PASSWORD))))
        for name, header in others.items():
            with self.subTest(name):
                self.assert_runs_as(Client(), name, None, header)

    def test_a_technical_account_saved_without_a_new_password_keeps_its_tokens(self):
        header = bearer(self.token("service"))
        account = self.user("service").t_user
        account.email = "service@example.org"
        account.save()

        self.assert_runs_as(Client(), "service", None, header)


class SessionOpenedWithAnotherHashTest(RequestUserTestCase):
    def test_a_session_whose_hash_is_not_the_users_ends(self):
        for username in ("admin_a", "service_staff"):
            with self.subTest(username):
                browser = self.browser(username)
                session = browser.session
                session[HASH_SESSION_KEY] = "0" * 40
                session.save()

                self.assert_runs_as(browser, None, None)

    def test_a_session_signed_with_a_former_secret_key_goes_on(self):
        for username in ("admin_a", "service_staff"):
            with self.subTest(username), override_settings(SECRET_KEY="former", SECRET_KEY_FALLBACKS=[]):
                browser = self.browser(username)
            with self.subTest(username), override_settings(SECRET_KEY="present", SECRET_KEY_FALLBACKS=["former"]):
                self.assertEqual(username, self.graphql_user(browser))

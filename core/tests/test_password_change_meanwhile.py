"""The password of a user changes while a request that started before is under way."""
import uuid
from types import SimpleNamespace
from unittest.mock import patch

from django.conf import settings
from django.contrib.auth import hashers
from django.contrib.auth.forms import SetPasswordForm
from django.contrib.auth.tokens import default_token_generator
from django.core.cache import cache
from django.core.exceptions import PermissionDenied
from django.test import Client
from django.utils import timezone

from core import jwt as core_jwt
from core.apps import CoreConfig
from core.forms import TechnicalUserAdmin
from core.models import InteractiveUser, TechnicalUser, User
from core.schema import UpdateUserMutation
from core.services import userServices
from core.tests.test_request_user import (
    CHANGE_PASSWORD, NEW_PASSWORD, PASSWORD, REFRESH, RequestUserTestCase, SET_PASSWORD, UPDATE_USER,
    basic, bearer,
)
from core.utils import get_cache_key

OTHER_PASSWORD = "An0ther!pass"


class PasswordChangeMeanwhileTestCase(RequestUserTestCase):
    def setUp(self):
        super().setUp()
        # The token module reads the time and its identifiers through these, and nothing else does.
        self.identifiers = SimpleNamespace(uuid4=uuid.uuid4)
        self.clock = SimpleNamespace(now=timezone.now)
        for name, stub in (("uuid", self.identifiers), ("timezone", self.clock)):
            patcher = patch.object(core_jwt, name, stub)
            patcher.start()
            self.addCleanup(patcher.stop)

    def set_password(self, username, password):
        account = self.user(username)._u
        account.set_password(password)
        account.save()

    def owner_changes_password(self, username):
        self.set_password(username, NEW_PASSWORD)

    def restore_password(self, username):
        self.set_password(username, PASSWORD)

    def meanwhile(self, owner, target, name, after=False):
        """The password of `owner` changes at the first call of `target.name`, before or after it runs."""
        real = getattr(target, name)
        calls = []

        def call(*args, **kwargs):
            first = not calls
            calls.append(name)
            if first and not after:
                self.owner_changes_password(owner)
            result = real(*args, **kwargs)
            if first and after:
                self.owner_changes_password(owner)
            return result

        self.addCleanup(lambda: self.assertTrue(calls, f"{name} was not called"))
        return patch.object(target, name, call)

    def assert_password_is_the_owners(self, username):
        user = self.user(username)
        self.assertTrue(user.check_password(NEW_PASSWORD))
        self.assertFalse(user.check_password(PASSWORD))
        self.assertFalse(user.check_password(OTHER_PASSWORD))

    def assert_ended(self, browser, headers=None):
        self.assert_runs_as(browser, None, None, headers)
        self.assertIn("errors", self.post(browser, REFRESH, headers).json())

    def user_input(self, name, **fields):
        return {
            "uuid": str(self.user(name).id), "username": name, "lastName": "Doe", "otherNames": "Jo",
            "email": f"{name}@example.org", "language": "en", "userTypes": ["INTERACTIVE"], "roles": [], **fields,
        }

    def holders(self, username):
        """What a user's sign-in leaves in a browser: a token cookie, a session, both."""
        yield "token", self.browser(cookie=self.token(username))
        for held, with_token in (("session", False), ("session and token", True)):
            self.restore_password(username)
            yield held, self.browser(username, self.token(username) if with_token else None)


class UserFormTest(PasswordChangeMeanwhileTestCase):
    """updateUser"""

    def test_an_update_of_another_user_renews_nothing(self):
        for held, browser in self.holders("admin_a"):
            with self.subTest(held):
                with self.meanwhile("admin_a", UpdateUserMutation, "async_mutate", after=True):
                    self.post(browser, UPDATE_USER, input=self.user_input("agent"))

                self.assert_ended(browser)
                self.assert_password_is_the_owners("admin_a")

    def test_a_refused_update_renews_nothing(self):
        for username in ("agent", "service"):
            with self.subTest(username):
                browser = self.browser(cookie=self.token(username))

                with self.meanwhile(username, UpdateUserMutation, "async_mutate"):
                    self.post(browser, UPDATE_USER, input=self.user_input(username, password="short"))

                self.assert_ended(browser)

    def test_an_update_of_ones_own_name_renews_nothing(self):
        for held, browser in self.holders("admin_a"):
            with self.subTest(held):
                with self.meanwhile("admin_a", UpdateUserMutation, "async_mutate", after=True):
                    self.post(browser, UPDATE_USER, input=self.user_input("admin_a", lastName="New"))

                self.assert_ended(browser)

    def test_a_new_user_name_keeps_the_browser_signed_in(self):
        with patch.object(CoreConfig, "username_changeable", True):
            for meanwhile in (False, True):
                with self.subTest(password_changes_meanwhile=meanwhile):
                    browser = self.browser("admin_a", self.token("admin_a"))
                    update = {"input": self.user_input("admin_a", username="admin_z")}

                    if meanwhile:
                        with self.meanwhile("admin_a", UpdateUserMutation, "async_mutate"):
                            self.post(browser, UPDATE_USER, **update)
                        self.assert_ended(browser)
                    else:
                        self.post(browser, UPDATE_USER, **update)
                        self.assert_runs_as(browser, "admin_z", "admin_z")
                        self.post(browser, UPDATE_USER, input=self.user_input("admin_z", username="admin_a"))
                        self.assert_runs_as(browser, "admin_a", "admin_a")

    def test_ones_own_password_is_not_set_over_a_newer_one(self):
        for held, browser in self.holders("admin_a"):
            with self.subTest(held):
                with self.meanwhile("admin_a", UpdateUserMutation, "async_mutate"):
                    self.post(browser, UPDATE_USER, input=self.user_input("admin_a", password=OTHER_PASSWORD))

                self.assert_password_is_the_owners("admin_a")
                self.assert_ended(browser)

    @patch.object(CoreConfig, "impersonation_enabled", True)
    def test_ones_own_password_is_not_set_over_a_newer_one_while_acting_as_another_user(self):
        browser = self.browser(cookie=self.token("admin_a"))
        header = {"HTTP_X_IMPERSONATE_USER": str(self.user("admin_b").id)}

        with self.meanwhile("admin_a", UpdateUserMutation, "async_mutate"):
            self.post(browser, UPDATE_USER, header, input=self.user_input("admin_a", password=OTHER_PASSWORD))

        self.assert_password_is_the_owners("admin_a")
        self.assert_ended(browser)

    def test_a_newer_password_set_after_the_update_is_not_used_for_a_renewal(self):
        browser = self.browser("admin_a", self.token("admin_a"))

        with self.meanwhile("admin_a", UpdateUserMutation, "async_mutate", after=True):
            self.post(browser, UPDATE_USER, input=self.user_input("admin_a", password=OTHER_PASSWORD))

        self.assert_password_is_the_owners("admin_a")
        self.assert_ended(browser)


class TokenRenewalTest(PasswordChangeMeanwhileTestCase):
    """refreshToken, and the reading of the token that comes with a request"""

    def test_a_token_renewed_meanwhile_is_not_valid(self):
        for username in ("agent", "admin_a", "service"):
            for carrier in ("cookie", "argument"):
                with self.subTest(username, carrier=carrier):
                    self.restore_password(username)
                    token = self.token(username)
                    browser = self.browser(cookie=token if carrier == "cookie" else None)
                    query = REFRESH if carrier == "cookie" else (
                        'mutation { refreshToken(token: "%s") { refreshExpiresIn } }' % token
                    )

                    with self.meanwhile(username, self.identifiers, "uuid4"):
                        self.post(browser, query)

                    self.assert_ended(browser)

    def test_a_token_renewed_beside_the_users_session_is_not_valid(self):
        for username in ("admin_a", "service_staff"):
            with self.subTest(username):
                browser = self.browser(username, self.token(username))

                with self.meanwhile(username, self.identifiers, "uuid4"):
                    self.post(browser, REFRESH)

                self.assert_ended(browser)

    def test_a_request_does_not_go_on_with_a_user_read_after_the_change(self):
        from graphql_jwt import shortcuts

        for username in ("admin_a", "service"):
            with self.subTest(username):
                browser = self.browser(cookie=self.token(username))

                with self.meanwhile(username, shortcuts, "get_user_by_payload"):
                    answer = self.post(
                        browser, UPDATE_USER, input=self.user_input(username, password=OTHER_PASSWORD)
                    )

                self.assertEqual(401, answer.status_code)
                self.assert_password_is_the_owners(username)
                self.assert_ended(browser)


class ChangePasswordTest(PasswordChangeMeanwhileTestCase):
    """changePassword, setPassword and the administration pages"""

    def test_the_former_password_does_not_replace_a_newer_one(self):
        for username in ("agent", "admin_a", "service"):
            with self.subTest(username):
                browser = self.browser(None if username == "agent" else username, self.token(username))

                with self.meanwhile(username, userServices.User, "check_password", after=True):
                    answer = self.post(browser, CHANGE_PASSWORD, old=PASSWORD, new=OTHER_PASSWORD).json()

                self.assertFalse(answer["data"]["changePassword"]["success"])
                self.assert_password_is_the_owners(username)
                self.assert_ended(browser)

    def test_the_former_password_is_refused_when_the_change_came_first(self):
        import core.schema

        for username in ("agent", "service"):
            with self.subTest(username):
                browser = self.browser(cookie=self.token(username))

                with self.meanwhile(username, core.schema, "change_user_password"):
                    answer = self.post(browser, CHANGE_PASSWORD, old=PASSWORD, new=OTHER_PASSWORD).json()

                self.assertFalse(answer["data"]["changePassword"]["success"])
                self.assert_password_is_the_owners(username)
                self.assert_ended(browser)

    def test_a_second_change_in_the_same_request_is_refused_too(self):
        browser = self.browser(cookie=self.token("agent"))
        query = """mutation { a: changePassword(input: {oldPassword: "%s", newPassword: "%s"}) { success }
          b: changePassword(input: {oldPassword: "%s", newPassword: "%s"}) { success } }"""

        with self.meanwhile("agent", userServices.User, "check_password", after=True):
            answer = self.post(browser, query % (PASSWORD, OTHER_PASSWORD, OTHER_PASSWORD, PASSWORD)).json()

        self.assertEqual([False, False], [change["success"] for change in answer["data"].values()])
        self.assert_password_is_the_owners("agent")
        self.assert_ended(browser)

    def test_a_reset_link_does_not_replace_a_newer_password(self):
        for username in ("agent", "service"):
            with self.subTest(username):
                link_token = default_token_generator.make_token(self.user(username))

                with self.meanwhile(username, default_token_generator, "check_token", after=True):
                    answer = self.post(
                        Client(), SET_PASSWORD, username=username, token=link_token, new=OTHER_PASSWORD
                    ).json()

                self.assertFalse(answer["data"]["setPassword"]["success"])
                self.assert_password_is_the_owners(username)

    def test_the_administration_password_page_does_not_replace_a_newer_password(self):
        for username in ("admin_a", "service_staff"):
            with self.subTest(username):
                browser = self.browser(username)

                with self.meanwhile(username, SetPasswordForm, "save"):
                    response = browser.post(f"/{settings.SITE_ROOT()}admin/password_change/", data={
                        "old_password": PASSWORD, "new_password1": OTHER_PASSWORD, "new_password2": OTHER_PASSWORD,
                    })

                self.assertEqual(403, response.status_code)
                self.assert_password_is_the_owners(username)
                self.assert_ended(browser)

    def test_ones_own_technical_user_page_does_not_replace_a_newer_password(self):
        username = "service_staff"
        account = self.user(username).t_user
        TechnicalUser.objects.filter(pk=account.pk).update(is_superuser=True)
        User.objects.filter(username=username).update(is_superuser=True)

        for moment in ("changeform_view", "save_model"):
            with self.subTest(moment):
                self.restore_password(username)
                browser = self.browser(username)

                with self.meanwhile(username, TechnicalUserAdmin, moment):
                    response = browser.post(f"/{settings.SITE_ROOT()}admin/core/technicaluser/{account.pk}/change/", {
                        "username": username, "password": OTHER_PASSWORD, "is_superuser": "on",
                    })

                self.assertEqual(403, response.status_code)
                self.assertFalse(self.user(username).check_password(OTHER_PASSWORD))
                if moment == "changeform_view":
                    # The page saves in a transaction, which takes back a change made inside it by this test.
                    self.assert_password_is_the_owners(username)
                    self.assert_ended(browser)


class SignInTest(PasswordChangeMeanwhileTestCase):
    def assert_former_password_is_gone(self, username, browser):
        self.assert_password_is_the_owners(username)
        self.assert_ended(browser)
        self.assertIn("errors", self.sign_in(Client(), username))
        self.assertNotIn("errors", self.sign_in(Client(), username, NEW_PASSWORD))

    def test_a_sign_in_under_way_does_not_bring_the_former_password_back(self):
        signed, recorded = (self.identifiers, "uuid4"), (self.clock, "now")
        for username, moment, (target, name) in (
            ("agent", "before the token is signed", signed),
            ("agent", "before the sign-in is recorded", recorded),
            ("admin_a", "before the token is signed", signed),
            ("admin_a", "before the sign-in is recorded", recorded),
            ("service", "before the token is signed", signed),
        ):
            with self.subTest(username, moment=moment):
                self.restore_password(username)
                browser = Client()

                with self.meanwhile(username, target, name):
                    self.sign_in(browser, username)

                self.assert_former_password_is_gone(username, browser)

    def test_a_sign_in_writes_its_date_only(self):
        browser = Client()
        InteractiveUser.objects.filter(login_name="agent").update(email="former@example.org")

        def other_change():
            InteractiveUser.objects.filter(login_name="agent").update(email="new@example.org")
            return timezone.now()

        with patch.object(self.clock, "now", side_effect=other_change):
            self.sign_in(browser, "agent")

        i_user = self.user("agent").i_user
        self.assertEqual("new@example.org", i_user.email)
        self.assertIsNotNone(i_user.last_login)
        self.assertEqual(i_user.last_login, i_user.history.latest().last_login)

    def store_an_older_hash(self, username):
        older = hashers.PBKDF2PasswordHasher().encode(PASSWORD, "salt", iterations=1000)
        TechnicalUser.objects.filter(username=username).update(password=older)
        return older

    def test_the_renewal_of_an_older_hash_does_not_bring_the_former_password_back(self):
        self.store_an_older_hash("service")
        set_password = TechnicalUser.set_password
        calls = []

        def renew(account, password):
            if not calls:
                calls.append(password)
                self.owner_changes_password("service")
            return set_password(account, password)

        with patch.object(TechnicalUser, "set_password", renew):
            self.assertIsNone(self.rest_user(Client(), basic("service", PASSWORD)))

        self.assertEqual([PASSWORD], calls)
        self.assert_password_is_the_owners("service")

    def test_two_requests_renew_an_older_hash_at_once(self):
        older = self.store_an_older_hash("service")
        first, second = self.user("service"), self.user("service")
        self.assertEqual(older, first.t_user.password)
        self.assertEqual(older, second.t_user.password)

        self.assertTrue(first.check_password(PASSWORD))
        self.assertTrue(second.check_password(PASSWORD))

        self.assertNotEqual(older, self.user("service").t_user.password)
        self.assertEqual(first.t_user.password, second.t_user.password)


class SavedUserTest(PasswordChangeMeanwhileTestCase):
    """A user object read before the password change is saved after it."""

    def test_a_save_without_a_new_password_leaves_the_stored_one(self):
        for username in ("agent", "service"):
            with self.subTest(username):
                user = self.user(username)
                user._u.email = "new@example.org"
                self.owner_changes_password(username)

                user.save()

                self.assert_password_is_the_owners(username)
                self.assertEqual("new@example.org", self.user(username)._u.email)

    def test_a_new_password_is_not_saved_over_a_newer_one(self):
        for username in ("agent", "service"):
            with self.subTest(username):
                user = self.user(username)
                user.set_password(OTHER_PASSWORD)
                self.owner_changes_password(username)

                with self.assertRaises(PermissionDenied):
                    user.save()

                self.assert_password_is_the_owners(username)

    def test_a_new_password_is_saved_twice_from_one_object(self):
        for username in ("agent", "service"):
            with self.subTest(username):
                user = self.user(username)
                for password in (OTHER_PASSWORD, NEW_PASSWORD):
                    user.set_password(password)
                    user.save()

                self.assert_password_is_the_owners(username)

    def test_ones_own_settings_leave_the_stored_password(self):
        mutations = {
            "changeUserLanguage": 'changeUserLanguage(input: {languageId: "fr"}) { internalId }',
            "changeUserDefaultRowsPerPage":
                "changeUserDefaultRowsPerPage(input: {defaultRowsPerPage: 20}) { internalId }",
        }
        for name, field in mutations.items():
            with self.subTest(name):
                self.restore_password("agent")
                browser = self.browser(cookie=self.token("agent"))
                save = InteractiveUser.save
                calls = []

                def save_after_the_change(i_user, *args, **kwargs):
                    if not calls:
                        calls.append(name)
                        self.owner_changes_password("agent")
                    return save(i_user, *args, **kwargs)

                with patch.object(InteractiveUser, "save", save_after_the_change):
                    self.post(browser, "mutation { %s }" % field)

                self.assertEqual([name], calls)
                self.assert_password_is_the_owners("agent")
                self.assert_ended(browser)

    def use_the_cache(self):
        for model in (User, InteractiveUser):
            patcher = patch.object(model, "USE_CACHE", True)
            patcher.start()
            self.addCleanup(patcher.stop)
        cache.clear()
        self.addCleanup(cache.clear)

    def test_a_user_read_before_the_change_does_not_enter_the_cache_after_it(self):
        self.use_the_cache()
        for read in (
            lambda: InteractiveUser.objects.get(login_name="agent"),
            lambda: User.objects.get(username="agent").i_user,
        ):
            self.restore_password("agent")
            header = bearer(self.token("agent"))
            cache.clear()
            User.objects.get(username="agent")
            update_cache = InteractiveUser.update_cache
            calls = []

            def update_after_the_change(i_user, *args, **kwargs):
                if not calls:
                    calls.append(i_user.pk)
                    self.owner_changes_password("agent")
                return update_cache(i_user, *args, **kwargs)

            with patch.object(InteractiveUser, "update_cache", update_after_the_change):
                read()

            self.assertEqual(1, len(calls))
            self.assert_password_is_the_owners("agent")
            self.assert_runs_as(Client(), None, None, header)

    def test_the_cache_does_not_keep_the_former_password(self):
        self.use_the_cache()
        header = bearer(self.token("agent"))
        i_user = InteractiveUser.objects.get(login_name="agent")
        self.owner_changes_password("agent")

        i_user.email = "new@example.org"
        i_user.save()

        self.assertNotIn(i_user.password, str(cache.get(get_cache_key(InteractiveUser, i_user.pk))))
        self.assert_password_is_the_owners("agent")
        self.assert_runs_as(Client(), None, None, header)
        self.assertEqual("new@example.org", self.user("agent").i_user.email)

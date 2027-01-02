"""An account changes or ends while a request that started before is under way."""
import threading
import uuid
from datetime import timedelta
from types import SimpleNamespace
from unittest.mock import patch

from django.conf import settings
from django.contrib.auth import hashers
from django.contrib.auth.forms import SetPasswordForm
from django.contrib.auth.tokens import default_token_generator
from django.core import serializers
from django.core.cache import cache
from django.core.exceptions import PermissionDenied
from django.db import connection, transaction
from django.test import Client, TransactionTestCase
from django.utils import timezone
from django.utils.translation import gettext

import core
from core import jwt as core_jwt, schema
from core.apps import CoreConfig
from core.forms import TechnicalUserAdmin
from core.models import InteractiveUser, Language, MutationLog, TechnicalUser, User
from core.schema import UpdateUserMutation, set_user_deleted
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

    def meanwhile(self, owner, target, name, after=False, change=None):
        """`change`, by default a new password of `owner`, is made at the first call of `target.name`."""
        change = change or self.owner_changes_password
        real = getattr(target, name)
        calls = []

        def call(*args, **kwargs):
            first = not calls
            calls.append(name)
            if first and not after:
                change(owner)
            result = real(*args, **kwargs)
            if first and after:
                change(owner)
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
        for username in ("agent", "service"):
            with self.subTest(username):
                browser = self.browser(cookie=self.token(username))

                with self.meanwhile(username, schema, "change_user_password"):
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
                    with self.captureOnCommitCallbacks(execute=True):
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


class AccountEndedMeanwhileTest(PasswordChangeMeanwhileTestCase):
    """An account is deleted while one of its own requests is under way: it stays deleted."""

    def end(self, username):
        self.assertEqual([], set_user_deleted(self.user(username)))

    def assert_account_ended(self, username, browser):
        account = self.user(username)._u
        self.assertIsNotNone(account.validity_to)
        self.assertFalse(getattr(account, "active", False))
        self.assertTrue(account.check_password(PASSWORD))
        self.assert_ended(browser)
        for password in (PASSWORD, OTHER_PASSWORD):
            self.assertIn("errors", self.sign_in(Client(), username, password))

    def test_change_password(self):
        for username in ("agent", "service"):
            with self.subTest(username):
                browser = self.browser(cookie=self.token(username))

                with self.meanwhile(username, userServices.User, "check_password", after=True, change=self.end):
                    answer = self.post(browser, CHANGE_PASSWORD, old=PASSWORD, new=OTHER_PASSWORD).json()

                self.assertFalse(answer["data"]["changePassword"]["success"])
                self.assert_account_ended(username, browser)

    def test_ones_own_settings(self):
        for username, field in (
            ("agent", 'changeUserLanguage(input: {languageId: "fr"}) { internalId }'),
            ("clerk", "changeUserDefaultRowsPerPage(input: {defaultRowsPerPage: 20}) { internalId }"),
        ):
            with self.subTest(field):
                browser = self.browser(cookie=self.token(username))

                with self.meanwhile(username, InteractiveUser, "save", change=self.end):
                    self.post(browser, "mutation { %s }" % field)

                self.assert_account_ended(username, browser)

    def test_a_reset_link(self):
        for username in ("agent", "service"):
            with self.subTest(username):
                browser = self.browser(cookie=self.token(username))
                link_token = default_token_generator.make_token(self.user(username))

                with self.meanwhile(username, default_token_generator, "check_token", after=True, change=self.end):
                    answer = self.post(
                        Client(), SET_PASSWORD, username=username, token=link_token, new=OTHER_PASSWORD
                    ).json()

                self.assertFalse(answer["data"]["setPassword"]["success"])
                self.assert_account_ended(username, browser)

    def test_a_sign_in(self):
        for username, target, name in (
            ("agent", self.identifiers, "uuid4"),
            ("admin_a", self.clock, "now"),
            ("service", self.identifiers, "uuid4"),
        ):
            with self.subTest(username):
                browser = Client()

                with self.meanwhile(username, target, name, change=self.end):
                    self.sign_in(browser, username)

                self.assert_account_ended(username, browser)

    def test_the_renewal_of_an_older_hash(self):
        older = hashers.PBKDF2PasswordHasher().encode(PASSWORD, "salt", iterations=1000)
        TechnicalUser.objects.filter(username="service").update(password=older)

        with self.meanwhile("service", TechnicalUser, "set_password", change=self.end):
            self.assertIsNone(self.rest_user(Client(), basic("service", PASSWORD)))

        self.assertIsNotNone(self.user("service").t_user.validity_to)

    def test_an_update_by_an_administrator_names_the_reason(self):
        browser = self.browser(cookie=self.token("admin_b"))

        with self.meanwhile("admin_a", InteractiveUser, "set_password", change=self.end):
            self.post(browser, UPDATE_USER, input=self.user_input("admin_a", password=OTHER_PASSWORD))

        log = MutationLog.objects.filter(user__username="admin_b").latest("request_date_time")
        self.assertEqual(MutationLog.ERROR, log.status)
        self.assertIn(gettext("core.user.account_changed_meanwhile"), log.error)

    def test_the_administrator_rights_of_a_technical_account_taken_meanwhile_stay_taken(self):
        TechnicalUser.objects.filter(username="service_staff").update(is_superuser=True)
        browser = self.browser(cookie=self.token("service_staff"))

        def take_rights(username):
            account = self.user(username).t_user
            account.is_staff = account.is_superuser = False
            account.save()

        with self.meanwhile("service_staff", userServices.User, "check_password", after=True, change=take_rights):
            answer = self.post(browser, CHANGE_PASSWORD, old=PASSWORD, new=OTHER_PASSWORD).json()

        account = self.user("service_staff").t_user
        self.assertTrue(answer["data"]["changePassword"]["success"])
        self.assertTrue(account.check_password(OTHER_PASSWORD))
        self.assertFalse(account.is_staff or account.is_superuser)


class SavedAccountTest(PasswordChangeMeanwhileTestCase):
    """What a save changes about an account is stored, and an older copy of the account does not undo it."""

    LATER = timezone.now() + timedelta(days=30)
    CHANGES = (
        ("agent", {"active": False}), ("agent", {"active": True}),
        ("agent", {"validity_to": LATER}), ("agent", {"active": False, "validity_to": LATER}),
        ("agent", {"active": True, "validity_to": None}),
        ("service", {"is_staff": True}), ("service", {"is_staff": False}),
        ("service", {"is_superuser": True, "is_staff": True}), ("service", {"is_superuser": False, "is_staff": False}),
        ("service", {"validity_from": LATER}), ("service", {"validity_from": None}),
        ("service", {"validity_to": LATER}), ("service", {"validity_to": None}),
    )

    def accounts(self, username):
        model = TechnicalUser if username == "service" else InteractiveUser
        return model._base_manager.filter(user__username=username)

    def account(self, username):
        return self.accounts(username).get()

    @staticmethod
    def give(account, values):
        for name, value in values.items():
            setattr(account, name, value)

    def assert_stored(self, username, values):
        account = self.account(username)
        self.assertEqual(values, {name: getattr(account, name) for name in values})
        if isinstance(account, InteractiveUser):
            latest = account.history.latest()
            self.assertEqual(values, {name: getattr(latest, name) for name in values})

    def test_each_change_is_stored(self):
        saves = {
            "whole": lambda account, names: account.save(),
            "named fields": lambda account, names: account.save(update_fields=names),
            "named by a generator": lambda account, names: account.save(update_fields=(name for name in names)),
        }
        for how, save in saves.items():
            for username, values in self.CHANGES:
                with self.subTest(how, username=username, values=values):
                    account = self.account(username)
                    self.give(account, values)
                    save(account, list(values))

                    self.assert_stored(username, values)

    def test_each_change_is_stored_by_one_object_saved_again_and_again(self):
        accounts = {username: self.account(username) for username in ("agent", "service")}
        version = accounts["agent"].version
        for username, values in self.CHANGES:
            with self.subTest(username, values=values):
                self.give(accounts[username], values)
                accounts[username].save()

                self.assert_stored(username, values)
        self.assertEqual(version + 5, self.account("agent").version)
        self.assertEqual(version + 5, self.account("agent").history.latest().version)

    def test_an_older_copy_undoes_no_change(self):
        for username, values in self.CHANGES:
            with self.subTest(username, values=values):
                older, account = self.account(username), self.account(username)
                self.give(account, values)
                account.save()

                older.email = f"{uuid.uuid4()}@example.org"
                older.save()

                stored = self.account(username)
                self.assertEqual(values, {name: getattr(stored, name) for name in values})
                self.assertEqual(older.email, stored.email)

    def test_a_field_set_without_being_read_is_stored(self):
        for username, values in self.CHANGES:
            with self.subTest(username, values=values):
                account = self.accounts(username).defer(*values).get()
                self.give(account, {**values, "email": f"{uuid.uuid4()}@example.org"})
                account.save()

                self.assert_stored(username, values)

    def test_a_password_set_without_being_read_is_stored(self):
        for username, fields in (("agent", ("password", "private_key")), ("service", ("password",))):
            with self.subTest(username):
                account = self.accounts(username).defer(*fields).get()
                account.email = "new@example.org"
                account.set_password(NEW_PASSWORD)
                account.save()

                self.assert_password_is_the_owners(username)

    def test_an_object_read_by_its_key_only_has_nothing_to_store(self):
        with patch.object(TechnicalUser, "_bind_User"):
            self.accounts("service").only("pk").get().save()

        self.assertTrue(self.user("service").check_password(PASSWORD))

    def test_an_account_ends_and_comes_back(self):
        for username in ("agent", "service"):
            with self.subTest(username):
                self.assertEqual([], set_user_deleted(self.user(username)))
                account = self.account(username)
                self.assertIsNotNone(account.validity_to)
                self.assertFalse(getattr(account, "active", False))
                self.assertIn("errors", self.sign_in(Client(), username))

                if username == "agent":
                    self.assert_stored(username, {"active": False, "validity_to": account.validity_to})
                    account.active = True
                account.validity_to = None
                account.set_password(NEW_PASSWORD)
                account.save()

                self.assertNotIn("errors", self.sign_in(Client(), username, NEW_PASSWORD))

    def test_a_fixture_writes_the_whole_account(self):
        for username in ("agent", "service"):
            with self.subTest(username):
                account = self.account(username)
                fixture = serializers.serialize("json", [account])
                account.set_password(NEW_PASSWORD)
                account.validity_to = self.LATER
                account.save()

                for loaded in serializers.deserialize("json", fixture):
                    loaded.save()

                self.assertIsNone(self.account(username).validity_to)
                self.assertTrue(self.account(username).check_password(PASSWORD))

    def test_the_technical_user_page(self):
        browser = self.browser("admin_b")
        page = f"/{settings.SITE_ROOT()}admin/core/technicaluser/{self.account('service').pk}/change/"
        ended = "2020-01-01"

        for validity_to, superuser in ((ended, True), ("", True), ("", False), (ended, False), ("", False)):
            with self.subTest(validity_to, superuser=superuser):
                fields = {
                    "username": "service", "password": NEW_PASSWORD, "validity_from_0": "2019-01-01",
                    "validity_from_1": "00:00:00", "validity_to_0": validity_to,
                    "validity_to_1": "00:00:00" if validity_to else "",
                }
                if superuser:
                    fields["is_superuser"] = "on"
                self.assertEqual(302, browser.post(page, fields).status_code)

                account = self.account("service")
                self.assertEqual(bool(validity_to), account.validity_to is not None)
                self.assertEqual(2019, account.validity_from.year)
                self.assertEqual((superuser, superuser), (account.is_superuser, account.is_staff))
                self.assertEqual(bool(validity_to), "errors" in self.sign_in(Client(), "service", NEW_PASSWORD))


class CacheAtTheCommitTest(TransactionTestCase):
    """What the object cache holds of an account once a transaction that saved it has ended."""

    def _fixture_teardown(self):
        """Keeps the reference data of the database: each test removes the account it has made."""

    def setUp(self):
        for target, name, value in (
            (User, "USE_CACHE", True), (InteractiveUser, "USE_CACHE", True), (core, "async_mutations", False),
        ):
            patcher = patch.object(target, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        cache.clear()
        self.addCleanup(cache.clear)
        account = InteractiveUser(
            login_name="busy", last_name="Doe", other_names="Jo", language=Language.objects.first(),
        )
        account.set_password(PASSWORD)
        account.save()
        self.pk = account.pk
        self.addCleanup(self.remove)
        User(username="busy", i_user=account).save()

    def remove(self):
        User.objects.filter(i_user_id=self.pk).delete()
        User.history.filter(username="busy").delete()
        InteractiveUser._base_manager.filter(pk=self.pk).delete()
        InteractiveUser.history.filter(id=self.pk).delete()

    def read_by_another_request(self):
        def read():
            try:
                seen.append(InteractiveUser.objects.get(pk=self.pk))
            finally:
                connection.close()

        seen = []
        reader = threading.Thread(target=read)
        reader.start()
        reader.join()
        return seen[0]

    def change(self, change, rollback=False):
        """What other requests read during a transaction that changes the account, and after it.

        One of them has read the account before the change and fills the cache after the commit.
        """
        slow_reader = InteractiveUser._base_manager.get(pk=self.pk)
        with transaction.atomic():
            change(InteractiveUser.objects.get(pk=self.pk))
            during = self.read_by_another_request()
            transaction.set_rollback(rollback)
        slow_reader.update_cache(overwrite=False)
        return during, self.read_by_another_request()

    @staticmethod
    def new_password(account):
        account.set_password(NEW_PASSWORD)
        account.save()

    def test_a_deletion(self):
        during, after = self.change(lambda account: account.delete_history())

        self.assertTrue(during.active)
        self.assertFalse(after.active)
        self.assertIsNotNone(after.validity_to)

    def test_an_update(self):
        during, after = self.change(lambda account: account.update(last_name="New"))

        self.assertEqual(("Doe", "New"), (during.last_name, after.last_name))

    def test_a_new_password(self):
        during, after = self.change(self.new_password)

        self.assertTrue(during.check_password(PASSWORD))
        self.assertTrue(after.check_password(NEW_PASSWORD))

    def test_a_change_that_is_rolled_back(self):
        for name, change in (
            ("deletion", lambda account: account.delete_history()), ("new password", self.new_password),
        ):
            with self.subTest(name):
                _, after = self.change(change, rollback=True)

                self.assertTrue(after.active)
                self.assertIsNone(after.validity_to)
                self.assertTrue(after.check_password(PASSWORD))

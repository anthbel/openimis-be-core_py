"""Whose account a user may change, which roles they may give, and which rights they may put in a role."""

from datetime import datetime
from types import SimpleNamespace

from django.contrib.admin.sites import AdminSite
from django.core.exceptions import PermissionDenied
from django.test import TestCase
from django.utils.translation import gettext
from rest_framework.exceptions import AuthenticationFailed
from rest_framework.test import APIRequestFactory, force_authenticate

from core.forms import TechnicalUserAdmin
from core.models import InteractiveUser, Language, Role, RoleRight, TechnicalUser, User, UserRole
from core.schema import (
    CreateRoleMutation,
    CreateUserMutation,
    DuplicateRoleMutation,
    UpdateRoleMutation,
    UpdateUserMutation,
)
from core.services import change_user_password
from core.test_helpers import (
    create_test_interactive_user,
    create_test_role,
    create_test_technical_user,
    resolve_perm_right_ids,
)
from core.views import UserViewSet

PASSWORD, NEW_PASSWORD = "Former72!pass", "Newer72!pass"
ACCOUNTS = ["gql_query_users_perms", "gql_mutation_create_users_perms", "gql_mutation_update_users_perms"]
ROLES = [
    "gql_query_roles_perms", "gql_mutation_create_roles_perms", "gql_mutation_update_roles_perms",
    "gql_mutation_duplicate_roles_perms",
]
# Held by the role of the field agents, not by those who administer the accounts.
FIELD = ["gql_query_enrolment_officers_perms", "gql_query_claim_administrator_perms"]
# Held by nobody and by no role.
UNUSED = "gql_query_enable_viewing_masked_data_perms"

ACCOUNT_REFUSED = (
    "This account is a superuser or a technical account, or has rights you cannot give: you cannot change it"
)
ROLE_REFUSED = "One of these roles is deleted or has rights you cannot give: you cannot give it to a user"
RIGHTS_REFUSED = "You cannot give these rights to a role: "
CLOSED = datetime(2026, 5, 4, 10)


def right(name):
    return resolve_perm_right_ids([name])[0]


class AccountAuthorityTestCase(TestCase):
    @classmethod
    def setUpTestData(cls):
        Language.objects.get_or_create(code="en", defaults={"name": "English", "sort_order": 1})
        RoleRight.objects.filter(right_id=right(UNUSED)).delete()
        cls.admin_role = create_test_role(name="auth_admin", perm_names=ACCOUNTS + ROLES)
        cls.field_role = create_test_role(name="auth_field", perm_names=FIELD)
        cls.desk_role = create_test_role(name="auth_desk", perm_names=ACCOUNTS)
        cls.small_role = create_test_role(name="auth_small", perm_names=ACCOUNTS[:1])
        cls.creator_role = create_test_role(name="auth_creator", perm_names=ACCOUNTS[:2])
        cls.root = cls.account("auth_root", is_superuser=True)
        cls.root_b = cls.account("auth_rootb", is_superuser=True)
        cls.admin = cls.account("auth_adm", cls.admin_role)
        cls.desk = cls.account("auth_desk", cls.desk_role)
        cls.creator = cls.account("auth_crea", cls.creator_role)
        cls.agent = cls.account("auth_agent", cls.field_role)
        cls.small = cls.account("auth_small", cls.small_role)
        cls.service = create_test_technical_user(username="auth_svc")
        cls.service.t_user.set_password(PASSWORD)
        cls.service.t_user.save()

    @staticmethod
    def account(username, *roles, is_superuser=False):
        user = create_test_interactive_user(
            username=username, password=PASSWORD, roles=[role.id for role in roles],
            custom_props={"is_superuser": is_superuser, "email": f"{username}@example.org"},
        )
        return User.objects.get(pk=user.pk)

    @staticmethod
    def roles_of(user):
        return set(UserRole.objects.filter(
            user_id=user.i_user_id, validity_to__isnull=True).values_list("role_id", flat=True))

    def stored(self, user):
        user = User.objects.get(pk=user.pk)
        return {
            "username": user.username, "former_password": user.check_password(PASSWORD), "email": user.email,
            "superuser": user.is_superuser, "officer": user.officer_id, "roles": self.roles_of(user),
        }

    def payload(self, user=None, **changes):
        data = {"last_name": "Last", "other_names": "Other", "language": "en", "user_types": ["INTERACTIVE"]}
        if user:
            data.update(uuid=str(user.id), username=user.username, email=user.email, roles=list(self.roles_of(user)))
        return {**data, **changes}

    @staticmethod
    def run_mutation(mutation, caller, **data):
        return mutation.async_mutate(User.objects.get(pk=caller.pk), **data)

    def update(self, caller, data):
        return self.run_mutation(UpdateUserMutation, caller, **data)

    def create(self, caller, data):
        return self.run_mutation(CreateUserMutation, caller, **data)

    def assert_refused(self, errors, *messages):
        self.assertTrue(errors, "the change was accepted")
        self.assertTrue(any(gettext(message).split("%")[0] in str(errors) for message in messages), errors)


class ChangePasswordTest(AccountAuthorityTestCase):
    def test_an_account_above_the_callers_keeps_its_password(self):
        for caller, target, refusal in (
            (self.admin, self.root, PermissionDenied), (self.admin, self.service, PermissionDenied),
            (self.desk, self.root, PermissionDenied), (self.desk, self.service, PermissionDenied),
            (self.desk, self.admin, PermissionDenied), (self.desk, self.agent, PermissionDenied),
            (self.creator, self.small, AuthenticationFailed),
        ):
            with self.subTest(caller=caller.username, target=target.username):
                with self.assertRaises(refusal):
                    change_user_password(caller, username_to_update=target.username, new_password=NEW_PASSWORD)
                self.assertTrue(self.stored(target)["former_password"])

    def test_an_account_within_the_callers_authority_is_given_a_new_password(self):
        for caller, target in (
            (self.root, self.root_b), (self.root, self.service), (self.root, self.agent),
            (self.admin, self.agent), (self.admin, self.desk), (self.desk, self.small),
        ):
            with self.subTest(caller=caller.username, target=target.username):
                change_user_password(caller, username_to_update=target.username, new_password=NEW_PASSWORD)
                self.assertTrue(User.objects.get(pk=target.pk).check_password(NEW_PASSWORD))


class UpdateUserTest(AccountAuthorityTestCase):
    def test_an_account_above_the_callers_is_left_as_it_is(self):
        for caller, target in (
            (self.admin, self.root), (self.desk, self.root), (self.desk, self.admin), (self.desk, self.agent),
        ):
            before = self.stored(target)
            for change in (
                {"password": NEW_PASSWORD}, {"email": "taken@example.org"}, {"username": "auth_taken"}, {"roles": []},
                {"user_types": ["OFFICER"]},
            ):
                with self.subTest(caller=caller.username, target=target.username, change=change):
                    self.assert_refused(self.update(caller, self.payload(target, **change)), ACCOUNT_REFUSED)
                    self.assertEqual(self.stored(target), before)

    def test_a_technical_account_is_left_as_it_is(self):
        before = self.stored(self.service)
        data = self.payload(uuid=str(self.service.id), username="auth_taken", email="taken@example.org",
                            user_types=["OFFICER"])

        self.assert_refused(self.update(self.admin, data), ACCOUNT_REFUSED)

        self.assertEqual(self.stored(self.service), before)

    def test_an_account_named_by_its_user_name_only_is_left_as_it_is(self):
        for target in (self.root, self.service):
            before = self.stored(target)
            for user_type in ("INTERACTIVE", "OFFICER"):
                with self.subTest(target=target.username, user_type=user_type):
                    errors = self.update(self.admin, self.payload(
                        username=target.username, email="taken@example.org", password=NEW_PASSWORD,
                        user_types=[user_type]))
                    self.assert_refused(errors, ACCOUNT_REFUSED)
                    self.assertEqual(self.stored(target), before)

    def test_the_superuser_flag_is_not_given(self):
        for target in (self.admin, self.agent):
            with self.subTest(target.username):
                self.assert_refused(
                    self.update(self.admin, self.payload(target, is_superuser=True)),
                    "mutation.user_is_superuser_not_grantable",
                )
                self.assertFalse(self.stored(target)["superuser"])

    def test_an_administrator_of_accounts_and_roles_does_the_daily_work(self):
        self.assertIsNone(self.create(self.admin, self.payload(
            username="auth_new", email="new@example.org", password=PASSWORD, roles=[self.field_role.id])))

        self.assertIsNone(self.update(self.admin, self.payload(
            self.agent, password=NEW_PASSWORD, email="agent2@example.org", username="auth_ag2",
            roles=[self.field_role.id, self.small_role.id],
        )))
        stored = self.stored(self.agent)
        self.assertEqual((stored["username"], stored["email"]), ("auth_ag2", "agent2@example.org"))
        self.assertEqual(stored["roles"], {self.field_role.id, self.small_role.id})
        self.assertTrue(User.objects.get(pk=self.agent.pk).check_password(NEW_PASSWORD))

        self.assertIsNone(self.update(self.admin, self.payload(self.admin, email="adm2@example.org")))
        self.assertEqual(self.stored(self.admin)["email"], "adm2@example.org")

    def test_a_superuser_changes_every_account(self):
        for target in (self.root_b, self.admin, self.agent):
            with self.subTest(target.username):
                self.assertIsNone(self.update(self.root, self.payload(target, password=NEW_PASSWORD)))
                self.assertTrue(User.objects.get(pk=target.pk).check_password(NEW_PASSWORD))


class GiveRoleTest(AccountAuthorityTestCase):
    def test_a_user_gives_only_the_roles_whose_rights_they_hold(self):
        for target in (self.desk, self.small):
            for role in (self.admin_role, self.field_role):
                with self.subTest(target=target.username, role=role.name):
                    roles = [*self.roles_of(target), role.id]
                    self.assert_refused(self.update(self.desk, self.payload(target, roles=roles)), ROLE_REFUSED)
                    self.assertNotIn(role.id, self.roles_of(target))

        self.assertIsNone(self.update(self.desk, self.payload(self.small, roles=[self.desk_role.id])))
        self.assertEqual(self.roles_of(self.small), {self.desk_role.id})

    def test_a_new_account_gets_only_the_roles_its_creator_can_give(self):
        for role, accepted in ((self.admin_role, False), (self.field_role, False), (self.small_role, True)):
            username = f"auth_n{role.id}"
            with self.subTest(role.name):
                errors = self.create(self.desk, self.payload(
                    username=username, email=f"{username}@example.org", password=PASSWORD, roles=[role.id]))
                if accepted:
                    self.assertIsNone(errors)
                else:
                    self.assert_refused(errors, ROLE_REFUSED)
                self.assertEqual(InteractiveUser.objects.filter(login_name=username).exists(), accepted)

    def test_a_deleted_role_is_not_given_again_and_does_not_block_its_holders(self):
        self.field_role.delete_history()
        roles = [self.small_role.id, self.field_role.id]

        self.assert_refused(self.update(self.admin, self.payload(self.small, roles=roles)), ROLE_REFUSED)
        self.assertEqual(self.roles_of(self.small), {self.small_role.id})

        self.assertIsNone(self.update(self.admin, self.payload(self.agent, email="kept@example.org")))
        self.assertEqual(self.roles_of(self.agent), {self.field_role.id})


class CreateUserTest(AccountAuthorityTestCase):
    def test_creating_a_user_does_not_change_an_account_that_exists(self):
        for caller, target in ((self.admin, self.root), (self.creator, self.small), (self.creator, self.root)):
            before = self.stored(target)
            with self.subTest(caller=caller.username, target=target.username):
                errors = self.create(caller, self.payload(target, username="auth_new", password=NEW_PASSWORD))
                self.assert_refused(errors, ACCOUNT_REFUSED, "unauthorized")
                self.assertEqual(self.stored(target), before)

    def test_a_login_name_left_by_a_renamed_user_does_not_give_the_account(self):
        for caller, target in ((self.admin, self.root), (self.creator, self.small)):
            login_name = target.username
            User.objects.filter(pk=target.pk).update(username=f"{login_name}2")
            with self.subTest(caller=caller.username, target=login_name):
                errors = self.create(caller, self.payload(
                    username=login_name, email="new@example.org", password=NEW_PASSWORD))
                self.assert_refused(errors, ACCOUNT_REFUSED, "unauthorized")
                self.assertTrue(self.stored(target)["former_password"])
                self.assertFalse(User.objects.filter(username=login_name).exists())


class RoleRightsTest(AccountAuthorityTestCase):
    @staticmethod
    def rights_of(role):
        return set(RoleRight.objects.filter(
            role_id=role.id, validity_to__isnull=True).values_list("right_id", flat=True))

    def save_role(self, caller, role, rights, name=None):
        return self.run_mutation(
            UpdateRoleMutation, caller, uuid=str(role.uuid), name=name or role.name, is_system=0, is_blocked=False,
            rights_id=sorted(rights),
        )

    def duplicate(self, caller, role, name, **rights):
        return self.run_mutation(
            DuplicateRoleMutation, caller, uuid=str(role.uuid), name=name, is_system=0, is_blocked=False, **rights)

    def test_a_role_is_not_given_a_right_that_nobody_gives_yet(self):
        for role in (self.admin_role, self.small_role):
            before = self.rights_of(role)
            with self.subTest(role.name):
                self.assert_refused(
                    self.save_role(self.admin, role, before | {right(UNUSED)}, name="auth_renamed"), RIGHTS_REFUSED)
                self.assertEqual(self.rights_of(role), before)
                self.assertEqual(Role.objects.get(pk=role.pk).name, role.name)

    def test_a_role_administrator_arranges_the_rights_in_use(self):
        wanted = self.rights_of(self.small_role) | {right(FIELD[0])}
        self.assertIsNone(self.save_role(self.admin, self.small_role, wanted, name="auth_sm2"))
        self.assertEqual(self.rights_of(self.small_role), wanted)
        self.assertEqual(Role.objects.get(pk=self.small_role.pk).name, "auth_sm2")

        self.assertIsNone(self.save_role(self.admin, self.field_role, {right(FIELD[1])}))
        self.assertEqual(self.rights_of(self.field_role), {right(FIELD[1])})

    def test_a_role_keeps_a_right_its_editor_could_not_add(self):
        RoleRight.objects.create(role=self.small_role, right_id=right(UNUSED), audit_user_id=-1)
        kept = self.rights_of(self.small_role)

        self.assertIsNone(self.save_role(self.admin, self.small_role, kept, name="auth_sm3"))

        self.assertEqual(self.rights_of(self.small_role), kept)

    def test_a_new_role_holds_rights_in_use_only(self):
        for name, rights, accepted in (
            ("auth_r1", [right(UNUSED)], False), ("auth_r2", [right(FIELD[0]), right(ACCOUNTS[0])], True),
        ):
            with self.subTest(name):
                errors = self.run_mutation(
                    CreateRoleMutation, self.admin, name=name, is_system=0, is_blocked=False, rights_id=rights)
                if accepted:
                    self.assertIsNone(errors)
                else:
                    self.assert_refused(errors, RIGHTS_REFUSED)
                self.assertEqual(Role.objects.filter(name=name).exists(), accepted)

    def test_a_copy_of_a_role_holds_the_rights_the_role_has(self):
        field_rights = self.rights_of(self.field_role)
        RoleRight.objects.create(role=self.field_role, right_id=right(UNUSED), audit_user_id=-1)
        self.assertIsNone(self.save_role(self.root, self.field_role, field_rights))

        self.assertIsNone(self.duplicate(self.admin, self.field_role, "auth_copy"))
        self.assertEqual(self.rights_of(Role.objects.get(name="auth_copy")), field_rights)

        self.assert_refused(
            self.duplicate(self.admin, self.field_role, "auth_cop2", rights_id=[right(UNUSED)]), RIGHTS_REFUSED)
        self.assertFalse(Role.objects.filter(name="auth_cop2").exists())

    def test_a_superuser_puts_any_right_in_a_role(self):
        wanted = self.rights_of(self.small_role) | {right(UNUSED)}

        self.assertIsNone(self.save_role(self.root, self.small_role, wanted))

        self.assertEqual(self.rights_of(self.small_role), wanted)

    def field_rights_with_one_no_other_role_has(self):
        RoleRight.objects.create(role=self.field_role, right_id=right(UNUSED), audit_user_id=-1)
        return self.rights_of(self.field_role)

    def test_a_right_an_administrator_took_out_of_a_role_can_be_put_back(self):
        whole = self.field_rights_with_one_no_other_role_has()
        rest = whole - {right(UNUSED)}
        self.assertIsNone(self.save_role(self.admin, self.field_role, rest))
        for caller in (self.root, self.admin):
            self.assertIsNone(self.save_role(caller, self.field_role, rest, name=f"auth_{caller.username}"))
        self.assertEqual(self.rights_of(self.field_role), rest)

        self.assertIsNone(self.save_role(self.admin, self.field_role, whole))

        self.assertEqual(self.rights_of(self.field_role), whole)
        self.assertEqual(RoleRight.objects.filter(
            role=self.field_role, right_id=right(UNUSED), legacy_id__isnull=True).count(), 1)

    def test_a_right_a_superuser_took_out_of_a_role_is_put_back_by_a_superuser(self):
        whole = self.field_rights_with_one_no_other_role_has()
        rest = whole - {right(UNUSED)}
        for caller, rights in ((self.admin, rest), (self.admin, whole), (self.root, rest), (self.admin, rest)):
            self.assertIsNone(self.save_role(caller, self.field_role, rights))

        self.assert_refused(self.save_role(self.admin, self.field_role, whole), RIGHTS_REFUSED)
        self.assertEqual(self.rights_of(self.field_role), rest)

        self.assertIsNone(self.save_role(self.root, self.field_role, whole))
        self.assertEqual(self.rights_of(self.field_role), whole)

    def test_the_last_removal_counts_when_a_right_has_several_rows(self):
        whole = self.field_rights_with_one_no_other_role_has()
        rest = whole - {right(UNUSED)}
        self.assertIsNone(self.save_role(self.admin, self.field_role, rest))
        RoleRight.objects.create(role=self.field_role, right_id=right(UNUSED))
        self.assertIsNone(self.save_role(self.root, self.field_role, rest))

        self.assert_refused(self.save_role(self.admin, self.field_role, whole), RIGHTS_REFUSED)

    def test_a_right_taken_out_by_somebody_unknown_is_not_put_back_by_an_administrator(self):
        whole = self.field_rights_with_one_no_other_role_has()
        closed = RoleRight.objects.filter(role=self.field_role, right_id=right(UNUSED))
        for how in (
            {"validity_to": datetime.now(), "audit_user_id": self.admin.i_user_id},
            {"validity_from": CLOSED, "validity_to": CLOSED, "audit_user_id": None},
            {"validity_from": CLOSED, "validity_to": CLOSED, "audit_user_id": -1},
        ):
            with self.subTest(how=how):
                closed.update(**how)
                self.assert_refused(self.save_role(self.admin, self.field_role, whole), RIGHTS_REFUSED)

    def test_the_closed_row_of_a_right_tells_who_took_it_out_and_its_history_who_gave_it(self):
        self.field_rights_with_one_no_other_role_has()
        role_right = RoleRight.objects.get(role=self.field_role, right_id=right(UNUSED))
        given = {"validity_from": role_right.validity_from, "audit_user_id": role_right.audit_user_id}
        rest = self.rights_of(self.field_role) - {role_right.right_id}
        self.assertIsNone(self.save_role(self.admin, self.field_role, rest))
        columns = ("validity_from", "validity_to", "audit_user_id")
        closed = RoleRight.objects.filter(pk=role_right.pk).values(*columns).get()
        self.assertEqual(closed["audit_user_id"], self.admin.i_user_id)
        self.assertIsNotNone(closed["validity_to"])

        self.assertIsNone(self.save_role(self.root, self.field_role, rest, name="auth_fld2"))

        self.assertEqual(RoleRight.objects.filter(pk=role_right.pk).values(*columns).get(), closed)
        history = RoleRight.objects.filter(legacy_id=role_right.pk).values(*given).get()
        self.assertEqual(history, given)

    def test_a_refusal_names_the_rights(self):
        unknown = 999999
        errors = self.save_role(
            self.admin, self.small_role, self.rights_of(self.small_role) | {right(UNUSED), unknown})

        self.assert_refused(
            errors, RIGHTS_REFUSED + f"Core | Query Enable Viewing Masked Data ({right(UNUSED)}), {unknown}")


class OtherInterfacesTest(AccountAuthorityTestCase):
    def rename(self, caller, target):
        request = APIRequestFactory().patch(f"/api/core/users/{target.id}/", {"username": "auth_ren"}, format="json")
        force_authenticate(request, user=User.objects.get(pk=caller.pk))
        return UserViewSet.as_view({"patch": "partial_update"})(request, pk=str(target.id)).status_code

    def test_the_rest_interface_keeps_the_user_name_of_an_account_above_the_callers(self):
        for target in (self.root, self.service):
            with self.subTest(target.username):
                self.assertEqual(self.rename(self.admin, target), 403)
                self.assertEqual(self.stored(target)["username"], target.username)

        self.assertEqual(self.rename(self.admin, self.agent), 200)
        self.assertEqual(self.stored(self.agent)["username"], "auth_ren")

    def test_technical_accounts_are_managed_by_superusers_on_the_administration_site(self):
        staff = create_test_technical_user(username="auth_staff", password=PASSWORD, staff=True)
        staff.has_perm = lambda *args, **kwargs: True
        pages = TechnicalUserAdmin(TechnicalUser, AdminSite())
        for user, accepted in ((staff, False), (self.root, True)):
            request = SimpleNamespace(user=user)
            with self.subTest(user.username):
                self.assertEqual(
                    [pages.has_add_permission(request), pages.has_change_permission(request),
                     pages.has_delete_permission(request)],
                    [accepted] * 3,
                )

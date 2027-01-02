"""What a caller reads of another user's account, from the records that name the user: their roles, their mutations."""

import json

from django.test import override_settings

from core.gql_errors import FORBIDDEN
from core.models import InteractiveUser, MutationLog, UserMutation
from core.models.openimis_graphql_test_case import BaseTestContext, openIMISGraphQLTestCase
from core.test_helpers import create_right_only_user, create_test_interactive_user, create_test_role

USERS, ROLES = "gql_query_users_perms", "gql_query_roles_perms"
# An author is shown by these.
NAMES = ("id", "username", "lastName", "otherNames")
# The rest of a core user, each with what to ask of it.
ACCOUNT = {
    "email": "email",
    "phone": "phone",
    "rights": "rights",
    "isSuperuser": "isSuperuser",
    "userTypes": "userTypes",
    "clientMutationId": "clientMutationId",
    "mutations": "mutations { id }",
    "iUser": "iUser { loginName email phone }",
    "officer": "officer { code }",
    "claimAdmin": "claimAdmin { code }",
    "healthFacility": "healthFacility { code }",
}
AFFECTED_USER = "{ mutationLogs(clientMutationId: \"%s\") { edges { node { users { coreUser { %s } } } } } }"
OWN = "{ user { %s } }"
COLLEAGUES = "{ user { iUser { userRoles { role { name userRoles { user { loginName email } } } } } } }"
ROLE_HOLDERS = "{ role(name: \"car_shared\") { edges { node { userRoles { user { loginName } } } } } }"


class AccountReads(openIMISGraphQLTestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        shared = create_test_role(name="car_shared", perm_names=[])
        cls.plain = create_test_interactive_user(username="car_plain", roles=[shared.id])
        cls.reader = create_right_only_user("car_reader", [USERS])
        cls.role_reader = create_right_only_user("car_roles", [ROLES])
        cls.other = create_test_interactive_user(username="car_other", roles=[shared.id])
        users_role = create_test_role(name="car_users", perm_names=[USERS])
        cls.supervisor = create_test_interactive_user(username="car_supervisor", roles=[shared.id, users_role.id])
        InteractiveUser.objects.filter(pk=cls.other.i_user_id).update(email="other@example.org", phone="70000001")
        for caller in (cls.plain, cls.reader, cls.role_reader):
            log = MutationLog.objects.create(
                json_content="{}", client_mutation_id=f"log-{caller.username}", user=caller, status=MutationLog.SUCCESS
            )
            UserMutation.objects.create(core_user=cls.other, mutation=log)

    def run_as(self, user, query):
        response = self.query(query, headers={"HTTP_AUTHORIZATION": f"Bearer {BaseTestContext(user=user).get_jwt()}"})
        return json.loads(response.content)

    def affected_user(self, caller, selection):
        content = self.run_as(caller, AFFECTED_USER % (f"log-{caller.username}", selection))
        edges = (content.get("data") or {}).get("mutationLogs", {}).get("edges") or []
        users = [link["coreUser"] for edge in edges for link in (edge["node"] or {}).get("users") or [] if link]
        codes = {(error.get("extensions") or {}).get("code") for error in content.get("errors") or []}
        return (users[0] if users else None), codes

    def colleagues(self, caller):
        content = self.run_as(caller, COLLEAGUES)
        self.assertNotIn("errors", content)
        return {
            held["user"]["loginName"]
            for own in content["data"]["user"]["iUser"]["userRoles"]
            for held in own["role"]["userRoles"]
        }


@override_settings(ROW_SECURITY=True)
class AccountReadsTest(AccountReads):
    def test_the_name_of_another_user_needs_no_right(self):
        user, codes = self.affected_user(self.plain, " ".join(NAMES))

        self.assertEqual(codes, set())
        self.assertEqual((user["username"], user["lastName"]), ("car_other", "TestLastName"))

    def test_the_rest_of_another_account_is_refused_without_the_users_right(self):
        for name, selection in ACCOUNT.items():
            with self.subTest(name):
                user, codes = self.affected_user(self.plain, f"username {selection}")
                self.assertEqual(codes, {FORBIDDEN})
                self.assertIsNone((user or {}).get(name))

    def test_a_holder_of_the_users_right_reads_the_whole_account(self):
        user, codes = self.affected_user(self.reader, " ".join((*NAMES, *ACCOUNT.values())))

        self.assertEqual(codes, set())
        self.assertEqual((user["email"], user["phone"]), ("other@example.org", "70000001"))
        self.assertEqual(user["iUser"]["loginName"], "car_other")

    def test_a_caller_reads_their_own_account(self):
        content = self.run_as(self.plain, OWN % " ".join((*NAMES, *ACCOUNT.values())))

        self.assertNotIn("errors", content)
        self.assertEqual(content["data"]["user"]["iUser"]["loginName"], "car_plain")

    def test_the_holders_of_a_role_are_given_with_the_users_right_only(self):
        self.assertEqual(self.colleagues(self.plain), {"car_plain"})
        self.assertEqual(self.colleagues(self.supervisor), {"car_plain", "car_other", "car_supervisor"})

    def test_the_role_right_alone_does_not_give_the_holders_of_a_role(self):
        content = self.run_as(self.role_reader, ROLE_HOLDERS)

        self.assertNotIn("errors", content)
        self.assertEqual(content["data"]["role"]["edges"], [{"node": {"userRoles": []}}])


@override_settings(ROW_SECURITY=False)
class AccountReadsWithoutRowSecurityTest(AccountReads):
    def test_the_holders_of_a_role_are_given_with_the_users_right_only(self):
        self.assertEqual(self.colleagues(self.plain), {"car_plain"})

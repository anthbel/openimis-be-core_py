"""A lookup by node id answers a signed-in holder of the right the list query of the type checks, on every node type
of core; a caller reads their own record without it."""
import json

from django.test import override_settings
from graphene.relay import Node
from graphene_django import DjangoObjectType
from graphene_django.settings import graphene_settings
from graphql_relay import to_global_id

from core.gql_errors import FORBIDDEN, UNAUTHENTICATED
from core.models import ClaimAdmin, MutationLog, RoleRight, User
from core.models.openimis_graphql_test_case import BaseTestContext, openIMISGraphQLTestCase
from core.test_helpers import (
    create_right_only_user,
    create_test_claim_admin,
    create_test_interactive_user,
    create_test_officer,
    create_test_role,
)

USERS, ROLES = "gql_query_users_perms", "gql_query_roles_perms"
OFFICERS, CLAIM_ADMINS = "gql_query_enrolment_officers_perms", "gql_query_claim_administrator_perms"
# The right of each node type: the one its list query checks, None where it checks none.
RIGHTS = {
    "UserGQLType": USERS,
    "InteractiveUserGQLType": USERS,
    "RoleGQLType": ROLES,
    "RoleRightGQLType": ROLES,
    "OfficerGQLType": OFFICERS,
    "ClaimAdminGQLType": CLAIM_ADMINS,
    "MutationLogGQLType": None,
}
NODE = "query ($id: ID!) { node(id: $id) { id } }"


def node_types(module):
    """The names of the types of ``module`` the ``node`` field of the built schema reaches."""
    types = {name: getattr(built, "graphene_type", None)
             for name, built in graphene_settings.SCHEMA.get_type_map().items()}
    return {name for name, type_ in types.items()
            if isinstance(type_, type) and issubclass(type_, DjangoObjectType) and Node in type_._meta.interfaces
            and type_.__module__.split(".")[0] == module}


@override_settings(ROW_SECURITY=False)
class NodeRightsTest(openIMISGraphQLTestCase):
    """Row security is off, so that only the right tells the callers apart."""

    def setUp(self):
        super().setUp()
        self.callers = {name: create_right_only_user(f"cnr{index}", perms) for index, (name, perms) in enumerate(
            (("none", []), (USERS, [USERS]), (ROLES, [ROLES]), (OFFICERS, [OFFICERS]),
             (CLAIM_ADMINS, [CLAIM_ADMINS])))}
        target = create_test_interactive_user(username="cnr_target")
        role = create_test_role(perm_names=[USERS], name="cnr_role")
        self.rows = {
            "UserGQLType": target,
            "InteractiveUserGQLType": target.i_user,
            "RoleGQLType": role,
            "RoleRightGQLType": RoleRight.objects.filter(role=role).first(),
            "OfficerGQLType": create_test_officer(custom_props={"code": "CNROFF"}),
            "ClaimAdminGQLType": create_test_claim_admin(custom_props={"code": "CNRCA"}),
            "MutationLogGQLType": MutationLog.objects.create(json_content="{}", user=self.callers["none"]),
        }

    def look_up(self, name, caller=None, row=None):
        """(HTTP status, error codes, whether the row is answered), by a caller who is not signed in when ``caller``
        is None."""
        node_id = to_global_id(name, str((row or self.rows[name]).pk))
        headers = {"HTTP_AUTHORIZATION": f"Bearer {BaseTestContext(user=self.callers[caller]).get_jwt()}"} \
            if caller else {}
        response = self.query(NODE, variables={"id": node_id}, headers=headers)
        content = json.loads(response.content)
        codes = {(error.get("extensions") or {}).get("code") for error in content.get("errors") or []}
        node = (content.get("data") or {}).get("node") or {}
        return response.status_code, codes, node.get("id") == node_id

    def test_every_node_type_of_core_is_covered(self):
        self.assertEqual(node_types("core"), set(RIGHTS))

    def test_a_caller_who_is_not_signed_in_is_unauthenticated(self):
        for name in RIGHTS:
            with self.subTest(name):
                self.assertEqual(self.look_up(name), (401, {UNAUTHENTICATED}, False))

    def test_a_signed_in_caller_without_the_right_is_refused(self):
        for name, right in RIGHTS.items():
            for caller in set(self.callers) - {right} if right else ():
                with self.subTest(name, caller=caller):
                    self.assertEqual(self.look_up(name, caller), (200, {FORBIDDEN}, False))

    @override_settings(ROW_SECURITY=True)
    def test_an_interactive_user_needs_the_right_with_row_security_too(self):
        self.assertEqual(self.look_up("InteractiveUserGQLType", "none"), (200, {FORBIDDEN}, False))
        self.assertEqual(self.look_up("InteractiveUserGQLType"), (401, {UNAUTHENTICATED}, False))

    def test_a_holder_of_the_right_reads_the_row(self):
        for name, right in RIGHTS.items():
            if right:
                with self.subTest(name):
                    self.assertEqual(self.look_up(name, right), (200, set(), True))

    def test_a_caller_reads_their_own_record(self):
        own = self.callers["none"]
        officer = create_test_officer(custom_props={"code": "CNROWN"})
        claim_admin = create_test_claim_admin(custom_props={"code": "CNROWNCA"})
        User.objects.filter(pk=own.pk).update(officer=officer, claim_admin=claim_admin)
        for name, row in (("UserGQLType", own), ("InteractiveUserGQLType", own.i_user), ("OfficerGQLType", officer),
                          ("ClaimAdminGQLType", claim_admin)):
            with self.subTest(name):
                self.assertEqual(self.look_up(name, "none", row), (200, set(), True))

    def test_a_caller_linked_by_login_name_reads_their_own_claim_administrator(self):
        row = create_test_claim_admin(custom_props={"code": self.callers["none"].username.upper()})
        for has_login, answer in ((False, (200, {FORBIDDEN}, False)), (True, (200, set(), True))):
            with self.subTest(has_login=has_login):
                ClaimAdmin.objects.filter(pk=row.pk).update(has_login=has_login)
                self.assertEqual(self.look_up("ClaimAdminGQLType", "none", row), answer)

    def test_a_caller_reads_their_own_mutation_logs(self):
        self.assertEqual(self.look_up("MutationLogGQLType", "none"), (200, set(), True))
        self.assertEqual(self.look_up("MutationLogGQLType", USERS), (200, set(), False))

    @override_settings(ROW_SECURITY=True)
    def test_rows_naming_a_user_stay_readable_without_the_user_right(self):
        self.assertIn(self.rows["UserGQLType"], User.get_queryset(User.objects.all(), self.callers["none"]))

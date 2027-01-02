"""The interactive users a caller reads: the interactiveUsers query, a lookup by id and a relation."""

import json
from datetime import datetime
from types import SimpleNamespace
from unittest.mock import Mock

from django.contrib.auth.models import AnonymousUser
from django.test import override_settings
from graphql import ResolveInfo
from graphql_relay import to_global_id

from core.models import InteractiveUser, MutationLog, UserMutation
from core.models.openimis_graphql_test_case import BaseTestContext, openIMISGraphQLTestCase
from core.test_helpers import create_test_interactive_user, create_test_role

LIST = """
query ($history: Boolean, $mutation: String) {
  interactiveUsers(showHistory: $history, clientMutationId: $mutation) {
    edges { node { loginName } }
  }
}
"""
LANGUAGES = "{ languages { interactiveuserSet { edges { node { loginName } } } } }"
NODE = "query ($id: ID!) { node(id: $id) { ... on InteractiveUserGQLType { loginName } } }"


def user_with(username, *rights):
    role = create_test_role(name=f"{username}_role", perm_names=list(rights))
    return create_test_interactive_user(username=username, roles=[role.id])


class InteractiveUserQueries(openIMISGraphQLTestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.reader = user_with("iuq_reader", "gql_query_users_perms")
        cls.plain = user_with("iuq_plain")
        cls.other = user_with("iuq_other")

    def _run(self, query, user=None, **variables):
        headers = (
            {"HTTP_AUTHORIZATION": f"Bearer {BaseTestContext(user=user).get_jwt()}"}
            if user else {}
        )
        return json.loads(self.query(query, variables=variables, headers=headers).content)

    def _logins(self, content):
        self.assertNotIn("errors", content)
        return {edge["node"]["loginName"] for edge in content["data"]["interactiveUsers"]["edges"]}

    def _logins_through_languages(self, user):
        content = self._run(LANGUAGES, user)
        self.assertNotIn("errors", content)
        return {
            edge["node"]["loginName"]
            for language in content["data"]["languages"]
            for edge in language["interactiveuserSet"]["edges"]
        }

    def _node(self, reader, of):
        return self._run(NODE, reader, id=to_global_id("InteractiveUserGQLType", of.i_user.id))

    def _assert_refused(self, content, field):
        self.assertTrue(content.get("errors"), content)
        self.assertIsNone((content.get("data") or {}).get(field))


@override_settings(ROW_SECURITY=True)
class InteractiveUsersWithRowSecurityTest(InteractiveUserQueries):
    def test_the_list_is_returned_to_a_holder_of_the_users_right(self):
        logins = self._logins(self._run(LIST, self.reader))

        self.assertTrue({"iuq_reader", "iuq_plain", "iuq_other"} <= logins, logins)

    def test_the_list_is_refused_without_the_users_right(self):
        content = self._run(LIST, self.plain)

        self._assert_refused(content, "interactiveUsers")
        self.assertNotEqual(content["errors"][0].get("extensions", {}).get("code"), "INTERNAL_ERROR")

    def test_the_list_is_refused_to_a_caller_who_is_not_signed_in(self):
        self._assert_refused(self._run(LIST), "interactiveUsers")

    def test_closed_records_are_listed_only_with_the_history(self):
        InteractiveUser.objects.filter(pk=self.other.i_user.id).update(validity_to=datetime.now())

        self.assertNotIn("iuq_other", self._logins(self._run(LIST, self.reader)))
        self.assertIn("iuq_other", self._logins(self._run(LIST, self.reader, history=True)))

    def test_the_list_can_be_narrowed_to_the_record_of_a_mutation(self):
        log = MutationLog.objects.create(
            json_content="{}", client_mutation_id="iuq-mutation", status=MutationLog.SUCCESS
        )
        UserMutation.objects.create(core_user=self.other, mutation=log)

        logins = self._logins(self._run(LIST, self.reader, mutation="iuq-mutation"))

        self.assertEqual(logins, {"iuq_other"})

    def test_a_user_without_the_right_reads_their_own_record_by_id(self):
        content = self._node(self.plain, of=self.plain)

        self.assertEqual(content, {"data": {"node": {"loginName": "iuq_plain"}}})

    def test_a_holder_of_the_users_right_reads_a_record_by_id(self):
        self.assertEqual(
            self._node(self.reader, of=self.other),
            {"data": {"node": {"loginName": "iuq_other"}}},
        )

    def test_a_relation_gives_a_user_without_the_right_their_own_record(self):
        self.assertEqual(self._logins_through_languages(self.plain), {"iuq_plain"})

    def test_a_relation_gives_a_holder_of_the_users_right_every_record(self):
        logins = self._logins_through_languages(self.reader)

        self.assertTrue({"iuq_reader", "iuq_plain", "iuq_other"} <= logins, logins)

    def test_an_anonymous_caller_gets_no_row(self):
        info = Mock(spec=ResolveInfo)
        info.context = SimpleNamespace(user=AnonymousUser())

        self.assertFalse(InteractiveUser.get_queryset(InteractiveUser.objects.all(), info).exists())


@override_settings(ROW_SECURITY=False)
class InteractiveUsersWithoutRowSecurityTest(InteractiveUserQueries):
    def test_the_list_is_refused_without_the_users_right(self):
        self._assert_refused(self._run(LIST, self.plain), "interactiveUsers")

    def test_a_relation_gives_a_user_without_the_right_their_own_record(self):
        self.assertEqual(self._logins_through_languages(self.plain), {"iuq_plain"})

    def test_an_anonymous_caller_gets_no_row(self):
        self.assertFalse(
            InteractiveUser.get_queryset(InteractiveUser.objects.all(), AnonymousUser()).exists()
        )

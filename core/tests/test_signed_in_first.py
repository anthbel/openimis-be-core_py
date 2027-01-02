"""A caller who is not signed in is answered as unauthenticated before any right is checked, on every query of core
but the public ones."""
import json

from core.gql_errors import FORBIDDEN, UNAUTHENTICATED
from core.models.openimis_graphql_test_case import BaseTestContext, openIMISGraphQLTestCase
from core.schema import Query
from core.test_helpers import create_right_only_user

LIST = "{ %s { edges { node { id } } } }"
# A valid request on each field of core's Query that needs a signed-in caller, and the error codes a caller without
# any right gets.
QUERIES = {
    "role": (LIST % "role", {FORBIDDEN}),
    "role_right": (LIST % "roleRight", {FORBIDDEN}),
    "interactiveUsers": (LIST % "interactiveUsers", {FORBIDDEN}),
    "enrolment_officers": (LIST % "enrolmentOfficers", {FORBIDDEN}),
    "substitution_enrolment_officers": (LIST % "substitutionEnrolmentOfficers", {FORBIDDEN}),
    "modules_permissions": ("{ modulesPermissions { modulePermsList { moduleName } } }", {FORBIDDEN}),
    "username_length": ("{ usernameLength }", {FORBIDDEN}),
    "validate_username": ('{ validateUsername(username: "a") }', {FORBIDDEN}),
    "validate_user_email": ('{ validateUserEmail(userEmail: "a@example.org") }', {FORBIDDEN}),
    "validate_role_name": ('{ validateRoleName(roleName: "a") }', {FORBIDDEN}),
    "users": (LIST % "users", set()),
    "claim_admins": (LIST % "claimAdmins", set()),
    "mutation_logs": (LIST % "mutationLogs", set()),
    "languages": ("{ languages { name } }", set()),
    "custom_filters": ('{ customFilters(moduleName: "none", objectTypeName: "None") { code } }', set()),
}
# The fields read before the sign-in. The last three answer null to a caller who is not signed in.
PUBLIC = {
    "module_configurations": "{ moduleConfigurations { module } }",
    "max_length_constraints": "{ maxLengthConstraints { constraints } }",
    "password_policy": "{ passwordPolicy }",
    "user": "{ user { username } }",
    "user_obligatory_fields": "{ userObligatoryFields }",
    "eo_obligatory_fields": "{ eoObligatoryFields }",
}


class SignedInFirstTest(openIMISGraphQLTestCase):
    def answer(self, query, token=None):
        """(HTTP status, error codes) of a request, by a caller who is not signed in when ``token`` is None."""
        response = self.query(query, headers={"HTTP_AUTHORIZATION": f"Bearer {token}"} if token else {})
        errors = json.loads(response.content).get("errors") or []
        return response.status_code, {(error.get("extensions") or {}).get("code") for error in errors}

    def test_every_field_of_the_module_is_covered(self):
        self.assertEqual(set(QUERIES) | set(PUBLIC), set(Query._meta.fields))

    def test_a_caller_who_is_not_signed_in_is_unauthenticated(self):
        for name, (query, _) in QUERIES.items():
            with self.subTest(name):
                self.assertEqual(self.answer(query), (401, {UNAUTHENTICATED}))

    def test_a_signed_in_caller_without_the_right_is_answered_as_forbidden(self):
        token = BaseTestContext(user=create_right_only_user("csf_none", [])).get_jwt()
        for name, (query, codes) in QUERIES.items():
            with self.subTest(name):
                self.assertEqual(self.answer(query, token), (200, codes))

    def test_the_public_queries_answer_a_caller_who_is_not_signed_in(self):
        for name, query in PUBLIC.items():
            with self.subTest(name):
                self.assertEqual(self.answer(query), (200, set()))

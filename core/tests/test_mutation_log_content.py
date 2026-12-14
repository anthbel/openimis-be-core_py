import json
from unittest.mock import patch

import core
from core.models import Language, User
from core.models.base_mutation import MutationLog
from core.models.openimis_graphql_test_case import (
    BaseTestContext,
    openIMISGraphQLTestCase,
)
from core.tasks import openimis_mutation_async
from core.test_helpers import create_admin_role, create_test_interactive_user
from core.user_types import UT_INTERACTIVE
from location.models import Location

# Input values of a person, none of which may remain in the stored log once
# the mutation has run.
LAST_NAME = "Lastname-Mlc"
OTHER_NAMES = "Othernames Mlc"
PHONE = "+10000000042"
EMAIL = "person.mlc@example.org"
BIRTH_DATE = "1990-01-02"
PERSON_VALUES = (LAST_NAME, OTHER_NAMES, PHONE, EMAIL, BIRTH_DATE)


class MutationLogContentTestCase(openIMISGraphQLTestCase):
    admin_username = "AdminMutLogContent"
    admin_password = "EdfmD3!12@#"

    CREATE_USER = """
        mutation ($input: CreateUserMutationInput!) {
            createUser(input: $input) { clientMutationId internalId metadata }
        }
    """

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.admin_user = create_test_interactive_user(
            username=cls.admin_username, password=cls.admin_password
        )
        cls.admin_token = BaseTestContext(user=cls.admin_user).get_jwt()
        cls.district = Location.objects.filter(
            type="D", *Location.filter_validity()
        ).first()
        Language.objects.get_or_create(
            code="en", defaults={"name": "English", "sort_order": 2}
        )

    def _create_user(self, username, client_mutation_id):
        return self.query(
            self.CREATE_USER,
            variables={
                "input": {
                    "username": username,
                    "userTypes": [UT_INTERACTIVE],
                    "lastName": LAST_NAME,
                    "otherNames": OTHER_NAMES,
                    "phone": PHONE,
                    "email": EMAIL,
                    "birthDate": BIRTH_DATE,
                    "districts": [self.district.id],
                    "language": "en",
                    "roles": [create_admin_role().id],
                    "clientMutationLabel": "Create user",
                    "clientMutationId": client_mutation_id,
                }
            },
            headers={"HTTP_AUTHORIZATION": f"Bearer {self.admin_token}"},
        )

    def _assert_no_person_value(self, log):
        for value in PERSON_VALUES:
            self.assertNotIn(value, log.json_content)

    def test_a_synchronous_mutation_log_keeps_no_input_value(self):
        client_mutation_id = "6b1d2a0e-3c51-4f7e-8f0a-000000000001"
        with patch.object(core, "async_mutations", False):
            response = self._create_user("MLC001", client_mutation_id)
        self.assertResponseNoErrors(response)

        log = MutationLog.objects.get(client_mutation_id=client_mutation_id)
        self.assertEqual(log.status, MutationLog.SUCCESS, log.error)
        self._assert_no_person_value(log)
        content = json.loads(log.json_content)
        self.assertEqual(content.get("client_mutation_id"), client_mutation_id)
        self.assertEqual(content.get("client_mutation_label"), "Create user")
        self.assertEqual(log.client_mutation_label, "Create user")

    def test_the_response_still_echoes_the_input(self):
        client_mutation_id = "6b1d2a0e-3c51-4f7e-8f0a-000000000002"
        with patch.object(core, "async_mutations", False):
            response = self._create_user("MLC002", client_mutation_id)
        self.assertResponseNoErrors(response)

        metadata = response.json()["data"]["createUser"]["metadata"]
        self.assertEqual(metadata.get("username"), "MLC002")
        self.assertEqual(metadata.get("last_name"), LAST_NAME)

    def test_a_queued_mutation_runs_on_its_input_and_then_drops_it(self):
        client_mutation_id = "6b1d2a0e-3c51-4f7e-8f0a-000000000003"
        # The worker runs inline, so it finishes before the request completes.
        with patch.object(core, "async_mutations", True), patch(
            "core.schema.openimis_mutation_async"
        ) as task:
            task.delay.side_effect = openimis_mutation_async
            response = self._create_user("MLC003", client_mutation_id)
        self.assertResponseNoErrors(response)
        self.assertTrue(task.delay.called)

        log = MutationLog.objects.get(client_mutation_id=client_mutation_id)
        self.assertEqual(log.status, MutationLog.SUCCESS, log.error)
        created = User.objects.get(username="MLC003")
        self.assertEqual(created.i_user.last_name, LAST_NAME)
        self._assert_no_person_value(log)
        self.assertEqual(
            json.loads(log.json_content).get("client_mutation_id"),
            client_mutation_id,
        )

    def test_a_queued_mutation_keeps_its_input_until_it_has_run(self):
        client_mutation_id = "6b1d2a0e-3c51-4f7e-8f0a-000000000004"
        with patch.object(core, "async_mutations", True), patch(
            "core.schema.openimis_mutation_async"
        ) as task:
            response = self._create_user("MLC004", client_mutation_id)
        self.assertResponseNoErrors(response)
        self.assertTrue(task.delay.called)

        log = MutationLog.objects.get(client_mutation_id=client_mutation_id)
        self.assertEqual(log.status, MutationLog.RECEIVED)
        content = json.loads(log.json_content)
        self.assertEqual(content.get("last_name"), LAST_NAME)
        self.assertEqual(content.get("phone"), PHONE)


class MutationLogTerminalStateTestCase(openIMISGraphQLTestCase):
    def _pending_log(self, content):
        return MutationLog.objects.create(
            json_content=content,
            client_mutation_id="6b1d2a0e-3c51-4f7e-8f0a-000000000010",
            client_mutation_label="Update individual",
        )

    def _person_input(self):
        return json.dumps(
            {
                "id": "0d4b8f3e-7a3c-4c1e-9a77-1f2d3c4b5a69",
                "first_name": OTHER_NAMES,
                "last_name": LAST_NAME,
                "dob": BIRTH_DATE,
                "json_ext": {"phone": PHONE, "email": EMAIL},
                "client_mutation_id": "6b1d2a0e-3c51-4f7e-8f0a-000000000010",
                "client_mutation_label": "Update individual",
            }
        )

    def test_success_keeps_the_identification_only(self):
        log = self._pending_log(self._person_input())
        log.mark_as_successful()
        self.assertEqual(
            json.loads(log.json_content),
            {
                "id": "0d4b8f3e-7a3c-4c1e-9a77-1f2d3c4b5a69",
                "client_mutation_id": "6b1d2a0e-3c51-4f7e-8f0a-000000000010",
                "client_mutation_label": "Update individual",
            },
        )

    def test_failure_keeps_the_identification_and_the_error(self):
        log = self._pending_log(self._person_input())
        log.mark_as_failed('[{"message": "refused"}]')
        for value in PERSON_VALUES:
            self.assertNotIn(value, log.json_content)
        self.assertEqual(
            json.loads(log.json_content).get("id"),
            "0d4b8f3e-7a3c-4c1e-9a77-1f2d3c4b5a69",
        )
        self.assertEqual(log.error, '[{"message": "refused"}]')
        self.assertEqual(log.status, MutationLog.ERROR)

    def test_content_that_is_not_a_json_object_is_not_kept(self):
        log = self._pending_log(f"{LAST_NAME} {PHONE}")
        log.mark_as_failed("boom")
        self.assertEqual(json.loads(log.json_content), {})

        listed = self._pending_log(json.dumps([LAST_NAME, PHONE]))
        listed.mark_as_successful()
        self.assertEqual(json.loads(listed.json_content), {})

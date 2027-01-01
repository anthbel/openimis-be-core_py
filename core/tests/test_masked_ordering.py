"""core's ordered connection leaves out, for a user without the masked-data right, the ``orderBy`` terms that read a
registered mask, through any relation; the primary key orders last."""
import json
from types import SimpleNamespace
from unittest import mock

from django.db import connection
from django.db.models import Count, F
from django.test import TestCase
from django.test.utils import CaptureQueriesContext

from graphene.utils.str_converters import to_snake_case

from core.data_masking import DataMaskAbs, MaskingClassRegistryPoint, may_see_masked_data, reads_masked_field
from core.models import InteractiveUser, MutationLog, Role, RoleRight, User
from core.models.openimis_graphql_test_case import BaseTestContext, openIMISGraphQLTestCase
from core.schema import OrderedDjangoFilterConnectionField
from core.test_helpers import create_right_only_user
from location.models import HealthFacility, Location
from location.test_helpers import assign_user_districts, create_test_health_facility, create_test_village

LIST_PERMS = ["gql_query_users_perms", "gql_query_roles_perms"]
MASKED_DATA_PERMS = ["gql_query_enable_viewing_masked_data_perms"]


def mask(model_name, *fields, enabled=True):
    return type(f"{model_name}TestMask", (DataMaskAbs,), {
        "masking_model": model_name, "anon_fields": list(fields), "masking_enabled": enabled})()


class MaskFixtures:
    def build_mask_fixtures(self):
        registry = mock.patch.object(MaskingClassRegistryPoint, "REGISTERED_MASKING_CLASS", [])
        registry.start()
        self.addCleanup(registry.stop)
        self.reader = create_right_only_user("mask_order_reader", LIST_PERMS)
        self.holder = create_right_only_user("mask_order_holder", LIST_PERMS + MASKED_DATA_PERMS)

    def register(self, *masks):
        MaskingClassRegistryPoint.REGISTERED_MASKING_CLASS[:] = []
        MaskingClassRegistryPoint.register_masking_class(masks)


class UnmaskedOrderByTest(MaskFixtures, TestCase):
    def setUp(self):
        super().setUp()
        self.build_mask_fixtures()
        self.register(mask("InteractiveUser", "email"),
                      mask("HealthFacility", "phone", "json_ext.contact", "json_ext.owner.name"))

    def order(self, queryset, *terms, user=None, connection_field=OrderedDjangoFilterConnectionField):
        queryset = queryset if hasattr(queryset, "query") else queryset.objects.all()
        return connection_field.unmasked_order_by(SimpleNamespace(user=user or self.reader), queryset, list(terms))

    def test_a_masked_column_is_left_out_whatever_its_writing(self):
        for term in ("email", "-email", "e(mail", "email "):
            with self.subTest(term):
                self.assertEqual(self.order(InteractiveUser, term, "-loginName"), ["-loginName", "pk"])

    def test_a_masked_column_is_left_out_through_any_relation(self):
        for model, term in ((User, "iUser__email"), (MutationLog, "-user__iUser__email"),
                            (Role, "userRoles__user__email"), (RoleRight, "role__userRoles__user__email"),
                            (Location, "parent__healthfacility__phone")):
            with self.subTest(term):
                self.assertEqual(self.order(model, term), ["pk"])

    def test_a_masked_json_key_and_an_object_holding_one_are_left_out(self):
        for term in ("jsonExt__contact", "jsonExt__contact__first", "jsonExt__owner__name", "jsonExt__owner",
                     "jsonExt", "-jsonExt__owner__0__name"):
            with self.subTest(term):
                self.assertEqual(self.order(HealthFacility, term), ["pk"])
                self.assertEqual(self.order(Location, f"healthfacility__{term.lstrip('-')}"), ["pk"])

    def test_a_list_position_is_read_as_one_whatever_its_writing(self):
        for position in ("0", "-1", "+1", "-0", "007", "1_0", "\u0661", "0" * 5000):
            with self.subTest(position=position[:8]):
                self.assertEqual(
                    self.order(HealthFacility, f"jsonExt__owner__{position}__name", f"-jsonExt__{position}"), ["pk"])
                kept = f"jsonExt__owner__{position}__id"
                self.assertEqual(self.order(HealthFacility, kept), [kept, "pk"])
        self.assertTrue(reads_masked_field(HealthFacility, "json_ext__owner__ 1__name"))

    def test_a_key_that_is_no_list_position_stays_a_key(self):
        for key in ("1a", "-a", "1-0", "--1"):
            with self.subTest(key=key):
                kept = f"jsonExt__owner__{key}__name"
                self.assertEqual(self.order(HealthFacility, kept), [kept, "pk"])

    def test_a_term_that_reads_no_mask_orders(self):
        for model, term in ((HealthFacility, "-jsonExt__beds"), (HealthFacility, "jsonExt__owner__id"),
                            (HealthFacility, "location__parent__code"), (MutationLog, "user__iUser"),
                            (MutationLog, "user_id"), (User, "iUser__lastName"), (User, "?")):
            with self.subTest(term):
                self.assertEqual(self.order(model, term), [term, "pk"])

    def test_a_json_field_no_mask_describes_is_left_out(self):
        self.assertEqual(self.order(MutationLog, "jsonExt__email", "status"), ["status", "pk"])
        self.register(mask("MutationLog"))
        self.assertEqual(self.order(MutationLog, "jsonExt__email"), ["pk"])
        self.register(mask("MutationLog", "error"))
        self.assertEqual(self.order(MutationLog, "jsonExt__email"), ["jsonExt__email", "pk"])

    def test_a_name_that_is_no_field_is_left_out(self):
        for term in ("nothing", "email,loginName", "+email", "userRoles__nothing", ""):
            with self.subTest(term):
                self.assertEqual(self.order(InteractiveUser, term), ["pk"])

    def test_an_annotation_is_read_as_the_field_it_is_or_as_the_connection_names_it(self):
        class Aliased(OrderedDjangoFilterConnectionField):
            order_aliases = {"roles": (), "contact": ("last_name", "email"), "label": "last_name"}

        annotated = InteractiveUser.objects.annotate(
            address=F("email"), surname=F("last_name"), roles=Count("user_roles"), contact=F("last_name"),
            label=F("last_name"))
        self.assertEqual(self.order(annotated, "address", "-surname", "roles"), ["-surname", "pk"])
        self.assertEqual(self.order(annotated, "contact", "-label", "roles", connection_field=Aliased),
                         ["-label", "roles", "pk"])

    def test_a_mask_through_a_relation_and_a_masked_foreign_key(self):
        self.register(mask("UserRole", "user.email"), mask("HealthFacility", "location_id", "location.json_ext.gps"))
        self.assertEqual(self.order(Role, "userRoles__user__email", "userRoles__user__phone"),
                         ["userRoles__user__phone", "pk"])
        for term in ("location", "location_id", "location__code"):
            with self.subTest(term):
                self.assertEqual(self.order(HealthFacility, term), ["pk"])
        self.register(mask("HealthFacility", "location.json_ext.gps"), mask("Location", "code"))
        self.assertEqual(self.order(HealthFacility, "location__jsonExt", "location__jsonExt__gps", "location",
                                    "location__jsonExt__zone"), ["location", "location__jsonExt__zone", "pk"])

    def test_a_relation_is_read_as_what_its_model_is_ordered_by(self):
        with mock.patch.object(InteractiveUser._meta, "ordering", ["-email"]):
            self.assertEqual(self.order(User, "iUser", "i_user_id"), ["i_user_id", "pk"])
        with mock.patch.object(InteractiveUser._meta, "ordering", ["login_name"]):
            self.assertEqual(self.order(User, "iUser"), ["iUser", "pk"])

    def test_the_primary_key_is_added_once(self):
        for term in ("id", "-id", "pk"):
            with self.subTest(term):
                self.assertEqual(self.order(User, term), [term])
        self.assertEqual(OrderedDjangoFilterConnectionField.unmasked_order_by(
            SimpleNamespace(user=self.reader), User.objects.all(), "iUser__email"), ["pk"])

    def test_the_terms_left_out_are_logged(self):
        with self.assertLogs("core.schema", "INFO") as logs:
            self.order(InteractiveUser, "-email", "loginName")
        self.assertEqual(logs.records[0].getMessage(), "orderBy ['-email'] of InteractiveUser left out for a user "
                                                       "without the masked-data right")

    def test_nothing_changes_with_the_right_or_while_no_mask_is_enabled(self):
        terms = ["iUser__email", "nothing", "username"]
        self.assertEqual(self.order(User, *terms, user=self.holder), terms)
        self.assertEqual(self.order(User), [])
        for masks in ((), (mask("InteractiveUser", "email", enabled=False),)):
            with self.subTest(masks=len(masks)):
                self.register(*masks)
                self.assertEqual(self.order(User, *terms), terms)

    def test_the_right_is_checked_once_for_each_user_of_a_request(self):
        context = SimpleNamespace(user=self.holder)
        self.assertTrue(may_see_masked_data(context))
        with self.assertNumQueries(0):
            self.assertTrue(may_see_masked_data(context))
        context.user = self.reader
        self.assertFalse(may_see_masked_data(context))


# {list: (its model, a term reading the mask, the column it orders by, a term kept)}
LISTS = {
    "users": (User, "iUser__email", "EmailId", "username"),
    "role": (Role, "userRoles__user__email", "EmailId", "name"),
    "roleRight": (RoleRight, "role__userRoles__user__email", "EmailId", "rightId"),
    "mutationLogs": (MutationLog, "user__iUser__email", "EmailId", "status"),
    "locations": (Location, "healthfacility__phone", "Phone", "code"),
    "locationsAll": (Location, "-parent__healthfacility__phone", "Phone", "code"),
    "healthFacilities": (HealthFacility, "jsonExt__contact", "JsonExt", "code"),
}


class MaskedOrderingListsTest(MaskFixtures, openIMISGraphQLTestCase):
    """The ordered lists of core and location."""

    def setUp(self):
        super().setUp()
        self.build_mask_fixtures()
        village = create_test_village({"name": "Mask order village", "code": "MoV"})
        district = village.parent.parent
        create_test_health_facility("MOHF", district.id)
        for user in (self.reader, self.holder):
            assign_user_districts(user, [district.code])
            MutationLog.objects.create(user=user, json_content="{}")

    def statements(self, user, name, *terms):
        query = f"{{ {name}(first: 5, orderBy: {json.dumps(terms)}) {{ edges {{ node {{ id }} }} }} }}"
        token = BaseTestContext(user=user).get_jwt()
        with CaptureQueriesContext(connection) as queries:
            response = self.query(query, headers={"HTTP_AUTHORIZATION": f"Bearer {token}"})
        self.assertResponseNoErrors(response)
        self.assertTrue(json.loads(response.content)["data"][name]["edges"])
        return [query["sql"] for query in queries]

    def order(self, model, kept, statements):
        """The columns the page of the list is ordered by."""
        column = model._meta.get_field(to_snake_case(kept)).column
        clause, = [sql.rpartition("ORDER BY")[2] for sql in statements
                   if f'FROM "{model._meta.db_table}"' in sql and f'"{column}" ASC' in sql.rpartition("ORDER BY")[2]]
        return clause.split(" LIMIT")[0].strip().split(", ")

    def test_each_list_leaves_the_term_out_for_a_user_without_the_right(self):
        for name, (model, masked, column, kept) in LISTS.items():
            with self.subTest(name):
                self.register()
                self.statements(self.reader, name, masked, kept)
                before = self.statements(self.reader, name, masked, kept)
                ordered = self.order(model, kept, before)
                self.assertIn(column, ordered[0])
                self.register(mask("InteractiveUser", "email"), mask("HealthFacility", "phone", "json_ext.contact"))
                after = self.statements(self.reader, name, masked, kept)
                primary_key = f'"{model._meta.db_table}"."{model._meta.pk.column}" ASC'
                self.assertEqual(self.order(model, kept, after), [ordered[1], primary_key])
                with mock.patch("core.schema.masks_any_field", return_value=False):
                    masked_only = self.statements(self.reader, name, masked, kept)
                self.assertEqual(self.order(model, kept, masked_only), ordered)
                self.assertEqual(len(after), len(masked_only))
                self.assertEqual(
                    self.order(model, kept, self.statements(self.holder, name, masked, kept)), ordered)

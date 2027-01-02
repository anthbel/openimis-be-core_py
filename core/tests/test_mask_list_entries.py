"""A mask path that reaches a list masks each of its entries, and a masked list is masked entry by entry."""
from types import SimpleNamespace

from django.test import SimpleTestCase

from core.data_masking import DataMaskAbs

MASK = DataMaskAbs().anonymize("")


class PathMask(DataMaskAbs):
    masking_model = "MaskListEntries"
    masking_enabled = True

    def __init__(self, *fields):
        self.anon_fields = list(fields)


class MaskListEntriesTest(SimpleTestCase):
    def masked(self, json_ext, *fields):
        return PathMask(*fields).apply_mask(SimpleNamespace(json_ext=json_ext)).json_ext

    def test_a_key_of_each_entry_is_masked_and_its_other_keys_stay(self):
        contacts = [{"name": "A", "phone": "70000001"}, {"name": "B"}, "note", None, {"phone": "70000002"}]
        self.assertEqual(
            self.masked({"contacts": contacts, "phone": "70000003"}, "json_ext.contacts.phone"),
            {"contacts": [{"name": "A", "phone": MASK}, {"name": "B"}, "note", None, {"phone": MASK}],
             "phone": "70000003"})

    def test_lists_are_crossed_at_any_depth(self):
        households = [{"members": [[{"id": {"number": "N-1"}}], {"id": {"number": "N-2"}}]}]
        self.assertEqual(
            self.masked({"households": households}, "json_ext.households.members.id.number"),
            {"households": [{"members": [[{"id": {"number": MASK}}], {"id": {"number": MASK}}]}]})

    def test_a_json_field_holding_a_list_is_masked(self):
        self.assertEqual(self.masked([{"phone": "70000001"}], "json_ext.phone"), [{"phone": MASK}])

    def test_a_relation_is_followed_to_a_list(self):
        row = SimpleNamespace(person=SimpleNamespace(json_ext={"contacts": [{"phone": "70000001"}]}))
        PathMask("person.json_ext.contacts.phone").apply_mask(row)
        self.assertEqual(row.person.json_ext, {"contacts": [{"phone": MASK}]})

    def test_a_masked_list_is_masked_entry_by_entry(self):
        phones = ["70000001", 70000002, {"home": ["70000003"]}, None]
        self.assertEqual(
            self.masked({"phones": phones}, "json_ext.phones"), {"phones": [MASK, 0, {"home": [MASK]}, None]})

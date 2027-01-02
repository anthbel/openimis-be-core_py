import re

from django.core.exceptions import FieldDoesNotExist
from django.db.models import JSONField
from django.db.models.constants import LOOKUP_SEP
from django.db.models.expressions import Col

from core.data_masking.masking_class_registry_point import MaskingClassRegistryPoint
from core.data_masking.masking_class_storage import MaskingClassStorage

JSON_EXT = "json_ext"
# A name of a JSON path that the database reads as a position in a list: 0, -1, +1, 007, 1_0.
LIST_POSITION = re.compile(r"\s*[+-]?\d+(_\d+)*\s*")


def masks_any_field():
    """Whether a registered mask is enabled."""
    return any(_enabled(entry["class_reference"]) for entry in MaskingClassRegistryPoint.REGISTERED_MASKING_CLASS)


def orders_by_masked_field(queryset, lookup, aliases=None):
    """Whether ordering ``queryset`` by ``lookup`` (a model lookup, without its ``-``) may tell a masked value.

    ``aliases`` maps an annotation to the lookup, or tuple of lookups, it is computed from; an empty tuple reads
    no stored field. An annotation that is a plain field is read as that field, any other counts as masked.
    """
    if aliases and lookup in aliases:
        read = aliases[lookup]
        return any(reads_masked_field(queryset.model, path) for path in ([read] if isinstance(read, str) else read))
    annotation = queryset.query.annotations.get(lookup)
    if isinstance(annotation, Col):
        return reads_masked_field(annotation.target.model, annotation.target.name)
    return annotation is not None or reads_masked_field(queryset.model, lookup)


def reads_masked_field(model, lookup):
    """Whether the ``__`` lookup ``lookup`` from ``model`` reads, through any relation, a field the registered mask
    of a model it crosses masks: a column, a JSON key or an object holding one (``json_ext.<key>``), or a path
    through a relation (``group.code``).

    So do a JSON field no mask describes, which may copy masked values, and a name that is no field. A lookup
    ending on a relation also reads what the related model is ordered by.
    """
    names = lookup.split(LOOKUP_SEP)
    path, models, field = _resolve(model, names)
    if field is None:
        return True
    in_json = isinstance(field, JSONField)
    for index, crossed in enumerate(models):
        read = path[index:]
        for masked in _masked_paths(crossed):
            if read[:len(masked)] == masked or in_json and masked[:len(read)] == read:
                return True
    if in_json:
        return not _describes(models[-1], field)
    if field.is_relation and names[-1] not in ("pk", getattr(field, "attname", None)):
        return any(not isinstance(term, str) or reads_masked_field(field.related_model, term.lstrip("-"))
                   for term in field.related_model._meta.ordering)
    return False


def _enabled(mask):
    return bool(getattr(mask, "masking_enabled", False))


def _masked_paths(model):
    """The fields the enabled mask of ``model`` names, each as the list of names ``_resolve`` gives."""
    mask = MaskingClassStorage.get_masking_class(model.__name__)
    if mask is None or not _enabled(mask):
        return []
    return [_resolve(model, field.split("."))[0] for field in mask.anon_fields or []]


def _describes(model, json_field):
    """Whether the mask of ``model`` tells which keys of ``json_field`` are masked: it names one of them, or the
    field is ``json_ext`` and the mask, unless it is off, names the fields it masks."""
    mask = MaskingClassStorage.get_masking_class(model.__name__)
    if mask is None:
        return False
    paths = _masked_paths(model)
    if any(path[0] == json_field.name for path in paths):
        return True
    return json_field.name == JSON_EXT and (bool(paths) or not _enabled(mask))


def _resolve(model, names):
    """The path ``names`` read from ``model``: its names, a foreign key under its field name and without the list
    positions of a JSON path; the models it crosses, one per name; and the field it reaches, None when a name is no
    field."""
    path, models, field = list(names), [], None
    for index, name in enumerate(names):
        field = _field(model, name)
        if field is None:
            break
        path[index] = field.name
        models.append(model)
        if isinstance(field, JSONField):
            keys = [key for key in path[index + 1:] if not LIST_POSITION.fullmatch(key)]
            return path[:index + 1] + keys, models, field
        if not field.is_relation:
            break
        model = field.related_model
    return path, models, field


def _field(model, name):
    try:
        field = model._meta.pk if name == "pk" else model._meta.get_field(name)
    except FieldDoesNotExist:
        return None
    return None if field.is_relation and field.related_model is None else field

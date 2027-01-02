from functools import wraps

from core.apps import CoreConfig
from core.data_masking import MaskingClassStorage


def may_see_masked_data(context):
    """Whether the user of the request ``context`` holds the masked-data right, checked once per request and user."""
    user, held = vars(context).get("_masked_data_right", (None, False))
    if user is not context.user:
        held = context.user.has_perms(CoreConfig.gql_query_enable_viewing_masked_data_perms)
        context._masked_data_right = (context.user, held)
    return held


def anonymize_gql():
    def decorator(func):
        @wraps(func)
        def wrapper(*args, **kwargs):
            result = func(*args, **kwargs)
            queryset = result.iterable
            model = queryset.model
            edges = result.edges
            if not may_see_masked_data(kwargs.get("context")):
                if model:
                    masking_class = MaskingClassStorage.get_masking_class(
                        model.__name__
                    )
                    if masking_class:
                        masking_enabled = masking_class.masking_enabled
                        if masking_enabled:
                            for edge in edges:
                                masking_class.apply_mask(edge.node)
            return result

        return wrapper

    return decorator

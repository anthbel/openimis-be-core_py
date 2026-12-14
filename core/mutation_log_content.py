import json

# What the mutation log keeps of a mutation's input once it no longer has to
# replay it: the client's identification of the mutation and the identifier of
# the record it targets. Every other input value is dropped, whatever its key,
# since free structures such as `json_ext` cannot be classified by key name.
KEPT_KEYS = ("client_mutation_id", "client_mutation_label", "uuid", "id")


def tracking_content(value):
    """The subset of a mutation input (a dict) the mutation log keeps.

    Only scalar identifiers are kept under `KEPT_KEYS`; anything that is not a
    dict yields an empty dict.
    """
    if not isinstance(value, dict):
        return {}
    return {
        key: value[key]
        for key in KEPT_KEYS
        if isinstance(value.get(key), (str, int)) and not isinstance(value.get(key), bool)
    }


def tracking_json(text):
    """`tracking_content` applied to serialised content, returned serialised.

    Text that is not JSON yields an empty JSON object.
    """
    try:
        parsed = json.loads(text) if text else None
    except (ValueError, TypeError):
        parsed = None
    return json.dumps(tracking_content(parsed))

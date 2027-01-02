from calendar import timegm

import jwt
from graphql_jwt.settings import jwt_settings
from graphql_jwt.signals import token_issued
from django.apps import apps
from django.utils import timezone
from django.utils.crypto import salted_hmac
from django.dispatch import receiver
import logging
import uuid
from datetime import datetime

logger = logging.getLogger(__file__)


@receiver(token_issued)
def on_token_issued(sender, request, user, **kwargs):
    # Store the date on which the user got the auth token
    if user.i_user:
        user.i_user.last_login = timezone.now()
        user.i_user.save(update_fields=["last_login", "version"])


def jwt_encode_user_key(payload, context=None):
    payload["jti"] = str(uuid.uuid4())
    payload["nbf"] = timegm(datetime.utcnow().utctimetuple())

    token = jwt.encode(
        payload,
        get_jwt_key(encode=True, context=context, payload=payload),
        algorithm=jwt_settings.JWT_ALGORITHM,
    )
    # JWT module after 1.7 does the encoding, introducing some conflicts in graphql-jwt, let's support both
    if isinstance(token, bytes):
        token = token.decode("utf-8")
    return token


def jwt_decode_user_key(token, context=None):
    # First decode the token without validating it, so we can extract the username
    not_validated = jwt.decode(
        token,
        get_jwt_key(encode=False),
        options={
            "verify_exp": jwt_settings.JWT_VERIFY_EXPIRATION,
            "verify_aud": jwt_settings.JWT_AUDIENCE is not None,
            "verify_signature": False,
        },
        leeway=jwt_settings.JWT_LEEWAY,
        audience=jwt_settings.JWT_AUDIENCE,
        issuer=jwt_settings.JWT_ISSUER,
        algorithms=[jwt_settings.JWT_ALGORITHM],
    )
    user_key = get_user_key(not_validated)
    payload = jwt.decode(
        token,
        user_key or get_jwt_key(encode=False),
        options={
            "verify_exp": jwt_settings.JWT_VERIFY_EXPIRATION,
            "verify_aud": jwt_settings.JWT_AUDIENCE is not None,
            "verify_signature": jwt_settings.JWT_VERIFY,
        },
        leeway=jwt_settings.JWT_LEEWAY,
        audience=jwt_settings.JWT_AUDIENCE,
        issuer=jwt_settings.JWT_ISSUER,
        algorithms=[jwt_settings.JWT_ALGORITHM],
    )
    if context is not None:
        # A token this request renews is signed with the key its former token was checked with.
        context.checked_user_keys = {
            **getattr(context, "checked_user_keys", {}), payload.get("username"): user_key,
        }
    return payload


def get_jwt_key(encode=True, context=None, payload=None):
    user_key = get_user_key(payload, context) if payload else None
    if user_key:
        return user_key

    if encode:
        return (
            getattr(jwt_settings, "JWT_PRIVATE_KEY", None)
            or jwt_settings.JWT_SECRET_KEY
        )
    else:
        return (
            getattr(jwt_settings, "JWT_PUBLIC_KEY", None) or jwt_settings.JWT_SECRET_KEY
        )


def get_user_key(payload, context=None):
    """The key of the user a token names, None when the shared key signs that user's tokens.

    With a request, it is the key that request has read, whatever is stored since.
    """
    username = payload.get("username")
    if not username:
        return None
    user = getattr(context, "user", None)
    if getattr(user, "username", None) != username:
        checked = getattr(context, "checked_user_keys", None)
        if checked and username in checked:
            return checked[username]
        user_class = apps.get_model("core", "User")
        # no .only() here: it clones the queryset and drops the result cache
        # that CachedManager.filter() just populated, forcing a round trip
        user = user_class.objects.filter(
            username=username,
            *user_class.filter_validity()
        ).first()
    return None if user is None else key_of(user)


def key_of(user):
    """The key that signs one user's tokens. It changes with the password, so an earlier token is refused."""
    if user.i_user:
        return user.i_user.private_key
    if user.t_user:
        return salted_hmac(
            "core.jwt.get_user_key", user.t_user.password, secret=jwt_settings.JWT_SECRET_KEY, algorithm="sha256"
        ).hexdigest()
    return None

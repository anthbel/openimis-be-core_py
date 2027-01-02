import logging
import time
from contextlib import suppress
from gettext import gettext as _
from smtplib import SMTPDataError, SMTPRecipientsRefused

from django.apps import apps
from django.conf import settings
from django.contrib.auth.tokens import default_token_generator
from django.core.cache import caches
from django.core.exceptions import ValidationError
from django.core.mail import send_mail
from django.middleware.csrf import rotate_token
from django.template import loader
from django.utils.http import urlencode
from core.cache_control import cache_delete, invalidate_user_rights
from core.apps import CoreConfig
from core.models.user import User, InteractiveUser, Officer, UserRole, UserManager
from core.services.roleServices import check_account_manageable, check_roles_grantable
from core.utils import get_original_user
from core.validation.obligatoryFieldValidation import (
    validate_payload_for_obligatory_fields,
)
from django.contrib.auth import SESSION_KEY, authenticate, login, update_session_auth_hash
from django_ratelimit.core import get_usage
from graphql_jwt.settings import jwt_settings
from graphql_jwt.shortcuts import get_token
from graphql_jwt.utils import get_http_authorization
from rest_framework.exceptions import AuthenticationFailed, ParseError
from django.db.models import Q

logger = logging.getLogger(__file__)


def create_or_update_interactive_user(user_id, data, user_maker, connected):
    admin = User.objects.filter(i_user_id=1).first()
    if not admin:
        User.objects.create(username="Admin", i_user_id=1)
    i_fields = {
        "username": "login_name",
        "other_names": "other_names",
        "last_name": "last_name",
        "phone": "phone",
        "email": "email",
        "language": "language_id",
        "health_facility_id": "health_facility_id",

    }
    data_subset = {v: data.get(k) for k, v in i_fields.items()}
    data_subset["is_associated"] = connected
    has_default_rows_per_page = "default_rows_per_page" in data
    default_rows_per_page = data.get("default_rows_per_page", None)
    if user_id:
        # TODO we might want to update a user that has been deleted. Use Legacy ID ?
        i_user = InteractiveUser.objects.filter(
            validity_to__isnull=True, user__id=user_id
        ).first()
        if i_user.validity_to is not None and i_user.validity_to:
            raise ValidationError(_("core.user.edit_historical_data_error"))
    else:
        i_user = InteractiveUser.objects.filter(
            validity_to__isnull=True, login_name=data_subset["login_name"]
        ).first()
    if i_user:
        check_account_manageable(user_maker, i_user=i_user)
    check_roles_grantable(user_maker, data.get("roles") or [], i_user)
    if i_user:
        if "password" in data:
            i_user.check_password_known_to(get_original_user() or user_maker)
        i_user.save_history()
        [setattr(i_user, k, v) for k, v in data_subset.items()]
        if "password" in data:
            i_user.set_password(data["password"])
        created = False
    else:
        i_user = InteractiveUser(**data_subset)
        if "password" in data:
            i_user.set_password(data["password"])
        else:
            # No password provided for creation, will have to be set later.
            i_user.stored_password = CoreConfig.locked_user_password_hash
        created = True
    if has_default_rows_per_page:
        json_ext = i_user.json_ext if isinstance(i_user.json_ext, dict) else {}
        json_ext["default_rows_per_page"] = default_rows_per_page
        i_user.json_ext = json_ext

    # silent: roles, districts and officer villages live in other tables, so a
    # mutation that only changes those leaves the interactive user untouched
    i_user.save(silent=True)
    create_or_update_user_roles(i_user, data.get("roles", []), user_maker.id_for_audit)
    if "districts" in data:
        create_or_update_user_districts(
            i_user, data["districts"], user_maker.id_for_audit
        )
    cache_delete("cs_InteractiveUserSerializer_" + str(i_user.id))
    return i_user, created


def create_or_update_user_roles(i_user, role_ids, audit_user_id):
    import datetime

    now = datetime.datetime.now()
    UserRole.objects.filter(user=i_user, validity_to__isnull=True).update(
        validity_to=now
    )
    for role_id in role_ids:
        UserRole.objects.create(
            user=i_user, role_id=role_id, audit_user_id=audit_user_id
        )
    invalidate_user_rights(i_user.id)
    cache_delete("cs_InteractiveUserSerializer_" + str(i_user.id))


# TODO move to location module ?
def create_or_update_user_districts(i_user, district_ids, audit_user_id):
    # To avoid a static dependency from Core to Location, we'll dynamically load this class
    user_district_class = apps.get_model("location", "UserDistrict")
    import datetime

    now = datetime.datetime.now()
    user_district_class.objects.filter(user=i_user, validity_to__isnull=True).update(
        validity_to=now
    )
    for district_id in district_ids:
        user_district_class.objects.update_or_create(
            user=i_user,
            location_id=district_id,
            defaults={"validity_to": None, "audit_user_id": audit_user_id},
        )
    cache_delete("q_allowed_locations_" + str(i_user.id))


def create_or_update_officer_villages(officer, village_ids, audit_user_id):
    # To avoid a static dependency from Core to Location, we'll dynamically load this class
    officer_village_class = apps.get_model("location", "OfficerVillage")
    import datetime

    now = datetime.datetime.now()
    officer_village_class.objects.filter(
        officer=officer, validity_to__isnull=True
    ).update(validity_to=now)
    for village_id in village_ids:
        officer_village_class.objects.update_or_create(
            officer=officer,
            location_id=village_id,
            defaults={"validity_to": None, "audit_user_id": audit_user_id},
        )


@validate_payload_for_obligatory_fields(CoreConfig.fields_controls_eo, "data")
def create_or_update_officer(user_id, data, audit_user_id, connected):
    officer_fields = {
        "username": "code",
        "other_names": "other_names",
        "last_name": "last_name",
        "phone": "phone",
        "email": "email",
        "birth_date": "dob",
        "address": "address",
        "works_to": "works_to",
        "location_id": "location_id",
        # TODO veo_code, last_name, other_names, dob, phone
        "substitution_officer_id": "substitution_officer_id",
        "phone_communication": "phone_communication",
    }
    data_subset = {v: data.get(k) for k, v in officer_fields.items()}
    data_subset["audit_user_id"] = audit_user_id
    data_subset["has_login"] = connected
    if user_id:
        # TODO we might want to update a user that has been deleted. Use Legacy ID ?
        officer = Officer.objects.filter(
            validity_to__isnull=True, user__id=user_id
        ).first()
        if officer is not None and officer.validity_to is not None:
            raise ValidationError(_("core.user.edit_historical_data_error"))
    else:
        officer = Officer.objects.filter(
            code=data_subset["code"], validity_to__isnull=True
        ).first()

    if officer:
        officer.save_history()
        [setattr(officer, k, v) for k, v in data_subset.items()]
        created = False
    else:
        officer = Officer(**data_subset)
        created = True

    officer.save()
    if data.get("village_ids"):
        create_or_update_officer_villages(
            officer, data["village_ids"], data_subset["audit_user_id"]
        )
    return officer, created


def create_or_update_claim_admin(user_id, data, audit_user_id, connected):
    ca_fields = {
        "username": "code",
        "other_names": "other_names",
        "last_name": "last_name",
        "phone": "phone",
        "email": "email_id",
        "birth_date": "dob",
        "health_facility_id": "health_facility_id",
    }
    data_subset = {v: data.get(k) for k, v in ca_fields.items()}
    data_subset["audit_user_id"] = audit_user_id
    data_subset["has_login"] = connected
    # Since ClaimAdmin is not in the core module, we have to dynamically load it.
    # If the Claim module is not loaded and someone requests a ClaimAdmin, this will raise an Exception
    claim_admin_class = apps.get_model("core", "ClaimAdmin")
    if user_id:
        # TODO we might want to update a user that has been deleted. Use Legacy ID ?
        claim_admin = claim_admin_class.objects.filter(
            validity_to__isnull=True, user__id=user_id
        ).first()
        if claim_admin is not None and claim_admin.validity_to is not None:
            raise ValidationError(_("core.user.edit_historical_data_error"))
    else:
        claim_admin = claim_admin_class.objects.filter(
            code=data_subset["code"], validity_to__isnull=True
        ).first()

    if claim_admin:
        claim_admin.save_history()
        [setattr(claim_admin, k, v) for k, v in data_subset.items()]
        created = False
    else:
        claim_admin = claim_admin_class(**data_subset)
        created = True

    # TODO update municipalities, regions
    claim_admin.save()
    return claim_admin, created


def create_or_update_core_user(
    user_uuid, username, i_user=None, t_user=None, officer=None, claim_admin=None, silent=False,
    is_superuser=None
):
    """Create or update the core User row that ties the components together.

    It used to take a `user` argument, which callers passed the *acting* user.
    Every branch below overwrote it before it was read, so it never did
    anything - and `user.username = username` a few lines down means that if
    those branches were ever reordered it would have renamed the caller.
    """
    if user_uuid:
        # This intentionally fails if the provided uuid doesn't exist as we don't want clients to set it
        user = User.objects.get(id=user_uuid)
        # There is no history to save for User
        created = False
    elif username:
        user = User.objects.filter(username=username).first()
        created = False
    else:
        user = None
        created = False
    if not user:
        user = User(username=username)
        created = True
    if username:
        user.username = username
    if i_user:
        user.i_user = i_user
    if t_user:
        user.t_user = t_user
    if officer:
        user.officer = officer
    if claim_admin:
        user.claim_admin = claim_admin
    if is_superuser is not None:
        user.is_superuser = is_superuser
    user.save(silent=silent)
    if is_superuser is not None and user.i_user_id:
        # is_superuser feeds InteractiveUser.rights, which is cached per user
        invalidate_user_rights(user.i_user_id)
        cache_delete("cs_InteractiveUserSerializer_" + str(user.i_user_id))
    return user, created


def change_user_password(
    logged_user, username_to_update=None, old_password=None, new_password=None
):
    if username_to_update and username_to_update != logged_user.username:
        if not logged_user.has_perms(CoreConfig.gql_mutation_update_users_perms):
            raise AuthenticationFailed("unauthorized")
        user_to_update = User.objects.get(username=username_to_update)
        check_account_manageable(logged_user, user=user_to_update)
    else:
        user_to_update = logged_user
        old_password_match = old_password and user_to_update.check_password(
            old_password
        )
        if not (
            old_password_match
            or user_to_update.stored_password == CoreConfig.locked_user_password_hash
        ):
            raise ValidationError(_("core.wrong_old_password"))

    user_to_update.set_password(new_password)
    user_to_update.save()


def keep_signed_in(request, user):
    """Renew the session and the token cookie a user's own password change was made with.

    A session or a token cookie that names another user is left as it is.
    """
    if getattr(request, "session", {}).get(SESSION_KEY) == str(user.pk):
        update_session_auth_hash(request, user)
    token = get_http_authorization(request)
    if (
        token is not None
        and token == request.COOKIES.get(jwt_settings.JWT_COOKIE_NAME)
        and get_original_user() is None
    ):
        request.jwt_token = get_token(user, request)


def set_user_password(request, username, token, password):
    user = User.objects.get(username=username)
    if default_token_generator.check_token(user, token):
        user.set_password(password)
        user.save()
    else:
        raise ValidationError("Invalid Token")


def _try_auto_provision(username, password):
    user, provisioned = UserManager().auto_provision_user(username=username)
    if provisioned:
        logger.debug(f"User {username} was automatically provisioned")
    if user and user.i_user.check_password(password):
        return user
    return None


def _drop_former_session(request):
    """Ends the session the browser comes with, whoever it belongs to, and its CSRF secret."""
    request.session.flush()
    if "CSRF_COOKIE" in request.META:
        rotate_token(request)


def user_authentication(request, username, password):
    if not username or not password:
        raise ParseError(_("Missing username or password"))

    user = authenticate(request, username=username, password=password)
    if not user and not User.objects.filter(username__iexact=username).exists():
        user = _try_auto_provision(username, password)

    if not user:
        logger.debug(f"Authentication failed for username: {username}")
        raise AuthenticationFailed("INCORRECT_CREDENTIALS")

    if hasattr(request, "session"):
        _drop_former_session(request)
    if getattr(user, "is_staff", False) and hasattr(request, "session"):
        from django.conf import settings
        backend = next(
            (
                b
                for b in settings.AUTHENTICATION_BACKENDS
                if b.endswith("ModelBackend")
            ),
            settings.AUTHENTICATION_BACKENDS[-1],
        )
        login(request, user, backend=backend)
    return user


def check_user_unique_email(user_email):
    if InteractiveUser.objects.filter(
        email=user_email, validity_to__isnull=True
    ).exists():
        return [{"message": "User email %s already exists" % user_email}]
    return []


# Reset mails one account is sent in one clock hour.
PASSWORD_RESET_MAILS_PER_HOUR = 3
# Resets one caller may ask for. A project may count windows of two minutes or less in each process apart.
PASSWORD_RESETS_PER_CALLER = "30/5m"
# A mail that fails after this many seconds has waited for a silent server: no reset mail is tried during the pause.
MAIL_SERVER_SILENCE = 3
MAIL_SERVER_PAUSE = 180
_MAIL_SERVER_PAUSED = "core.password_reset_mail:paused"
# The server answered and refused this mail alone, however long it took: the mails of others go on, and the
# mail stays counted against its account.
_MAIL_REFUSED = (SMTPRecipientsRefused, SMTPDataError)


def _rate_limit_cache():
    return caches[getattr(settings, "RATELIMIT_USE_CACHE", "default")]


def accepts_password_reset(request, username):
    """Whether a reset is worth a look at the account: a name an account can have, from a caller within the limit.

    Nothing here reads the account. Once a caller is over the limit, the other resets of the same
    document are refused without a count.
    """
    if len(username) > InteractiveUser._meta.get_field("email").max_length:
        return False
    if getattr(request, "_password_resets_used_up", False):
        return False
    usage = get_usage(
        request, group="core.password_reset", key=getattr(settings, "RATELIMIT_KEY", "ip"),
        rate=PASSWORD_RESETS_PER_CALLER, increment=True,
    )
    if not usage or not usage["should_limit"]:
        return True
    request._password_resets_used_up = True
    if usage["count"] == usage["limit"] + 1:
        logger.warning("Password resets of one caller over %s: no mail for the next ones", PASSWORD_RESETS_PER_CALLER)
    return False


def _count_password_reset_mail(user):
    """Counts a reset mail against the account before it is sent, in the cache of the rate limits.

    Returns the key holding the count, or None when the hour's number is used up.
    A mail that is not sent is taken off the count with `_uncount_password_reset_mail`, unless the server refused it.
    """
    key = f"core.password_reset_mail:{user.pk}:{int(time.time()) // 3600}"
    cache = _rate_limit_cache()
    cache.add(key, 0, 3600)
    with suppress(ValueError):  # a cache that keeps nothing holds no count
        if cache.incr(key) > PASSWORD_RESET_MAILS_PER_HOUR:
            cache.decr(key)
            return None
    return key


def _uncount_password_reset_mail(key):
    with suppress(ValueError):
        _rate_limit_cache().decr(key)


def _password_reset_mail_sender():
    # Django gives DEFAULT_FROM_EMAIL a value of its own: only one the project sets counts.
    if settings.is_overridden("DEFAULT_FROM_EMAIL") and settings.DEFAULT_FROM_EMAIL:
        return settings.DEFAULT_FROM_EMAIL
    return settings.EMAIL_HOST_USER


def reset_user_password(request, username):
    user = User.objects.filter(
        Q(username=username) | Q(i_user__email=username),
        *User.filter_validity(),
        *InteractiveUser.filter_validity(prefix="i_user__"),
    ).first()
    # we don't want to inform is a username was not found
    if not user:
        return None

    if _rate_limit_cache().get(_MAIL_SERVER_PAUSED):
        logger.error("Password reset mail not sent to user %s: the mail server was silent a moment ago", user)
        return None

    count_key = _count_password_reset_mail(user)
    if count_key is None:
        logger.warning("Password reset mail limit reached for user %s", user)
        return None

    try:
        user.clear_refresh_tokens()

        if not user.email:
            raise ValidationError(
                f"User {username} cannot reset password because he has no email address"
            )

        token = default_token_generator.make_token(user)
        params = urlencode({"token": token})
        reset_url = f"{settings.FRONTEND_URL}/set_password?{params}"
        message = loader.render_to_string(
            CoreConfig.password_reset_template,
            {
                "reset_url": reset_url,
                "user": user,
            },
        )
        started = time.monotonic()
        try:
            email_to_send = send_mail(
                subject="[OpenIMIS] Reset Password",
                message=message,
                from_email=_password_reset_mail_sender(),
                recipient_list=[user.email],
                fail_silently=False,
            )
        except _MAIL_REFUSED:
            raise
        except Exception:
            if time.monotonic() - started >= MAIL_SERVER_SILENCE:
                _rate_limit_cache().set(_MAIL_SERVER_PAUSED, 1, MAIL_SERVER_PAUSE)
            raise
        # The log records the user and the sending; the link is in the message only.
        logger.info("Password reset message sent to user %s", user)
        return email_to_send
    except Exception as exc:
        if not isinstance(exc, _MAIL_REFUSED):
            _uncount_password_reset_mail(count_key)
        logger.error("Password reset mail not sent to user %s: %s", user, type(exc).__name__)
        raise

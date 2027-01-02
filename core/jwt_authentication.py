from rest_framework.authentication import BaseAuthentication
from rest_framework.exceptions import Throttled
from rest_framework.permissions import SAFE_METHODS
from rest_framework import exceptions
from graphql import GraphQLError
from graphql_jwt.utils import get_credentials
from graphql_jwt.exceptions import JSONWebTokenError
from graphql_jwt.backends import JSONWebTokenBackend as BaseJSONWebTokenBackend
from graphql_jwt.shortcuts import get_user_by_token
from core.apps import CoreConfig
from core.csrf import require_own_page
from core.gql_errors import CsrfTokenInvalid
from core.jwt import key_of
from core.utils import ImpersonationDenied, handle_impersonation, is_production_mode
from django.conf import settings
from django.utils.translation import gettext as _
from django_ratelimit.core import is_ratelimited

from datetime import date
import jwt
import logging

logger = logging.getLogger(__file__)


class JWTAuthentication(BaseAuthentication):
    """
    class to obtain token from header if it is provided
    and verify if this is correct/valid token
    """

    def authenticate(self, request):
        self.check_rate_limit(request)
        token = get_credentials(request)
        if token:
            # Do not pass context to avoid to try to get user from request to get his private key.
            try:
                user = get_user_by_token(token)
            except (jwt.PyJWTError, JSONWebTokenError) as exc:
                raise exceptions.AuthenticationFailed("INCORRECT_CREDENTIALS") from exc
            except Exception as exc:
                raise exceptions.AuthenticationFailed(str(exc)) from exc
            else:
                if CoreConfig.is_valid_health_facility_contract_required:
                    if not (
                        hasattr(user, "health_facility")
                        and hasattr(user.health_facility, "contract_end_date")
                        and user.health_facility.contract_end_date > date.today()
                    ):
                        raise exceptions.AuthenticationFailed("HF_CONTRACT_INVALID")
            self.enforce_csrf(request)
            # Sets the current/original user thread locals and applies the
            # X-Impersonate-User header when this instance allows it.
            return handle_impersonation(request, user), None

    def enforce_csrf(self, request):
        """A change made with the token cookie comes from a page of this site. Reading asks for nothing."""
        if request.method in SAFE_METHODS:
            return
        try:
            require_own_page(request)
        except CsrfTokenInvalid as exc:
            raise exceptions.PermissionDenied(f"CSRF Failed: {exc}") from exc

    @staticmethod
    def check_rate_limit(request) -> None:
        group = settings.RATELIMIT_GROUP
        key = settings.RATELIMIT_KEY
        rate = settings.RATELIMIT_RATE

        if is_production_mode() and is_ratelimited(
            request=request,
            group=group,
            fn=None,
            key=key,
            rate=rate,
            method=is_ratelimited.ALL,
            increment=True,
        ):
            raise Throttled(detail="Rate limit exceeded")


class JSONWebTokenBackend(BaseJSONWebTokenBackend):
    """graphql_jwt backend that additionally resolves impersonation.

    A token answers for a request, never for a password: a sign-in with a user name
    and a password is left to the backends that check the password.

    Authentication itself keeps raising whatever graphql_jwt raises.
    """

    def authenticate(self, request=None, **kwargs):
        if "password" in kwargs:
            return None
        user = super().authenticate(request=request, **kwargs)
        if user is None or request is None:
            # No credentials, or a login request that carries no request context.
            return None
        if key_of(user) != request.checked_user_keys.get(user.username):
            # the password has changed since the token was checked
            raise JSONWebTokenError(_("Error decoding signature"))
        try:
            return handle_impersonation(request, user)
        except ImpersonationDenied as exc:
            # Django's authenticate() swallows PermissionDenied -- it stops the
            # backend chain and returns None -- which would silently drop the
            # refusal. GraphQLError propagates, and its message is what the
            # frontend matches on to stop impersonating.
            raise GraphQLError(str(exc), extensions={"code": "FORBIDDEN"}) from exc

"""Which requests prove that a page of this site has sent them.

A browser adds its cookies to a request whichever site the page comes from. A token in the
Authorization header is added by the client itself, so a request that carries one needs no proof.
"""

from django.conf import settings
from django.contrib.auth import SESSION_KEY
from django.middleware.csrf import CsrfViewMiddleware
from graphql_jwt.settings import jwt_settings

from core.gql_errors import CsrfTokenInvalid


def check_csrf_token(request):
    """Refuses a request without the CSRF token of its session, which `getCsrfToken` gives."""
    user_agent = request.headers.get("User-Agent", "")
    mode = str(getattr(settings, "MODE", "")).lower()
    is_testing = getattr(settings, "IS_TESTING", False)
    if not (mode == 'dev' or is_testing or any(
        bypass in user_agent
        for bypass in getattr(settings, "USER_AGENT_CSRF_BYPASS", [])
    )):
        # A session that is new or has expired holds no token.
        session_csrf = (getattr(request, "session", None) or {}).get("csrftoken")
        request_csrf = request.META.get("HTTP_X_CSRFTOKEN")
        if not session_csrf or not request_csrf or session_csrf != request_csrf:
            raise CsrfTokenInvalid("CSRF token missing or incorrect.")


def authenticated_by_cookie(request):
    """Whether a cookie names the user: a token or a session, with no token in the header."""
    header = request.META.get(jwt_settings.JWT_AUTH_HEADER_NAME, "").split()
    if len(header) == 2 and header[0].lower() == jwt_settings.JWT_AUTH_HEADER_PREFIX.lower():
        return False
    return (
        jwt_settings.JWT_COOKIE_NAME in request.COOKIES
        or jwt_settings.JWT_REFRESH_TOKEN_COOKIE_NAME in request.COOKIES
        or SESSION_KEY in (getattr(request, "session", None) or ())
    )


def sent_by_own_page(request):
    """Whether the browser names this site as the origin of the request.

    Browsers send Origin with every request that is not a GET or a HEAD, and a page cannot set it.
    """
    origin = request.META.get("HTTP_ORIGIN")
    if not origin or (request.is_secure() and not origin.startswith("https://")):
        return False
    return CsrfViewMiddleware(lambda request: None)._origin_verified(request)


def require_csrf_token(request):
    """For an operation every page sends with the CSRF token."""
    if authenticated_by_cookie(request):
        check_csrf_token(request)


def require_own_page(request):
    """For what pages also send without the CSRF token: file uploads, and the sign-out of an ended session."""
    if authenticated_by_cookie(request) and not sent_by_own_page(request):
        check_csrf_token(request)

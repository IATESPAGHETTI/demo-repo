"""Authentication middleware for the demo service.

Validates the bearer token on every incoming request and attaches the
resolved user to the request context. Used by services/api/routes.py.
"""
import time

# In a real system this would be looked up from a database or cache.
_VALID_TOKENS = {
    "tok_admin_123": {"user_id": "u1", "role": "admin"},
    "tok_user_456": {"user_id": "u2", "role": "user"},
}


class AuthError(Exception):
    def __init__(self, message, status_code=401):
        super().__init__(message)
        self.status_code = status_code


def authenticate(request):
    """Validate the Authorization header and return the user context.

    Raises AuthError if the token is missing or invalid.
    """
    header = request.headers.get("Authorization", "")
    if not header.startswith("Bearer "):
        raise AuthError("Missing bearer token")

    token = header.split(" ", 1)[1]
    user = _VALID_TOKENS.get(token)
    if user is None:
        raise AuthError("Invalid token")

    request.context["user"] = user
    request.context["authenticated_at"] = time.time()
    return user


def require_role(role):
    """Decorator factory: require a specific role for a route handler."""

    def decorator(handler):
        def wrapped(request, *args, **kwargs):
            user = authenticate(request)
            if user["role"] != role and user["role"] != "admin":
                raise AuthError("Forbidden", status_code=403)
            return handler(request, *args, **kwargs)

        return wrapped

    return decorator

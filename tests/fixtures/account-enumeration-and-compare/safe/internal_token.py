import hmac
import os
from functools import wraps

from flask import abort, request

INTERNAL_TOKEN = os.environ["INTERNAL_TOKEN"]


def require_internal_token(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        header = request.headers.get("Authorization", "")
        presented = header.removeprefix("Bearer ").strip()
        if not hmac.compare_digest(presented.encode(), INTERNAL_TOKEN.encode()):
            abort(403)
        return view(*args, **kwargs)

    return wrapper

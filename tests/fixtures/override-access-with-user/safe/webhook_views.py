import hashlib
import hmac
import os

from flask import Blueprint, abort, request

bp = Blueprint("webhooks", __name__)
SIGNING_SECRET = os.environ["SIGNING_SECRET"].encode()


@bp.post("/webhooks/payments")
def payments_webhook():
    received = request.headers.get("X-Signature", "")
    expected = hmac.new(SIGNING_SECRET, request.get_data(), hashlib.sha256).hexdigest()
    if hmac.compare_digest(received, expected):
        handle(request.get_json())
        return "", 204
    abort(401)


def handle(event):
    print("event", event.get("id"))

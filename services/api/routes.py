"""API routes for the demo service.

Three of these routes depend directly on services.auth.middleware for
access control, which is why an authentication change ripples here.
"""
from services.auth.middleware import authenticate, require_role, AuthError


def get_profile(request):
    user = authenticate(request)
    return {"status": 200, "body": {"user_id": user["user_id"], "role": user["role"]}}


def list_invoices(request):
    user = authenticate(request)
    return {"status": 200, "body": {"invoices": [], "owner": user["user_id"]}}


@require_role("admin")
def delete_account(request, account_id):
    return {"status": 200, "body": {"deleted": account_id}}


def health(request):
    return {"status": 200, "body": {"ok": True}}

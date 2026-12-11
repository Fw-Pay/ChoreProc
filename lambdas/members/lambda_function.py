import json
import os
import re
import traceback
import uuid
from datetime import date, datetime, timezone

import boto3
import boto3.dynamodb.conditions

dynamodb = boto3.resource("dynamodb")
HOUSEHOLDS = dynamodb.Table(os.environ.get("HOUSEHOLDS_TABLE", "Households"))
MEMBERSHIPS = dynamodb.Table(os.environ.get("MEMBERSHIPS_TABLE", "Memberships"))
CHORES = dynamodb.Table(os.environ.get("CHORES_TABLE", "Chores"))

DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
ID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


class BadRequest(Exception):
    pass


class Forbidden(Exception):
    pass


def respond(status, body):
    return {"statusCode": status, "headers": {"Content-Type": "application/json"},
            "body": json.dumps(body)}


def log_event(kind, **fields):
    # One JSON line per security-relevant event, written to CloudWatch Logs.
    # Records who did what to which household (threats T02/T10).
    print(json.dumps({"event": kind, **fields}))


def current_user(event):
    # API Gateway already checked the Cognito login token (JWT authorizer)
    # before this function runs. These claims come from that verified token,
    # so the user cannot fake them (threats T01/T09).
    claims = event["requestContext"]["authorizer"]["jwt"]["claims"]
    return {"id": claims["sub"], "name": claims.get("name") or claims.get("email", "User"),
            "email": claims.get("email", "")}


def id_param(params, name):
    # Household and chore IDs are always UUIDs. Anything else is rejected
    # before it reaches the database (threat T05).
    value = (params or {}).get(name) or ""
    if not ID_RE.match(value):
        raise BadRequest(f"Invalid {name}")
    return value


def require_membership(user, hid, action, owner_only=False):
    # Server-side authorization (threats T03, T08, T12).
    # Looks up the caller's own membership row for this household. The frontend
    # hides owner buttons, but this check is what actually enforces the rule.
    m = MEMBERSHIPS.get_item(Key={"userID": user["id"], "householdID": hid}).get("Item")
    if not m:
        log_event("AUTHZ_DENIED", reason="not_a_member", user=user["id"], household=hid, action=action)
        raise Forbidden("You don't have access to this household")
    if owner_only and m.get("role") != "owner":
        log_event("AUTHZ_DENIED", reason="owner_only", user=user["id"], household=hid, action=action)
        raise Forbidden("Only an owner of this household can do that")
    return m


def body_of(event):
    try:
        data = json.loads(event.get("body") or "{}")
    except json.JSONDecodeError:
        raise BadRequest("Request body must be JSON")
    if not isinstance(data, dict):
        raise BadRequest("Request body must be a JSON object")
    return data


def text_field(data, name, max_len, required=True):
    value = data.get(name)
    if value is None or (isinstance(value, str) and value.strip() == ""):
        if required:
            raise BadRequest(f"'{name}' is required")
        return None
    if not isinstance(value, str):
        raise BadRequest(f"'{name}' must be text")
    value = value.strip()
    if len(value) > max_len:
        raise BadRequest(f"'{name}' must be {max_len} characters or fewer")
    return value


def date_field(value):
    if not isinstance(value, str) or not DATE_RE.match(value):
        raise BadRequest("Dates must use the format YYYY-MM-DD")
    try:
        date.fromisoformat(value)
    except ValueError:
        raise BadRequest("Invalid date")
    return value


def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def lambda_handler(event, context):
    try:
        return handle(event)
    except BadRequest as err:
        return respond(400, {"error": str(err)})
    except Forbidden as err:
        return respond(403, {"error": str(err)})
    except Exception:
        # Full details go to the private CloudWatch log; the caller only gets a
        # generic message, so errors never reveal code or table details (threat T13).
        log_event("ERROR", requestId=(event.get("requestContext") or {}).get("requestId"),
                  detail=traceback.format_exc())
        return respond(500, {"error": "Something went wrong. Please try again."})


# ---------- Members function ----------
# GET  /households/{householdId}/members   list a home's members (any member)
# POST /households/{householdId}/members   add an existing user by email (owners only)

cognito = boto3.client("cognito-idp")
USER_POOL_ID = os.environ.get("USER_POOL_ID", "")
EMAIL_RE = re.compile(r"^[^@\s\"\\]+@[^@\s\"\\]+\.[^@\s\"\\]+$")


def find_user_by_email(email):
    # Look the person up in Cognito instead of keeping a separate users table.
    result = cognito.list_users(UserPoolId=USER_POOL_ID, Filter=f'email = "{email}"', Limit=1)
    if not result["Users"]:
        return None
    u = result["Users"][0]
    attrs = {a["Name"]: a["Value"] for a in u["Attributes"]}
    return {"id": attrs["sub"], "name": attrs.get("name") or attrs.get("email", "User")}


def handle(event):
    user = current_user(event)
    method = event["requestContext"]["http"]["method"]
    hid = id_param(event.get("pathParameters"), "householdID")

    if method == "GET":
        require_membership(user, hid, "list_members")
        items = MEMBERSHIPS.query(
            IndexName="householdID-index",
            KeyConditionExpression=boto3.dynamodb.conditions.Key("householdID").eq(hid))["Items"]
        members = [{"id": m["userID"], "name": m["userName"], "role": m["role"]} for m in items]
        members.sort(key=lambda m: (m["role"] != "owner", m["name"].lower()))
        return respond(200, members)

    if method == "POST":
        require_membership(user, hid, "add_member", owner_only=True)
        data = body_of(event)
        email = text_field(data, "email", 100).lower()
        if not EMAIL_RE.match(email):
            raise BadRequest("Enter a valid email address")
        role = text_field(data, "role", 10, required=False) or "member"
        if role not in ("owner", "member"):
            raise BadRequest("Role must be 'owner' or 'member'")
        home = HOUSEHOLDS.get_item(Key={"householdID": hid}).get("Item")
        if not home:
            return respond(404, {"error": "Home not found"})
        person = find_user_by_email(email)
        if not person:
            raise BadRequest("No user has that email. They need to sign up first.")
        existing = MEMBERSHIPS.get_item(Key={"userID": person["id"], "householdID": hid}).get("Item")
        if existing:
            raise BadRequest(f"{person['name']} is already in this household")
        MEMBERSHIPS.put_item(Item={"userID": person["id"], "householdID": hid, "role": role,
                                   "userName": person["name"], "householdName": home["name"],
                                   "householdType": home["type"],
                                   "addedBy": user["id"], "addedAt": now_iso()})
        log_event("ACTION", action="add_member", user=user["id"], household=hid,
                  newMember=person["id"], role=role)
        return respond(201, {"id": person["id"], "name": person["name"], "role": role})

    return respond(405, {"error": "Method not allowed"})

import json
import os
import re
import uuid
from datetime import date

import boto3
import boto3.dynamodb.conditions

dynamodb = boto3.resource("dynamodb")
HOUSEHOLDS = dynamodb.Table(os.environ.get("HOUSEHOLDS_TABLE", "Households"))
MEMBERSHIPS = dynamodb.Table(os.environ.get("MEMBERSHIPS_TABLE", "Memberships"))
CHORES = dynamodb.Table(os.environ.get("CHORES_TABLE", "Chores"))

DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


class BadRequest(Exception):
    pass


def respond(status, body):
    return {"statusCode": status, "headers": {"Content-Type": "application/json"},
            "body": json.dumps(body)}


def current_user(event):
    # API Gateway already checked the Cognito login token (JWT authorizer)
    # before this function runs. These claims come from that verified token,
    # so the user cannot fake them (fixes threats T01/T09 from Phase 1).
    claims = event["requestContext"]["authorizer"]["jwt"]["claims"]
    return {"id": claims["sub"], "name": claims.get("name") or claims.get("email", "User"),
            "email": claims.get("email", "")}


def body_of(event):
    try:
        return json.loads(event.get("body") or "{}")
    except json.JSONDecodeError:
        raise BadRequest("Request body must be JSON")


def text_field(data, name, max_len, required=True):
    value = data.get(name)
    if value is None or (isinstance(value, str) and value.strip() == ""):
        if required:
            raise BadRequest(f"\x27{name}\x27 is required")
        return None
    if not isinstance(value, str):
        raise BadRequest(f"\x27{name}\x27 must be text")
    value = value.strip()
    if len(value) > max_len:
        raise BadRequest(f"\x27{name}\x27 must be {max_len} characters or fewer")
    return value


def date_field(value):
    if not value or not DATE_RE.match(value):
        raise BadRequest("Dates must use the format YYYY-MM-DD")
    try:
        date.fromisoformat(value)
    except ValueError:
        raise BadRequest("Invalid date")
    return value


# ---------- Members function ----------
# GET  /households/{householdId}/members   list a home's members
# POST /households/{householdId}/members   add an existing user (by email) to a home

cognito = boto3.client("cognito-idp")
USER_POOL_ID = os.environ.get("USER_POOL_ID", "")


def find_user_by_email(email):
    # Look the person up in Cognito instead of keeping a separate users table.
    result = cognito.list_users(UserPoolId=USER_POOL_ID, Filter=f'email = "{email}"', Limit=1)
    if not result["Users"]:
        return None
    u = result["Users"][0]
    attrs = {a["Name"]: a["Value"] for a in u["Attributes"]}
    return {"id": attrs["sub"], "name": attrs.get("name") or attrs.get("email", "User")}


def lambda_handler(event, context):
    try:
        current_user(event)
        method = event["requestContext"]["http"]["method"]
        hid = event["pathParameters"]["householdId"]

        if method == "GET":
            # TODO Phase 3 (T08): check the current user belongs to this household
            items = MEMBERSHIPS.query(
                IndexName="householdId-index",
                KeyConditionExpression=boto3.dynamodb.conditions.Key("householdId").eq(hid))["Items"]
            members = [{"id": m["userId"], "name": m["userName"], "role": m["role"]} for m in items]
            members.sort(key=lambda m: (m["role"] != "owner", m["name"].lower()))
            return respond(200, members)

        if method == "POST":
            # TODO Phase 3 (T12): only an owner of this household may add members
            data = body_of(event)
            email = text_field(data, "email", 100).lower()
            if not re.match(r"^[^@\s\"]+@[^@\s\"]+\.[^@\s\"]+$", email):
                raise BadRequest("Enter a valid email address")
            role = text_field(data, "role", 10, required=False) or "member"
            if role not in ("owner", "member"):
                raise BadRequest("Role must be 'owner' or 'member'")
            home = HOUSEHOLDS.get_item(Key={"householdId": hid}).get("Item")
            if not home:
                return respond(404, {"error": "Home not found"})
            person = find_user_by_email(email)
            if not person:
                raise BadRequest("No user has that email. They need to sign up first.")
            existing = MEMBERSHIPS.get_item(Key={"userId": person["id"], "householdId": hid}).get("Item")
            if existing:
                raise BadRequest(f"{person['name']} is already in this household")
            MEMBERSHIPS.put_item(Item={"userId": person["id"], "householdId": hid, "role": role,
                                       "userName": person["name"], "householdName": home["name"],
                                       "householdType": home["type"]})
            return respond(201, {"id": person["id"], "name": person["name"], "role": role})

        return respond(405, {"error": "Method not allowed"})
    except BadRequest as err:
        return respond(400, {"error": str(err)})

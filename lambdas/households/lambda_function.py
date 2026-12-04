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


# ---------- Households function ----------
# GET  /households   list the homes the logged-in user belongs to
# POST /households   create a home; the creator becomes its owner

def lambda_handler(event, context):
    try:
        user = current_user(event)
        method = event["requestContext"]["http"]["method"]

        if method == "GET":
            items = MEMBERSHIPS.query(
                KeyConditionExpression=boto3.dynamodb.conditions.Key("userId").eq(user["id"]))["Items"]
            homes = [{"id": m["householdId"], "name": m["householdName"],
                      "type": m["householdType"], "role": m["role"]} for m in items]
            return respond(200, sorted(homes, key=lambda h: h["name"].lower()))

        if method == "POST":
            data = body_of(event)
            name = text_field(data, "name", 60)
            htype = text_field(data, "type", 20)
            if htype not in ("house", "apartment"):
                raise BadRequest("Type must be 'house' or 'apartment'")
            hid = str(uuid.uuid4())
            HOUSEHOLDS.put_item(Item={"householdId": hid, "name": name, "type": htype,
                                      "createdBy": user["id"]})
            MEMBERSHIPS.put_item(Item={"userId": user["id"], "householdId": hid, "role": "owner",
                                       "userName": user["name"], "householdName": name,
                                       "householdType": htype})
            return respond(201, {"id": hid, "name": name, "type": htype, "role": "owner"})

        return respond(405, {"error": "Method not allowed"})
    except BadRequest as err:
        return respond(400, {"error": str(err)})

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


# ---------- Chores function ----------
# GET  /households/{householdId}/chores?date=YYYY-MM-DD   list a day's chores (default today)
# POST /households/{householdId}/chores                  add a chore
# POST /households/{householdId}/chores/{choreId}/done   mark a chore done

def lambda_handler(event, context):
    try:
        current_user(event)
        method = event["requestContext"]["http"]["method"]
        params = event.get("pathParameters") or {}
        hid = params["householdId"]
        cid = params.get("choreId")

        if method == "GET":
            # TODO Phase 3 (T08): check the current user belongs to this household
            day = date_field((event.get("queryStringParameters") or {}).get("date")
                             or date.today().isoformat())
            items = CHORES.query(
                KeyConditionExpression=boto3.dynamodb.conditions.Key("householdId").eq(hid),
                FilterExpression=boto3.dynamodb.conditions.Attr("dueDate").eq(day))["Items"]
            chores = [{"id": c["choreId"], "title": c["title"], "instructions": c.get("instructions"),
                       "due_date": c["dueDate"], "status": c["status"],
                       "assigned_to": c.get("assignedTo"), "assigned_name": c.get("assignedName")}
                      for c in items]
            chores.sort(key=lambda c: (c["status"] == "done", c["title"].lower()))
            return respond(200, chores)

        if method == "POST" and cid:
            # TODO Phase 3 (T06): only the assigned member (or an owner) may mark this chore done
            try:
                CHORES.update_item(
                    Key={"householdId": hid, "choreId": cid},
                    UpdateExpression="SET #s = :done",
                    ConditionExpression="attribute_exists(choreId)",
                    ExpressionAttributeNames={"#s": "status"},
                    ExpressionAttributeValues={":done": "done"})
            except CHORES.meta.client.exceptions.ConditionalCheckFailedException:
                return respond(404, {"error": "Chore not found"})
            return respond(200, {"id": cid, "status": "done"})

        if method == "POST":
            # TODO Phase 3 (T12): only an owner of this household may add chores
            data = body_of(event)
            title = text_field(data, "title", 80)
            instructions = text_field(data, "instructions", 1000, required=False)
            due = date_field(data.get("due_date") or date.today().isoformat())
            item = {"householdId": hid, "choreId": str(uuid.uuid4()), "title": title,
                    "dueDate": due, "status": "todo"}
            if instructions:
                item["instructions"] = instructions
            assigned = data.get("assigned_to")
            if assigned:
                member = MEMBERSHIPS.get_item(Key={"userId": str(assigned), "householdId": hid}).get("Item")
                if not member:
                    raise BadRequest("A chore can only be assigned to a member of this household")
                item["assignedTo"] = member["userId"]
                item["assignedName"] = member["userName"]
            CHORES.put_item(Item=item)
            return respond(201, {"id": item["choreId"]})

        return respond(405, {"error": "Method not allowed"})
    except BadRequest as err:
        return respond(400, {"error": str(err)})

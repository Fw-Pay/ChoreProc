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


# ---------- Chores function ----------
# GET  /households/{householdId}/chores?date=YYYY-MM-DD   list a day's chores (any member)
# POST /households/{householdId}/chores                  add a chore (owners only)
# POST /households/{householdId}/chores/{choreID}/done   mark done (assigned member or an owner)

def handle(event):
    user = current_user(event)
    method = event["requestContext"]["http"]["method"]
    params = event.get("pathParameters") or {}
    hid = id_param(params, "householdID")
    cid = id_param(params, "choreID") if params.get("choreID") is not None else None

    if method == "GET":
        require_membership(user, hid, "list_chores")
        day = date_field((event.get("queryStringParameters") or {}).get("date")
                         or date.today().isoformat())
        items = CHORES.query(
            KeyConditionExpression=boto3.dynamodb.conditions.Key("householdID").eq(hid),
            FilterExpression=boto3.dynamodb.conditions.Attr("dueDate").eq(day))["Items"]
        # Only the fields the page needs are returned (threat T08).
        chores = [{"id": c["choreID"], "title": c["title"], "instructions": c.get("instructions"),
                   "due_date": c["dueDate"], "status": c["status"],
                   "assigned_to": c.get("assignedTo"), "assigned_name": c.get("assignedName")}
                  for c in items]
        chores.sort(key=lambda c: (c["status"] == "done", c["title"].lower()))
        return respond(200, chores)

    if method == "POST" and cid:
        m = require_membership(user, hid, "mark_done")
        # The chore is looked up under the household the caller belongs to, so a
        # chore ID from another household is simply not found (threat T06).
        chore = CHORES.get_item(Key={"householdID": hid, "choreID": cid}).get("Item")
        if not chore:
            return respond(404, {"error": "Chore not found"})
        if m["role"] != "owner" and chore.get("assignedTo") != user["id"]:
            log_event("AUTHZ_DENIED", reason="not_assigned", user=user["id"], household=hid,
                      action="mark_done", chore=cid)
            raise Forbidden("Only the assigned member or an owner can mark this chore done")
        CHORES.update_item(
            Key={"householdID": hid, "choreID": cid},
            UpdateExpression="SET #s = :done, completedBy = :u, completedAt = :t",
            ConditionExpression="attribute_exists(choreID)",
            ExpressionAttributeNames={"#s": "status"},
            ExpressionAttributeValues={":done": "done", ":u": user["id"], ":t": now_iso()})
        log_event("ACTION", action="mark_done", user=user["id"], household=hid, chore=cid)
        return respond(200, {"id": cid, "status": "done"})

    if method == "POST":
        require_membership(user, hid, "add_chore", owner_only=True)
        data = body_of(event)
        title = text_field(data, "title", 80)
        instructions = text_field(data, "instructions", 1000, required=False)
        due = date_field(data.get("due_date") or date.today().isoformat())
        item = {"householdID": hid, "choreID": str(uuid.uuid4()), "title": title,
                "dueDate": due, "status": "todo", "createdBy": user["id"], "createdAt": now_iso()}
        if instructions:
            item["instructions"] = instructions
        assigned = data.get("assigned_to")
        if assigned:
            if not isinstance(assigned, str) or not ID_RE.match(assigned):
                raise BadRequest("Invalid assigned_to")
            member = MEMBERSHIPS.get_item(Key={"userID": assigned, "householdID": hid}).get("Item")
            if not member:
                raise BadRequest("A chore can only be assigned to a member of this household")
            item["assignedTo"] = member["userID"]
            item["assignedName"] = member["userName"]
        CHORES.put_item(Item=item)
        log_event("ACTION", action="add_chore", user=user["id"], household=hid, chore=item["choreID"])
        return respond(201, {"id": item["choreID"]})

    return respond(405, {"error": "Method not allowed"})
